"""Kiểm thử WA04-01..42 + CR-13: khóa tài khoản, giới hạn IP, phản hồi chung, audit, live (opt-in)."""
from __future__ import annotations

import json
import sqlite3
import threading

import pytest

from flask_app import create_app
from flask_app.security.throttle import SlidingWindowLimiter
from tests.conftest import _SQLiteMySQLAdapter, extract_csrf, login_as

LOGIN_EMAIL = "an.nguyen@demo.local"
LOGIN_PASSWORD = "LanViet@An2026!"
UNKNOWN_EMAIL = "khong.ton.tai@demo.local"
GENERIC_ERROR = "Email hoặc mật khẩu không đúng."
REGISTER_PASSWORD = "Khach#MatKhau2026"
REGISTER_EMAIL = "wa04.khach@demo.local"


class _Clock:
    def __init__(self, start_ms: int = 1_800_000_000_000) -> None:
        self.now_ms = start_ms

    def __call__(self) -> int:
        return self.now_ms

    def advance(self, ms: int) -> None:
        self.now_ms += ms


class _MonoClock:
    """Đồng hồ đơn điệu điều khiển được cho limiter (đơn vị giây)."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _rows(db_path, sql, params=()):
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def _make_app(db_path, session_clock=None, mono_clock=None, **overrides):
    def _connector(_cfg):
        return _SQLiteMySQLAdapter(db_path)

    config = {
        "TESTING": True,
        "DEBUG": False,
        "SECRET_KEY": "test-secret-key-for-tv3-suite",
        "DB_CONNECTOR": _connector,
    }
    if session_clock is not None:
        config["SESSION_CLOCK"] = session_clock
    if mono_clock is not None:
        config["THROTTLE_CLOCK"] = mono_clock
    config.update(overrides)
    return create_app(config)


def _login_token(client):
    return extract_csrf(client.get("/dang-nhap"))


def _attempt(client, email=LOGIN_EMAIL, password=LOGIN_PASSWORD, token=None, **kwargs):
    token = token if token is not None else _login_token(client)
    return client.post("/dang-nhap", data={"email": email, "password": password, "csrf_token": token}, **kwargs)


def _user_row(db_path, email=LOGIN_EMAIL):
    rows = _rows(db_path, "SELECT failed_logins, locked_until FROM users WHERE email = ?", (email,))
    return rows[0] if rows else None


def _register_data(token, **overrides):
    data = {
        "full_name": "Lê Wa Bốn",
        "email": REGISTER_EMAIL,
        "password": REGISTER_PASSWORD,
        "confirm_password": REGISTER_PASSWORD,
        "csrf_token": token,
    }
    data.update(overrides)
    return data


def _register_token(client):
    return extract_csrf(client.get("/dang-ky"))


# ---------------------------------------------------------------------------
# J.1 Account lockout
# ---------------------------------------------------------------------------
def test_wa04_01_first_failure_increments_counter(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    resp = _attempt(client, password="Sai#Pass0001")
    assert resp.status_code == 401
    assert _user_row(test_db_path) == (1, None)


def test_wa04_02_four_failures_do_not_lock(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(4):
        assert _attempt(client, password=f"Sai#Pass000{i}").status_code == 401
    assert _user_row(test_db_path) == (4, None)


def test_wa04_03_fifth_failure_locks_for_exactly_15_minutes(test_db_path):
    clock = _Clock()
    app = _make_app(test_db_path, SESSION_CLOCK=clock, THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(5):
        assert _attempt(client, password=f"Sai#Pass000{i}").status_code == 401
    failed, locked_until = _user_row(test_db_path)
    assert failed == 5
    assert locked_until == clock.now_ms + 15 * 60 * 1000


def test_wa04_04_correct_password_during_lockout_rejected(test_db_path):
    clock = _Clock()
    app = _make_app(test_db_path, SESSION_CLOCK=clock, THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(5):
        _attempt(client, password=f"Sai#Pass000{i}")
    resp = _attempt(client, password=LOGIN_PASSWORD)
    assert resp.status_code == 401
    assert GENERIC_ERROR in resp.get_data(as_text=True)
    assert _rows(test_db_path, "SELECT 1 FROM sessions WHERE user_id IS NOT NULL") == []


def test_wa04_05_incorrect_password_during_lockout_does_not_extend(test_db_path):
    clock = _Clock()
    app = _make_app(test_db_path, SESSION_CLOCK=clock, THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(5):
        _attempt(client, password=f"Sai#Pass000{i}")
    _, locked_until = _user_row(test_db_path)
    clock.advance(60 * 1000)
    _attempt(client, password="Sai#Pass9999")
    assert _user_row(test_db_path) == (5, locked_until)


def test_wa04_06_correct_password_at_expiration_boundary_accepted(test_db_path):
    clock = _Clock()
    app = _make_app(test_db_path, SESSION_CLOCK=clock, THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(5):
        _attempt(client, password=f"Sai#Pass000{i}")
    _, locked_until = _user_row(test_db_path)
    clock.now_ms = locked_until  # đúng mốc: locked_until > now là khóa, == now là hết khóa
    resp = _attempt(client, password=LOGIN_PASSWORD)
    assert resp.status_code == 302
    assert _user_row(test_db_path) == (0, None)


def test_wa04_07_wrong_password_after_expiration_starts_new_cycle(test_db_path):
    clock = _Clock()
    app = _make_app(test_db_path, SESSION_CLOCK=clock, THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(5):
        _attempt(client, password=f"Sai#Pass000{i}")
    _, locked_until = _user_row(test_db_path)
    clock.now_ms = locked_until + 1
    assert _attempt(client, password="Sai#Pass9999").status_code == 401
    assert _user_row(test_db_path) == (1, None)


def test_wa04_08_successful_login_resets_failed_state(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(3):
        _attempt(client, password=f"Sai#Pass000{i}")
    assert _user_row(test_db_path) == (3, None)
    assert _attempt(client, password=LOGIN_PASSWORD).status_code == 302
    assert _user_row(test_db_path) == (0, None)


def test_wa04_09_unknown_account_creates_no_user(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    before = _rows(test_db_path, "SELECT id FROM users ORDER BY id")
    resp = _attempt(client, email=UNKNOWN_EMAIL, password="Sai#Pass0001")
    assert resp.status_code == 401
    assert _rows(test_db_path, "SELECT id FROM users ORDER BY id") == before


def test_wa04_10_counter_survives_browser_session_change(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    for i in range(3):
        _attempt(app.test_client(), password=f"Sai#Pass000{i}")  # mỗi lần một "trình duyệt" mới
    assert _user_row(test_db_path) == (3, None)


def test_wa04_11_counter_persisted_when_app_recreated(test_db_path):
    first = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    for i in range(2):
        _attempt(first.test_client(), password=f"Sai#Pass000{i}")
    second = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    assert _attempt(second.test_client(), password="Sai#Pass0002").status_code == 401
    assert _user_row(test_db_path) == (3, None)


# ---------------------------------------------------------------------------
# J.2 IP rate limiting
# ---------------------------------------------------------------------------
def test_wa04_12_first_ten_requests_allowed(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(10):
        resp = _attempt(client, email=UNKNOWN_EMAIL, password=f"Sai#Pass000{i}")
        assert resp.status_code == 401, i


def test_wa04_13_eleventh_request_rejected_429(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(10):
        _attempt(client, email=UNKNOWN_EMAIL, password=f"Sai#Pass000{i}")
    resp = _attempt(client, email=UNKNOWN_EMAIL, password="Sai#Pass0010")
    assert resp.status_code == 429
    assert "429" in resp.get_data(as_text=True)


def test_wa04_14_retry_after_header_correct(test_db_path):
    mono = _MonoClock()
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=mono)
    client = app.test_client()
    for i in range(10):
        _attempt(client, email=UNKNOWN_EMAIL, password=f"Sai#Pass000{i}")
    mono.advance(60)  # còn 840 giây của cửa sổ 900 giây
    resp = _attempt(client, email=UNKNOWN_EMAIL, password="Sai#Pass0010")
    assert resp.status_code == 429
    assert resp.headers["Retry-After"] == "840"


def test_wa04_15_requests_allowed_after_window_expires(test_db_path):
    mono = _MonoClock()
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=mono)
    client = app.test_client()
    for i in range(10):
        _attempt(client, email=UNKNOWN_EMAIL, password=f"Sai#Pass000{i}")
    assert _attempt(client, email=UNKNOWN_EMAIL, password="x#1").status_code == 429
    mono.advance(15 * 60)
    assert _attempt(client, email=UNKNOWN_EMAIL, password="x#1").status_code == 401


def test_wa04_16_browser_sessions_cannot_reset_ip_counter(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    for i in range(10):
        _attempt(app.test_client(), email=UNKNOWN_EMAIL, password=f"Sai#Pass000{i}")
    assert _attempt(app.test_client(), email=UNKNOWN_EMAIL, password="x#1").status_code == 429


def test_wa04_17_different_ips_have_independent_counters(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(10):
        _attempt(client, email=UNKNOWN_EMAIL, password=f"Sai#Pass000{i}", environ_base={"REMOTE_ADDR": "10.0.0.1"})
    blocked = _attempt(client, email=UNKNOWN_EMAIL, password="x#1", environ_base={"REMOTE_ADDR": "10.0.0.1"})
    other = _attempt(client, email=UNKNOWN_EMAIL, password="x#1", environ_base={"REMOTE_ADDR": "10.0.0.2"})
    assert blocked.status_code == 429
    assert other.status_code == 401


def test_wa04_18_forged_forwarding_headers_do_not_bypass(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(10):
        _attempt(
            client,
            email=UNKNOWN_EMAIL,
            password=f"Sai#Pass000{i}",
            headers={"X-Forwarded-For": f"203.0.113.{i}", "X-Real-IP": f"203.0.113.{i}"},
        )
    resp = _attempt(client, email=UNKNOWN_EMAIL, password="x#1", headers={"X-Forwarded-For": "198.51.100.9"})
    assert resp.status_code == 429


def test_wa04_19_concurrent_requests_cannot_exceed_limit():
    limiter = SlidingWindowLimiter(10, 900, clock=_MonoClock())
    allowed = []
    lock = threading.Lock()

    def worker():
        ok, _ = limiter.check("ip")
        with lock:
            allowed.append(ok)

    threads = [threading.Thread(target=worker) for _ in range(30)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(allowed) == 10


def test_wa04_20_expired_entries_cleaned_up():
    mono = _MonoClock()
    limiter = SlidingWindowLimiter(2, 60, clock=mono)
    limiter.check("a")
    assert limiter.tracked_keys() == ["a"]
    mono.advance(61)
    limiter.check("a")  # entry hết hạn bị dọn khi được chạm tới, rồi ghi lượt mới
    assert limiter.tracked_keys() == ["a"]
    assert limiter.hits_for("a") == 1
    # Khi chạm trần dung lượng, entry hết hạn được thanh lý trước khi từ chối khóa mới.
    small = SlidingWindowLimiter(2, 60, clock=mono, max_keys=2)
    small.check("x")
    small.check("y")
    mono.advance(61)
    assert small.check("z")[0]
    assert "x" not in small.tracked_keys() and "y" not in small.tracked_keys()


def test_wa04_21_limiter_storage_bounded():
    limiter = SlidingWindowLimiter(5, 60, clock=_MonoClock(), max_keys=50)
    for i in range(500):
        limiter.check(f"ip-{i}")
    assert len(limiter.tracked_keys()) <= 50


def test_cr21_capacity_pressure_does_not_reset_active_window():
    mono = _MonoClock()
    limiter = SlidingWindowLimiter(2, 60, clock=mono, max_keys=3)
    assert limiter.check("victim")[0]
    assert limiter.check("victim")[0]
    assert limiter.check("victim")[0] is False  # cửa sổ đầy
    for i in range(10):  # gây áp lực dung lượng bằng khóa mới
        limiter.check(f"noise-{i}")
    # Khóa active của victim KHÔNG bị loại để nhường chỗ: vẫn bị chặn.
    allowed, retry_after = limiter.check("victim")
    assert allowed is False and retry_after >= 1
    assert limiter.hits_for("victim") == 2
    assert len(limiter.tracked_keys()) <= 3


def test_cr21_capacity_exhausted_rejects_conservatively():
    limiter = SlidingWindowLimiter(5, 60, clock=_MonoClock(), max_keys=2)
    assert limiter.check("a")[0]
    assert limiter.check("b")[0]
    allowed, retry_after = limiter.check("c")  # hết chỗ, không có entry hết hạn -> từ chối
    assert allowed is False
    assert retry_after == 60
    assert limiter.tracked_keys() == ["a", "b"]
    assert limiter.hits_for("a") == 1 and limiter.hits_for("b") == 1


def test_wa04_22_successful_auth_does_not_reset_ip_counter(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(8):
        _attempt(client, email=UNKNOWN_EMAIL, password=f"Sai#Pass000{i}")
    assert _attempt(client, password=LOGIN_PASSWORD).status_code == 302  # lượt thứ 9
    # Trình duyệt mới (cookie mới) nhưng cùng IP: bộ đếm IP không được reset sau khi đăng nhập thành công.
    other = app.test_client()
    assert _attempt(other, email=UNKNOWN_EMAIL, password="x#1").status_code == 401  # lượt thứ 10
    assert _attempt(other, email=UNKNOWN_EMAIL, password="x#1").status_code == 429  # lượt thứ 11


# ---------------------------------------------------------------------------
# J.3 Generic responses
# ---------------------------------------------------------------------------
def test_wa04_23_unknown_email_and_wrong_password_both_401(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    unknown = _attempt(client, email=UNKNOWN_EMAIL, password="Sai#Pass0001")
    wrong = _attempt(client, email=LOGIN_EMAIL, password="Sai#Pass0001")
    assert unknown.status_code == wrong.status_code == 401
    assert GENERIC_ERROR in unknown.get_data(as_text=True)
    assert GENERIC_ERROR in wrong.get_data(as_text=True)


def test_wa04_24_locked_and_wrong_password_same_message(test_db_path):
    clock = _Clock()
    app = _make_app(test_db_path, SESSION_CLOCK=clock, THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(5):
        _attempt(client, password=f"Sai#Pass000{i}")
    locked = _attempt(client, password=LOGIN_PASSWORD)
    wrong = _attempt(client, email=UNKNOWN_EMAIL, password="Sai#Pass0001")
    assert locked.status_code == wrong.status_code == 401
    assert GENERIC_ERROR in locked.get_data(as_text=True)
    assert GENERIC_ERROR in wrong.get_data(as_text=True)


@pytest.mark.parametrize("bad", [{"email": "khong-phai-email"}, {"password": ""}, {"email": ""}])
def test_wa04_25_invalid_input_generic_failure(test_db_path, bad):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    data = {"email": LOGIN_EMAIL, "password": LOGIN_PASSWORD, "csrf_token": _login_token(client)}
    data.update(bad)
    resp = client.post("/dang-nhap", data=data)
    assert resp.status_code == 401
    assert GENERIC_ERROR in resp.get_data(as_text=True)


def test_wa04_26_public_response_hides_lockout_state(test_db_path):
    clock = _Clock()
    app = _make_app(test_db_path, SESSION_CLOCK=clock, THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(5):
        _attempt(client, password=f"Sai#Pass000{i}")
    body = _attempt(client, password=LOGIN_PASSWORD).get_data(as_text=True)
    for leaked in ("failed_logins", "locked_until", "1800", "15 phút", "khóa"):
        assert leaked not in body


def test_wa04_27_dummy_verification_active_for_unknown_users(test_db_path, monkeypatch):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    calls = []
    import flask_app.security.auth as auth_mod

    original = auth_mod._verify_password

    def spy(stored_hash, raw_password):
        calls.append(stored_hash)
        return original(stored_hash, raw_password)

    monkeypatch.setattr(auth_mod, "_verify_password", spy)
    _attempt(client, email=UNKNOWN_EMAIL, password="Sai#Pass0001")
    assert calls == [None]  # không có user -> vẫn verify với hash giả
    _attempt(client, email=LOGIN_EMAIL, password="Sai#Pass0001")
    assert len(calls) == 2 and calls[1] is not None


# ---------------------------------------------------------------------------
# J.4 Session and CSRF integration
# ---------------------------------------------------------------------------
def test_wa04_28_failed_login_creates_no_authenticated_session(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    _attempt(client, password="Sai#Pass0001")
    assert _rows(test_db_path, "SELECT 1 FROM sessions WHERE user_id IS NOT NULL") == []


def test_wa04_29_locked_account_creates_no_authenticated_session(test_db_path):
    clock = _Clock()
    app = _make_app(test_db_path, SESSION_CLOCK=clock, THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(5):
        _attempt(client, password=f"Sai#Pass000{i}")
    _attempt(client, password=LOGIN_PASSWORD)
    assert _rows(test_db_path, "SELECT 1 FROM sessions WHERE user_id IS NOT NULL") == []


def test_wa04_30_rate_limited_login_creates_no_authenticated_session(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(10):
        _attempt(client, email=UNKNOWN_EMAIL, password=f"Sai#Pass000{i}")
    assert _attempt(client, password=LOGIN_PASSWORD).status_code == 429
    assert _rows(test_db_path, "SELECT 1 FROM sessions WHERE user_id IS NOT NULL") == []


@pytest.mark.parametrize("token", [None, "khong-phai-token"])
def test_wa04_31_missing_or_invalid_csrf_cannot_authenticate(test_db_path, token):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    _login_token(client)  # có phiên guest hợp lệ
    data = {"email": LOGIN_EMAIL, "password": LOGIN_PASSWORD}
    if token is not None:
        data["csrf_token"] = token
    assert client.post("/dang-nhap", data=data).status_code == 400
    assert _rows(test_db_path, "SELECT 1 FROM sessions WHERE user_id IS NOT NULL") == []


def test_wa04_32_successful_auth_rotates_sid(test_db_path):
    import hashlib

    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    page = client.get("/dang-nhap")
    with client.session_transaction() as sess:
        old_sid = sess.get("sid")
    assert client.post(
        "/dang-nhap",
        data={"email": LOGIN_EMAIL, "password": LOGIN_PASSWORD, "csrf_token": extract_csrf(page)},
    ).status_code == 302
    with client.session_transaction() as sess:
        new_sid = sess["sid"]
    assert new_sid != old_sid
    new_hash = hashlib.sha256(new_sid.encode("ascii")).hexdigest()
    assert _rows(test_db_path, "SELECT id_hash FROM sessions WHERE user_id IS NOT NULL") == [(new_hash,)]
    if old_sid:
        assert _rows(test_db_path, "SELECT 1 FROM sessions WHERE id_hash = ?", (hashlib.sha256(old_sid.encode()).hexdigest(),)) == []


def test_wa04_33_existing_revocation_behavior_intact(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    token = extract_csrf(client.get("/tai-khoan"))
    assert client.post("/dang-xuat", data={"csrf_token": token}).status_code == 302
    assert _rows(test_db_path, "SELECT 1 FROM sessions WHERE user_id IS NOT NULL") == []
    assert client.get("/tai-khoan").status_code == 302


def test_wa04_34_session_creation_failure_issues_no_authenticated_cookie(test_db_path, monkeypatch):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    import flask_app.security.auth as auth_mod

    def _boom(_cur, _user_id):
        raise RuntimeError("session insert failed")

    monkeypatch.setattr(auth_mod, "_rotate_in_transaction", _boom)
    token = _login_token(client)
    with pytest.raises(RuntimeError):
        client.post("/dang-nhap", data={"email": LOGIN_EMAIL, "password": LOGIN_PASSWORD, "csrf_token": token})
    assert _rows(test_db_path, "SELECT 1 FROM sessions WHERE user_id IS NOT NULL") == []
    assert client.get("/tai-khoan").status_code == 302


# ---------------------------------------------------------------------------
# J.5 Registration rate limiting
# ---------------------------------------------------------------------------
def test_wa04_35_five_registrations_permitted(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    # 5 lượt tới limiter: 1 thành công + 4 bị validation/trùng email chặn -> đều không phải 429.
    for i in range(5):
        resp = client.post(
            "/dang-ky",
            data=_register_data(_register_token(client), email=f"wa04.khach{i}@demo.local"),
        )
        assert resp.status_code in (302, 400), i


def test_wa04_36_sixth_registration_returns_429(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(5):
        client.post("/dang-ky", data=_register_data(_register_token(client), email=f"wa04.khach{i}@demo.local"))
    resp = client.post("/dang-ky", data=_register_data(_register_token(client), email="wa04.khach9@demo.local"))
    assert resp.status_code == 429
    assert resp.headers.get("Retry-After")


def test_wa04_37_rejected_registration_creates_no_user(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(5):
        client.post("/dang-ky", data=_register_data(_register_token(client), email=f"wa04.khach{i}@demo.local"))
    before = _rows(test_db_path, "SELECT id FROM users ORDER BY id")
    client.post("/dang-ky", data=_register_data(_register_token(client), email="wa04.blocked@demo.local"))
    assert _rows(test_db_path, "SELECT id FROM users ORDER BY id") == before
    assert _rows(test_db_path, "SELECT 1 FROM users WHERE email = 'wa04.blocked@demo.local'") == []


def test_wa04_38_registration_allowed_after_window(test_db_path):
    mono = _MonoClock()
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=mono)
    client = app.test_client()
    for i in range(5):
        client.post("/dang-ky", data=_register_data(_register_token(client), email=f"wa04.khach{i}@demo.local"))
    assert client.post("/dang-ky", data=_register_data(_register_token(client))).status_code == 429
    mono.advance(3600)
    resp = client.post("/dang-ky", data=_register_data(_register_token(client), email="wa04.after@demo.local"))
    assert resp.status_code == 302


def test_wa04_39_login_and_register_limits_independent(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(5):
        client.post("/dang-ky", data=_register_data(_register_token(client), email=f"wa04.khach{i}@demo.local"))
    assert client.post("/dang-ky", data=_register_data(_register_token(client))).status_code == 429
    assert _attempt(client, email=UNKNOWN_EMAIL, password="Sai#Pass0001").status_code == 401


# ---------------------------------------------------------------------------
# J.6 Audit
# ---------------------------------------------------------------------------
def _audit_events(db_path):
    return [row[0] for row in _rows(db_path, "SELECT event FROM audit_log ORDER BY id")]


def test_wa04_40_lockout_event_recorded(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(5):
        _attempt(client, password=f"Sai#Pass000{i}")
    events = _audit_events(test_db_path)
    assert events.count("login_failed") == 5
    assert events.count("account_locked") == 1
    assert _attempt(client, password=LOGIN_PASSWORD).status_code == 401
    assert "login_blocked_locked" in _audit_events(test_db_path)
    assert "login_success" not in _audit_events(test_db_path)


def test_wa04_41_rate_limit_event_recorded(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    for i in range(10):
        _attempt(client, email=UNKNOWN_EMAIL, password=f"Sai#Pass000{i}")
    _attempt(client, email=UNKNOWN_EMAIL, password="x#1")
    assert _audit_events(test_db_path).count("login_rate_limited") == 1
    # Đăng ký vượt hạn mức cũng ghi nhận riêng
    for i in range(5):
        client.post("/dang-ky", data=_register_data(_register_token(client), email=f"wa04.khach{i}@demo.local"))
    client.post("/dang-ky", data=_register_data(_register_token(client)))
    assert _audit_events(test_db_path).count("register_rate_limited") == 1


def test_wa04_42_audit_details_have_no_secrets(test_db_path):
    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    secret_password = "BiMat#KhongDuocLo99"
    for _ in range(5):
        _attempt(client, password=secret_password)
    details = " ".join(
        row[0] or "" for row in _rows(test_db_path, "SELECT details FROM audit_log")
    )
    token = _login_token(client)
    assert secret_password not in details
    assert token not in details
    assert "LanViet@An2026" not in details
    parsed = [json.loads(row[0]) for row in _rows(test_db_path, "SELECT details FROM audit_log WHERE details IS NOT NULL")]
    for entry in parsed:
        assert set(entry) <= {"reason", "locked_until", "path", "method"}


# ---------------------------------------------------------------------------
# CR-13: session touch correctness (WB02-16..20)
# ---------------------------------------------------------------------------
def _session_row(db_path, sid):
    import hashlib

    return _rows(
        db_path,
        "SELECT last_seen FROM sessions WHERE id_hash = ?",
        (hashlib.sha256(sid.encode("ascii")).hexdigest(),),
    )


def _authenticated_sid(client):
    with client.session_transaction() as sess:
        return sess["sid"]


def test_wb02_16_two_requests_same_timestamp_stay_authenticated(test_db_path):
    clock = _Clock()
    app = _make_app(test_db_path, SESSION_CLOCK=clock, THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    sid = _authenticated_sid(client)
    before = _session_row(test_db_path, sid)
    # Hai request liên tiếp cùng mili-giây: UPDATE không đổi giá trị (rowcount 0) nhưng không được đăng xuất.
    assert client.get("/tai-khoan").status_code == 200
    assert client.get("/tai-khoan").status_code == 200
    assert _session_row(test_db_path, sid) == before


def test_wb02_17_older_timestamp_cannot_overwrite_newer(test_db_path):
    clock = _Clock()
    app = _make_app(test_db_path, SESSION_CLOCK=clock, THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    sid = _authenticated_sid(client)
    clock.advance(10_000)
    assert client.get("/tai-khoan").status_code == 200
    newer = _session_row(test_db_path, sid)[0][0]
    # Một request "cũ" (đồng hồ lùi lại) không được ghi đè mốc mới hơn.
    clock.now_ms -= 5_000
    assert client.get("/tai-khoan").status_code == 200
    assert _session_row(test_db_path, sid)[0][0] == newer


def test_wb02_18_revoked_between_lookup_and_touch_not_recreated(test_db_path):
    import hashlib

    clock = _Clock()
    app = _make_app(test_db_path, SESSION_CLOCK=clock, THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    sid = _authenticated_sid(client)
    id_hash = hashlib.sha256(sid.encode("ascii")).hexdigest()

    import flask_app.security.session as session_mod

    original_validate = session_mod._validate_session_row

    def revoke_then_validate(id_hash_arg, store):
        # Thu hồi row đúng khoảng giữa lookup và xác thực có thẩm quyền (mô phỏng logout nơi khác).
        conn = sqlite3.connect(test_db_path)
        conn.execute("DELETE FROM sessions WHERE id_hash = ?", (id_hash_arg,))
        conn.commit()
        conn.close()
        return original_validate(id_hash_arg, store)

    session_mod._validate_session_row = revoke_then_validate
    try:
        resp = client.get("/tai-khoan")
    finally:
        session_mod._validate_session_row = original_validate
    assert resp.status_code == 302
    assert "/dang-nhap" in resp.headers["Location"]
    assert _rows(test_db_path, "SELECT 1 FROM sessions WHERE id_hash = ?", (id_hash,)) == []


def test_wb02_19_expired_session_not_refreshed(test_db_path):
    clock = _Clock()
    app = _make_app(test_db_path, SESSION_CLOCK=clock, THROTTLE_CLOCK=_MonoClock())
    client = app.test_client()
    login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    sid = _authenticated_sid(client)
    last_seen_before = _session_row(test_db_path, sid)[0][0]
    clock.advance(30 * 60 * 1000)  # đúng ngưỡng idle -> hết hạn
    assert client.get("/tai-khoan").status_code == 302
    remaining = _session_row(test_db_path, sid)
    # Hoặc đã bị dọn, hoặc vẫn giữ mốc cũ: tuyệt đối không được refresh last_seen.
    assert remaining == [] or remaining == [(last_seen_before,)]


@pytest.mark.parametrize(
    "rowcount, expected",
    [
        (0, ("unchanged", 1234)),  # MySQL: UPDATE không đổi giá trị -> rowcount 0 nhưng row còn
        (1, ("touched", 1234)),
    ],
)
def test_wb02_20_unchanged_update_rowcount_handled(test_db_path, monkeypatch, rowcount, expected):
    import flask_app.security.session as session_mod

    class _Cur:
        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

        def execute(self, _sql, _params=()):
            # MySQL mặc định: rowcount = số row THAY ĐỔI (0 khi giá trị không đổi).
            return rowcount

        def fetchone(self):
            return {"last_seen": 1234}

    class _Conn:
        autocommit_mode = True

        def cursor(self):
            return _Cur()

        def commit(self):
            pass

        def rollback(self):
            pass

        def autocommit(self, _flag):
            pass

    class _Ctx:
        def __enter__(self):
            return _Conn()

        def __exit__(self, *_a):
            return False

    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    with app.app_context():
        monkeypatch.setattr(session_mod, "transaction", lambda: _Ctx())
        outcome = session_mod._touch_last_seen("h1", 1234)
    assert outcome == expected


def test_wb02_20_missing_row_reported_as_missing(test_db_path):
    import flask_app.security.session as session_mod

    app = _make_app(test_db_path, SESSION_CLOCK=_Clock(), THROTTLE_CLOCK=_MonoClock())
    with app.app_context():
        assert session_mod._touch_last_seen("khong-ton-tai", 1000) == ("missing", 0)


# ---------------------------------------------------------------------------
# J.7 MySQL live concurrency tests (chuẩn bị, KHÔNG chạy)
# ---------------------------------------------------------------------------
def _require_live():
    from tests.conftest import require_live_mysql

    require_live_mysql()


def _live_app():
    from tests.conftest import live_app

    return live_app()


def _run_workers(targets, timeout_s: float = 30.0):
    """Chạy worker song song với barrier đồng bộ; propagate exception, có timeout hữu hạn (CR-24)."""
    barrier = threading.Barrier(len(targets))
    errors: list[BaseException] = []

    def _wrap(fn):
        def _run():
            try:
                barrier.wait(timeout=timeout_s)
                fn()
            except BaseException as exc:  # noqa: BLE001 - chuyển nguyên vẹn về luồng chính
                errors.append(exc)

        return _run

    threads = [threading.Thread(target=_wrap(fn), daemon=True) for fn in targets]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=timeout_s)
        assert not t.is_alive(), "worker vượt quá thời gian cho phép (deadlock?)"
    if errors:
        raise errors[0]


def _live_attempt(app, password, results: list, index: int):
    """Mỗi worker: client Flask và kết nối CSDL riêng, CSRF token thuộc phiên của chính nó."""
    client = app.test_client()
    token = _login_token(client)
    resp = _attempt(client, password=password, token=token)
    results[index] = (resp.status_code, client)


@pytest.mark.mysql_live
def test_wa04_live_01_concurrent_failures_cannot_bypass_lockout(disposable_live):
    """5 lượt sai đồng thời: đủ cả 5 lượt, bộ đếm chính xác = 5, khóa 15 phút, mật khẩu đúng sau đó bị chặn."""
    _require_live()
    from flask_app.db import query_one

    app = _live_app()
    results: list = [None] * 5
    _run_workers([lambda i=i: _live_attempt(app, f"Sai#Pass000{i}", results, i) for i in range(5)])

    assert [r[0] for r in results] == [401] * 5
    with app.app_context():
        row = query_one("SELECT failed_logins, locked_until FROM users WHERE email = %s", (LOGIN_EMAIL,))
    assert int(row["failed_logins"]) == 5
    locked_until = int(row["locked_until"])
    assert locked_until > 0
    # Mật khẩu đúng vẫn bị từ chối (401) và không tạo phiên xác thực nào.
    blocked = app.test_client()
    token = _login_token(blocked)
    status = _attempt(blocked, password=LOGIN_PASSWORD, token=token).status_code
    assert status == 401
    assert blocked.get("/tai-khoan").status_code == 302


@pytest.mark.mysql_live
def test_wa04_live_02_concurrent_success_and_failure_preserve_lockout_state(disposable_live):
    """Một lượt đúng + một lượt sai đồng thời: kết quả tuần tự hóa hợp lệ và trạng thái nhất quán."""
    _require_live()
    from flask_app.db import query_one

    app = _live_app()
    results: list = [None, None]
    _run_workers([lambda: _live_attempt(app, LOGIN_PASSWORD, results, 0),
                  lambda: _live_attempt(app, "Sai#Pass0001", results, 1)])

    codes = [r[0] for r in results]
    # Hai kết quả tuần tự hóa hợp lệ: [302, 401] (đúng trước, sai sau) hoặc [401, 302] (sai trước, đúng sau).
    assert codes in ([302, 401], [401, 302]), codes
    with app.app_context():
        row = query_one("SELECT failed_logins, locked_until FROM users WHERE email = %s", (LOGIN_EMAIL,))
        sessions = query_one("SELECT COUNT(*) AS n FROM sessions WHERE user_id = 1 AND user_id IS NOT NULL")
    ok_client = next(r[1] for r in results if r[0] == 302)
    # Cookie xác thực được phát chỉ khi transaction hoàn tất và còn hợp lệ.
    assert ok_client.get("/tai-khoan").status_code == 200
    # Chỉ số results là của worker, không phải thứ tự thực thi: xác định thứ tự qua trạng thái cuối.
    # Hai kết quả tuần tự hóa hợp lệ: (đúng sau sai -> bộ đếm 0) hoặc (sai sau đúng -> bộ đếm 1).
    final = (int(row["failed_logins"]), row["locked_until"], int(sessions["n"]))
    assert final in {(0, None, 1), (1, None, 1)}, final


@pytest.mark.mysql_live
def test_wa04_live_03_rollback_does_not_publish_cookie(disposable_live):
    """Lỗi sau khi đã thay đổi dữ liệu trong transaction: MySQL rollback thật, không cookie."""
    _require_live()
    from flask_app.db import query_one

    from flask_app.db import transaction

    app = _live_app()
    with app.app_context():
        with transaction() as conn:
            with conn.cursor() as cur:
                cur.execute("UPDATE users SET failed_logins = 3 WHERE email = %s", (LOGIN_EMAIL,))
    client = app.test_client()
    import flask_app.security.auth as auth_mod

    original = auth_mod._rotate_in_transaction

    def rollback_rotation(_cur, _user_id):
        raise RuntimeError("rotation rolled back")

    auth_mod._rotate_in_transaction = rollback_rotation
    try:
        with pytest.raises(RuntimeError):
            client.post(
                "/dang-nhap",
                data={"email": LOGIN_EMAIL, "password": LOGIN_PASSWORD, "csrf_token": _login_token(client)},
            )
    finally:
        auth_mod._rotate_in_transaction = original

    with app.app_context():
        row = query_one("SELECT failed_logins FROM users WHERE email = %s", (LOGIN_EMAIL,))
        new_sessions = query_one("SELECT COUNT(*) AS n FROM sessions WHERE user_id = 1 AND user_id IS NOT NULL")
    # Bộ đếm trước đó được giữ nguyên (reset 0 trong transaction đã bị rollback), không phiên mới.
    assert int(row["failed_logins"]) == 3
    assert int(new_sessions["n"]) == 0
    assert client.get("/tai-khoan").status_code == 302


@pytest.mark.mysql_live
def test_wa04_live_04_counter_persists_across_connections(disposable_live):
    """Bộ đếm ban đầu sạch; sau đúng 2 lượt sai, kết nối độc lập đọc chính xác = 2."""
    _require_live()
    from flask_app.db import query_one

    app = _live_app()
    with app.app_context():
        assert int(query_one("SELECT failed_logins FROM users WHERE email = %s", (LOGIN_EMAIL,))["failed_logins"]) == 0
    for i in range(2):
        client = app.test_client()
        assert _attempt(client, password=f"Sai#Pass100{i}", token=_login_token(client)).status_code == 401
    app2 = _live_app()
    with app2.app_context():
        row = query_one("SELECT failed_logins FROM users WHERE email = %s", (LOGIN_EMAIL,))
    assert int(row["failed_logins"]) == 2


@pytest.mark.mysql_live
def test_wa04_live_04_counter_persists_across_connections(disposable_live):
    _require_live()
    from flask_app.db import query_one

    app = _live_app()
    client = app.test_client()
    _attempt(client, password="Sai#Pass0001")
    app2 = _live_app()
    with app2.app_context():
        row = query_one("SELECT failed_logins FROM users WHERE email = %s", (LOGIN_EMAIL,))
    assert int(row["failed_logins"]) >= 1
