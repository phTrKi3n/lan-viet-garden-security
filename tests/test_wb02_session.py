"""Kiểm thử WB02-01..15: phiên phía máy chủ, rotation, hết hạn, thu hồi và fail-closed (TV2-02)."""
from __future__ import annotations

import hashlib
import os
import sqlite3

import pytest

from flask_app import create_app
from flask_app.security.session import SessionStore
from tests.conftest import _SQLiteMySQLAdapter, extract_csrf, login_as

COOKIE_NAME = "session"
LOGIN_EMAIL = "an.nguyen@demo.local"
LOGIN_PASSWORD = "LanViet@An2026!"


class _Clock:
    """Đồng hồ điều khiển được để kiểm thử hết hạn mà không cần chờ thật (B.8)."""

    def __init__(self, start_ms: int = 1_800_000_000_000) -> None:
        self.now_ms = start_ms

    def __call__(self) -> int:
        return self.now_ms

    def advance(self, ms: int) -> None:
        self.now_ms += ms


def _rows(db_path, sql, params=()):
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def _make_app(db_path, clock: _Clock | None = None, **overrides):
    def _connector(_cfg):
        return _SQLiteMySQLAdapter(db_path)

    config = {
        "TESTING": True,
        "DEBUG": False,
        "SECRET_KEY": "test-secret-key-for-tv3-suite",
        "DB_CONNECTOR": _connector,
    }
    if clock is not None:
        config["SESSION_CLOCK"] = clock
    config.update(overrides)
    return create_app(config)


def _cookie_sid(cookie_header: str | None) -> str:
    assert cookie_header, "phải có cookie phiên"
    return cookie_header.split(";")[0].split("=", 1)[1]


def _stored_sids(db_path):
    return [row[0] for row in _rows(db_path, "SELECT id_hash FROM sessions")]


# WB02-01 ------------------------------------------------------------------
def test_wb02_01_sid_generated_and_stored_as_sha256(app, client, test_db_path):
    client.get("/san-pham")  # GET không cần session: không tạo row
    assert _stored_sids(test_db_path) == []
    resp = login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    assert resp.status_code == 302
    with client.session_transaction() as sess:  # đọc SID thô từ signed cookie của trình duyệt
        sid = sess["sid"]
    assert len(sid) >= 32 and " " not in sid
    stored = _stored_sids(test_db_path)
    assert stored == [hashlib.sha256(sid.encode("ascii")).hexdigest()]
    assert sid not in stored  # SID thô không bao giờ nằm trong DB


# WB02-02 ------------------------------------------------------------------
def test_wb02_02_cookie_attributes(client):
    resp = login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    cookie = resp.headers["Set-Cookie"]
    lower = cookie.lower()
    assert "httponly" in lower
    assert "samesite=strict" in lower
    assert "path=/" in lower
    assert "domain=" not in lower


# WB02-03 ------------------------------------------------------------------
def test_wb02_03_secure_cookie_in_https_profile(test_db_path):
    app = _make_app(test_db_path, SESSION_COOKIE_SECURE=True)
    client = app.test_client()
    resp = login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    assert "secure" in resp.headers["Set-Cookie"].lower()


# WB02-04 / WB02-05 ----------------------------------------------------------
def test_wb02_04_05_guest_to_authenticated_rotation(client, test_db_path):
    page = client.get("/dang-nhap")
    token = extract_csrf(page)
    # Đăng nhập sai để tạo guest session (POST cần session cho CSRF)
    client.post("/dang-nhap", data={"email": LOGIN_EMAIL, "password": "Sai#Pass123", "csrf_token": token})
    guests = _rows(test_db_path, "SELECT id_hash FROM sessions WHERE user_id IS NULL")
    assert len(guests) == 1
    guest_hash = guests[0][0]

    resp = login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    assert resp.status_code == 302
    with client.session_transaction() as sess:  # SID mới thực sự phát cho trình duyệt
        new_sid = sess["sid"]
    new_hash = hashlib.sha256(new_sid.encode("ascii")).hexdigest()
    assert new_hash != guest_hash
    # WB02-05: guest SID cũ không còn hiệu lực
    assert _rows(test_db_path, "SELECT 1 FROM sessions WHERE id_hash = ?", (guest_hash,)) == []
    authenticated = _rows(test_db_path, "SELECT id_hash FROM sessions WHERE user_id IS NOT NULL")
    assert authenticated == [(new_hash,)]


# WB02-06 ------------------------------------------------------------------
def test_wb02_06_idle_expiration(test_db_path):
    clock = _Clock()
    app = _make_app(test_db_path, clock=clock)
    client = app.test_client()
    login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    assert client.get("/tai-khoan").status_code == 200
    clock.advance(30 * 60 * 1000)  # đúng ngưỡng 30 phút -> hết hạn (boundary >=)
    resp = client.get("/tai-khoan")
    assert resp.status_code == 302
    assert "/dang-nhap" in resp.headers["Location"]


# WB02-07 ------------------------------------------------------------------
def test_wb02_07_absolute_expiration_despite_activity(test_db_path):
    clock = _Clock()
    app = _make_app(test_db_path, clock=clock)
    client = app.test_client()
    login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    # Hoạt động mỗi 29 phút (< idle 30 phút). last_seen chỉ được touch khi giá trị thời gian
    # đổi (MySQL rowcount = 0 nếu UPDATE không đổi giá trị), nên mỗi lần nhảy 29 phút vẫn hợp lệ.
    for _ in range(15):  # t = 7h15m
        clock.advance(29 * 60 * 1000)
        assert client.get("/tai-khoan").status_code == 200
    clock.advance(29 * 60 * 1000)  # t = 7h44m, vẫn còn hạn
    assert client.get("/tai-khoan").status_code == 200
    clock.advance(20 * 60 * 1000)  # t = 8h04m: vượt absolute 8h dù idle mới 20 phút
    resp = client.get("/tai-khoan")
    assert resp.status_code == 302
    assert "/dang-nhap" in resp.headers["Location"]


# WB02-08 ------------------------------------------------------------------
def test_wb02_08_replayed_cookie_after_logout_rejected(client, test_db_path):
    login_resp = login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    stolen_cookie = login_resp.headers.get("Set-Cookie").split(";")[0]
    assert client.get("/tai-khoan").status_code == 200

    logout_token = extract_csrf(client.get("/tai-khoan"))
    assert client.post("/dang-xuat", data={"csrf_token": logout_token}).status_code == 302

    # Replay cookie đã sao chép trước logout qua header Cookie (không phụ thuộc API set_cookie).
    resp = client.get("/tai-khoan", headers={"Cookie": stolen_cookie})
    assert resp.status_code == 302
    assert "/dang-nhap" in resp.headers["Location"]
    assert _rows(test_db_path, "SELECT 1 FROM sessions WHERE user_id IS NOT NULL") == []


# WB02-09 ------------------------------------------------------------------
def test_wb02_09_second_browser_login_revokes_older_session(app, test_db_path):
    first = app.test_client()
    second = app.test_client()
    login_as(first, LOGIN_EMAIL, LOGIN_PASSWORD)
    assert first.get("/tai-khoan").status_code == 200
    login_as(second, LOGIN_EMAIL, LOGIN_PASSWORD)
    assert second.get("/tai-khoan").status_code == 200
    # Phiên của trình duyệt đầu tiên bị thu hồi (single active session per user)
    resp = first.get("/tai-khoan")
    assert resp.status_code == 302
    assert "/dang-nhap" in resp.headers["Location"]
    assert len(_rows(test_db_path, "SELECT 1 FROM sessions WHERE user_id = 1")) == 1


# WB02-10 ------------------------------------------------------------------
def test_wb02_10_legacy_cookie_with_user_id_only_not_authenticated(client):
    # Mô phỏng cookie cũ từng mang user_id trực tiếp: không có SID hợp lệ trong DB -> không xác thực.
    legacy_sid = "L" * 43
    with client.session_transaction() as sess:
        sess["user_id"] = 1
        sess["sid"] = legacy_sid
    resp = client.get("/tai-khoan")
    assert resp.status_code == 302
    assert "/dang-nhap" in resp.headers["Location"]


# WB02-11 ------------------------------------------------------------------
def test_wb02_11_unknown_sid_does_not_recreate_session(client, test_db_path):
    unknown_sid = "A" * 43
    with client.session_transaction() as sess:
        sess["sid"] = unknown_sid
    before = len(_stored_sids(test_db_path))
    resp = client.get("/tai-khoan")
    assert resp.status_code == 302
    assert len(_stored_sids(test_db_path)) == before  # không tái tạo row từ SID không tồn tại


# WB02-12 ------------------------------------------------------------------
def test_wb02_12_database_unavailable_fail_closed(test_db_path):
    from pymysql.err import OperationalError

    class _BrokenAdapter:
        """Mô phỏng kết nối mất CSDL: cursor() lỗi khả dụng, các lời gọi transaction vẫn hợp lệ."""

        autocommit_mode = True

        def cursor(self):
            raise OperationalError(2003, "Can't connect to MySQL server")

        def commit(self):
            pass

        def rollback(self):
            pass

        def autocommit(self, _value):
            pass

        def close(self):
            pass

    def _connector(_cfg):
        return _BrokenAdapter()

    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret-key-for-tv3-suite",
            "DB_CONNECTOR": _connector,
        }
    )
    client = app.test_client()
    # Cookie mang SID định dạng hợp lệ nhưng CSDL không khả dụng -> 503, không fallback.
    broken_sid = "B" * 43
    with client.session_transaction() as sess:
        sess["sid"] = broken_sid
    resp = client.get("/tai-khoan")
    assert resp.status_code == 503
    assert "không khả dụng" in resp.get_data(as_text=True)


# WB02-13 ------------------------------------------------------------------
@pytest.mark.mysql_live
def test_wb02_13_concurrent_rotation_single_session_mysql(disposable_live):
    """SQLite không chứng minh khóa FOR UPDATE: bắt buộc MySQL thật (E.5, CR-24).

    Hai worker có client Flask riêng, kết nối CSDL riêng (mỗi request mở kết nối của nó),
    CSRF token thuộc phiên của chính worker, đồng bộ bằng barrier, có timeout hữu hạn và
    exception được chuyển nguyên vẹn về luồng chính.
    """
    import threading

    from flask_app.db import query_all
    from tests.conftest import live_app

    app = live_app()
    results: list = [None, None]
    errors: list[BaseException] = []
    barrier = threading.Barrier(2)
    timeout_s = 30.0

    def _worker(index: int):
        try:
            client = app.test_client()
            barrier.wait(timeout=timeout_s)
            resp = login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
            results[index] = (resp.status_code, client)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,), daemon=True) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=timeout_s)
        assert not t.is_alive(), "worker vượt quá thời gian cho phép"
    if errors:
        raise errors[0]

    assert [r[0] for r in results] == [302, 302]
    with app.app_context():
        rows = query_all("SELECT id_hash FROM sessions WHERE user_id = 1")
    assert len(rows) == 1
    # Winner của lần rotate cuối cùng vẫn dùng được phiên của nó; loser bị thu hồi -> chuyển hướng.
    statuses = sorted(r[1].get("/tai-khoan").status_code for r in results)
    assert statuses == [200, 302]


# WB02-14 ------------------------------------------------------------------
def test_wb02_14_failed_rotation_does_not_issue_authenticated_cookie(test_db_path, monkeypatch):
    """CR-20: rotation nằm trong transaction xác thực; lỗi chèn phiên rollback cả bộ đếm lẫn phiên."""
    app = _make_app(test_db_path)
    client = app.test_client()
    page = client.get("/dang-nhap")
    token = extract_csrf(page)
    # Tạo trạng thái bộ đếm trước để chứng minh rollback không reset nó.
    with sqlite3.connect(test_db_path) as conn:
        conn.execute("UPDATE users SET failed_logins = 2 WHERE id = 1")

    import flask_app.security.auth as auth_mod

    def _boom(_cur, _user_id):  # mô phỏng bước chèn phiên thất bại giữa transaction
        raise RuntimeError("session insert failed")

    monkeypatch.setattr(auth_mod, "_rotate_in_transaction", _boom)
    with pytest.raises(RuntimeError):
        client.post(
            "/dang-nhap",
            data={"email": LOGIN_EMAIL, "password": LOGIN_PASSWORD, "csrf_token": token},
        )
    # Không có authenticated session row, không có cookie xác thực mới.
    assert _rows(test_db_path, "SELECT 1 FROM sessions WHERE user_id IS NOT NULL") == []
    assert client.get("/tai-khoan").status_code == 302
    # Bộ đếm sai trước đó KHÔNG bị reset vì transaction đã rollback.
    assert _rows(test_db_path, "SELECT failed_logins FROM users WHERE id = 1") == [(2,)]


# WB02-15 ------------------------------------------------------------------
def test_wb02_15_expiration_boundary_exact():
    store = SessionStore(idle_timeout_ms=1000, absolute_timeout_ms=5000, clock=lambda: 0)
    assert not store.is_expired(created_at=0, last_seen=0, now=999)
    assert store.is_expired(created_at=0, last_seen=0, now=1000)  # idle đúng mốc >=
    assert not store.is_expired(created_at=0, last_seen=900, now=1500)  # idle 600 < 1000
    assert store.is_expired(created_at=0, last_seen=4500, now=5000)  # absolute đúng mốc >=
    assert not store.is_expired(created_at=0, last_seen=4500, now=4999)  # absolute 4999 < 5000
