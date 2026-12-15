"""Kiểm thử chính sách hết hạn CSRF (CR-09) và opt-in MySQL live (CR-11)."""
from __future__ import annotations

import sqlite3

import pytest

from flask_app import create_app
from tests.conftest import _SQLiteMySQLAdapter, _init_sqlite_test_db, extract_csrf, login_as

LOGIN_EMAIL = "an.nguyen@demo.local"
LOGIN_PASSWORD = "LanViet@An2026!"
VALID_PASSWORD = "Manh#Pass2026x"


class _Clock:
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


def _make_app(db_path, clock: _Clock, **overrides):
    def _connector(_cfg):
        return _SQLiteMySQLAdapter(db_path)

    config = {
        "TESTING": True,
        "SECRET_KEY": "test-secret-key-for-tv3-suite",
        "DB_CONNECTOR": _connector,
        "SESSION_CLOCK": clock,
    }
    config.update(overrides)
    return create_app(config)


def _register_data(token):
    return {
        "full_name": "Đỗ Csrf",
        "email": "csrf.clock@demo.local",
        "password": VALID_PASSWORD,
        "confirm_password": VALID_PASSWORD,
        "csrf_token": token,
    }


# 1. Token hợp lệ, phiên còn hiệu lực -> chấp nhận --------------------------------
def test_cr09_01_valid_token_active_session(test_db_path):
    clock = _Clock()
    app = _make_app(test_db_path, clock)
    client = app.test_client()
    token = extract_csrf(client.get("/dang-ky"))
    clock.advance(10 * 60 * 1000)  # 10 phút: token (30') và phiên (idle 30') đều còn hạn
    resp = client.post("/dang-ky", data=_register_data(token))
    assert resp.status_code == 302
    assert _rows(test_db_path, "SELECT 1 FROM users WHERE email = 'csrf.clock@demo.local'")


# 2. Token hết hạn (30'), phiên vẫn hiệu lực -> từ chối ---------------------------
def _sign_csrf_token(secret: str, seed: str, timestamp: float) -> str:
    """Ký token CSRF bằng CHÍNH cơ chế thật của Flask-WTF, với timestamp chỉ định.

    Không mock validate: token là token itsdangerous hợp lệ thật, chỉ mang mốc thời gian cũ.
    """
    from itsdangerous import URLSafeTimedSerializer
    from itsdangerous.timed import TimestampSigner

    signer = URLSafeTimedSerializer(secret, salt="wtf-csrf-token")
    # Ghép payload giống hệt Serializer.dumps() nhưng chèn timestamp chỉ định vào TimestampSigner.
    payload = signer.dump_payload(seed)
    ts_signer = TimestampSigner(signer.secret_keys, salt=signer.salt)
    # itsdangerous mới bỏ tham số timestamp của sign(): cố định mốc qua get_timestamp.
    ts_signer.get_timestamp = lambda: int(timestamp)
    return ts_signer.sign(payload).decode("utf-8")


def test_cr09_02_expired_token_active_session(test_db_path):
    import hashlib

    clock = _Clock()
    app = _make_app(test_db_path, clock)
    client = app.test_client()
    client.get("/dang-ky")  # tạo guest session + seed
    with client.session_transaction() as sess:
        sid = sess["sid"]
        seed = sess["_lv_csrf_seed"]
    id_hash = hashlib.sha256(sid.encode("ascii")).hexdigest()
    row = _rows(test_db_path, "SELECT created_at, last_seen, csrf_token FROM sessions WHERE id_hash = ?", (id_hash,))
    assert len(row) == 1 and row[0][2] == seed
    created_at, last_seen, _ = row[0]

    # Token ký thật với timestamp 31 phút trước, còn cookie + session vẫn ở hiện tại.
    old_token = _sign_csrf_token(app.config["SECRET_KEY"], seed, clock.now_ms / 1000 - 31 * 60)
    users_before = _rows(test_db_path, "SELECT 1 FROM users")
    resp = client.post("/dang-ky", data=_register_data(old_token))
    assert resp.status_code == 400
    assert _rows(test_db_path, "SELECT 1 FROM users") == users_before

    # a) Cookie ký của trình duyệt vẫn hợp lệ (đọc được SID như cũ).
    with client.session_transaction() as sess_after:
        assert sess_after["sid"] == sid
    # b) Session phía máy chủ vẫn còn và chưa hết hạn.
    store = app.extensions["session_store"]
    assert not store.is_expired(created_at, last_seen, clock.now_ms)
    # c) Từ chối đúng vì tuổi token, và thông điệp nói rõ.
    assert "CSRF đã hết hạn" in resp.get_data(as_text=True)
    # d) Token mới (cùng seed, timestamp hiện tại) dùng được.
    fresh = extract_csrf(client.get("/dang-ky"))
    assert _rows(test_db_path, "SELECT 1 FROM users") == users_before
    assert client.post("/dang-ky", data=_register_data(fresh)).status_code == 302


# 3. Token còn hạn nhưng phiên hết hạn -> từ chối ---------------------------------
def test_cr09_03_valid_token_expired_session(test_db_path):
    clock = _Clock()
    # idle timeout 5 phút (< 30 phút của token) để tách biệt rõ nguyên nhân từ chối.
    app = _make_app(test_db_path, clock, SESSION_IDLE_TIMEOUT_MS=5 * 60 * 1000)
    client = app.test_client()
    token = extract_csrf(client.get("/dang-ky"))
    clock.advance(6 * 60 * 1000)  # phiên hết hạn, token vẫn còn hạn
    users_before = _rows(test_db_path, "SELECT 1 FROM users")
    resp = client.post("/dang-ky", data=_register_data(token))
    assert resp.status_code == 400
    assert _rows(test_db_path, "SELECT 1 FROM users") == users_before


# 4. Token còn hạn nhưng phiên bị thu hồi -> từ chối ------------------------------
def test_cr09_04_valid_token_revoked_session(test_db_path):
    clock = _Clock()
    app = _make_app(test_db_path, clock)
    client = app.test_client()
    login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    revoked_token = extract_csrf(client.get("/tai-khoan"))
    assert client.post("/dang-xuat", data={"csrf_token": revoked_token}).status_code == 302
    users_before = _rows(test_db_path, "SELECT 1 FROM users")
    resp = client.post("/dang-xuat", data={"csrf_token": revoked_token})
    assert resp.status_code == 400
    assert _rows(test_db_path, "SELECT 1 FROM users") == users_before


# 5. Token của phiên khác -> từ chối ----------------------------------------------
def test_cr09_05_token_from_another_session(test_db_path):
    clock = _Clock()
    app = _make_app(test_db_path, clock)
    a = app.test_client()
    b = app.test_client()
    token_a = extract_csrf(a.get("/dang-ky"))
    extract_csrf(b.get("/dang-ky"))  # B có phiên riêng
    users_before = _rows(test_db_path, "SELECT 1 FROM users")
    resp = b.post("/dang-ky", data=_register_data(token_a))
    assert resp.status_code == 400
    assert _rows(test_db_path, "SELECT 1 FROM users") == users_before


# 6. Token sinh trước rotation -> từ chối -----------------------------------------
def test_cr09_06_token_before_rotation(test_db_path):
    clock = _Clock()
    app = _make_app(test_db_path, clock)
    client = app.test_client()
    pre_login_token = extract_csrf(client.get("/dang-nhap"))
    assert login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD).status_code == 302
    users_before = _rows(test_db_path, "SELECT 1 FROM users")
    resp = client.post("/dang-ky", data=_register_data(pre_login_token))
    assert resp.status_code == 400
    assert _rows(test_db_path, "SELECT 1 FROM users") == users_before


# Reload form hợp lệ -> nhận token mới, dùng được ---------------------------------
def test_cr09_reload_form_gets_fresh_usable_token(test_db_path):
    clock = _Clock()
    app = _make_app(test_db_path, clock)
    client = app.test_client()
    old_token = extract_csrf(client.get("/dang-ky"))
    clock.advance(1800 * 1000)  # 30 phút: token cũ hết hạn
    new_token = extract_csrf(client.get("/dang-ky"))  # reload form -> token mới
    assert new_token != old_token
    resp = client.post("/dang-ky", data=_register_data(new_token))
    assert resp.status_code == 302


# CR-11: opt-in MySQL live ------------------------------------------------------
def test_cr11_no_opt_in_means_no_mysql_connection(monkeypatch):
    from tests.conftest import mysql_is_reachable

    monkeypatch.delenv("TV2_ALLOW_MYSQL_LIVE", raising=False)
    # Kể cả khi đã cấu hình đầy đủ connection settings: chưa opt-in thì không kết nối.
    for key, value in {
        "MYSQL_HOST": "127.0.0.1",
        "MYSQL_USER": "someone",
        "MYSQL_PASSWORD": "secret",
        "MYSQL_DATABASE": "lan_viet_garden",
    }.items():
        monkeypatch.setenv(key, value)
    assert mysql_is_reachable() is False


def test_cr11_opt_in_without_connection_settings_fails_closed(monkeypatch):
    from tests.conftest import mysql_is_reachable

    monkeypatch.setenv("TV2_ALLOW_MYSQL_LIVE", "1")
    for key in ("MYSQL_HOST", "MYSQL_USER", "MYSQL_PASSWORD", "MYSQL_DATABASE"):
        monkeypatch.delenv(key, raising=False)
    assert mysql_is_reachable() is False


def test_cr11_marker_alone_does_not_connect(monkeypatch):
    """Marker mysql_live chỉ là nhóm test; không tự mở kết nối nếu thiếu opt-in."""
    from tests.conftest import mysql_is_reachable

    monkeypatch.delenv("TV2_ALLOW_MYSQL_LIVE", raising=False)
    assert mysql_is_reachable() is False


def test_cr11_default_pytest_addopts_deselects_mysql_live():
    from tests.conftest import REPO_ROOT

    ini = (REPO_ROOT / "pytest.ini").read_text(encoding="utf-8")
    assert '-m "not mysql_live"' in ini
