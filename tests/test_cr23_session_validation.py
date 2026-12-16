"""CR-23: biên xác thực phiên có thẩm quyền - hết hạn xảy ra GIỮA lookup và xác thực."""
from __future__ import annotations

import hashlib
import sqlite3

from flask_app import create_app
from tests.conftest import _SQLiteMySQLAdapter, extract_csrf, login_as

LOGIN_EMAIL = "an.nguyen@demo.local"
LOGIN_PASSWORD = "LanViet@An2026!"


class _Clock:
    def __init__(self, now_ms: int = 1_800_000_000_000):
        self.now_ms = now_ms

    def __call__(self) -> int:
        return self.now_ms


def _app(test_db_path, clock):
    return create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret-key-for-tv3-suite",
            "SESSION_CLOCK": clock,
            "DB_CONNECTOR": lambda _cfg: _SQLiteMySQLAdapter(str(test_db_path)),
        }
    )


def _authenticated_sid(client) -> str:
    with client.session_transaction() as sess:
        return sess["sid"]


def _session_row(test_db_path, sid):
    id_hash = hashlib.sha256(sid.encode("ascii")).hexdigest()
    with sqlite3.connect(test_db_path) as conn:
        return conn.execute("SELECT last_seen FROM sessions WHERE id_hash = ?", (id_hash,)).fetchone()


def test_cr23_expiry_between_lookup_and_validation_not_refreshed(test_db_path, monkeypatch):
    """Phiên còn hạn khi đầu request nhưng hết hạn trước khi xác thực có khóa -> bị từ chối.

    Đồng hồ chỉ nhảy vượt ngưỡng idle ở lần đọc thứ hai (sau khi đã khóa row): nếu code dùng mốc
    trước khóa, phiên sẽ bị làm mới sai và test thất bại vì last_seen tăng.
    """
    clock = _Clock(1_000_000)
    app = _app(test_db_path, clock)
    client = app.test_client()
    login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    sid = _authenticated_sid(client)
    before = _session_row(test_db_path, sid)

    import flask_app.security.session as session_mod

    real_validate = session_mod._validate_session_row
    reads = {"n": 0}

    def _expire_midway(id_hash, store):
        reads["n"] += 1
        if reads["n"] == 1:
            clock.now_ms += app.config["SESSION_IDLE_TIMEOUT_MS"]  # vượt ngưỡng giữa request
        return real_validate(id_hash, store)

    monkeypatch.setattr(session_mod, "_validate_session_row", _expire_midway)
    resp = client.get("/tai-khoan")
    assert resp.status_code == 302
    assert "/dang-nhap" in resp.headers["Location"]
    # Không refresh: row bị dọn hoặc giữ nguyên mốc cũ.
    after = _session_row(test_db_path, sid)
    assert after in (None, before)


def test_cr23_same_timestamp_request_remains_valid(test_db_path):
    clock = _Clock(2_000_000)
    app = _app(test_db_path, clock)
    client = app.test_client()
    login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    sid = _authenticated_sid(client)
    first = _session_row(test_db_path, sid)[0]
    assert client.get("/tai-khoan").status_code == 200  # cùng mili-giây
    assert _session_row(test_db_path, sid)[0] == first


def test_cr23_never_moves_last_seen_backwards(test_db_path):
    clock = _Clock(5_000_000)
    app = _app(test_db_path, clock)
    client = app.test_client()
    login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    sid = _authenticated_sid(client)
    id_hash = hashlib.sha256(sid.encode("ascii")).hexdigest()
    # Request khác đã ghi mốc tương lai (trong hạn tuyệt đối): không được lùi về now.
    future = clock.now_ms + 1000
    with sqlite3.connect(test_db_path) as conn:
        conn.execute("UPDATE sessions SET last_seen = ? WHERE id_hash = ?", (future, id_hash))
    assert client.get("/tai-khoan").status_code == 200
    assert _session_row(test_db_path, sid)[0] == future


def test_cr23_missing_row_does_not_authenticate(test_db_path):
    clock = _Clock(6_000_000)
    app = _app(test_db_path, clock)
    client = app.test_client()
    login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    sid = _authenticated_sid(client)
    id_hash = hashlib.sha256(sid.encode("ascii")).hexdigest()
    with sqlite3.connect(test_db_path) as conn:
        conn.execute("DELETE FROM sessions WHERE id_hash = ?", (id_hash,))
    resp = client.get("/tai-khoan")
    assert resp.status_code == 302
    assert _session_row(test_db_path, sid) is None  # không tái tạo


def test_cr23_db_outage_fails_closed(test_db_path):
    from pymysql.err import OperationalError

    class _Broken:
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

    app = create_app(
        {"TESTING": True, "SECRET_KEY": "test-secret-key-for-tv3-suite", "DB_CONNECTOR": lambda _cfg: _Broken()}
    )
    client = app.test_client()
    with client.session_transaction() as sess:
        sess["sid"] = "B" * 43
    assert client.get("/tai-khoan").status_code == 503


def test_cr23_programming_error_not_swallowed(test_db_path, monkeypatch):
    """Lỗi lập trình (không phải lỗi khả dụng) phải nổi lên, không bị biến thành 503/302."""
    import flask_app.security.session as session_mod

    app = _app(test_db_path, _Clock(7_000_000))
    client = app.test_client()
    login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)

    def _boom(_id_hash, _store):
        raise ValueError("bug lập trình")

    monkeypatch.setattr(session_mod, "_validate_session_row", _boom)
    app.config["PROPAGATE_EXCEPTIONS"] = True
    try:
        client.get("/tai-khoan")
    except ValueError:
        raised = True
    else:  # pragma: no cover
        raised = False
    assert raised


def test_cr23_csrf_token_from_kept_for_register_flow(test_db_path):
    """Hồi quy: CSRF token của phiên khách vẫn hợp lệ với biên xác thực mới."""
    app = _app(test_db_path, _Clock())
    client = app.test_client()
    token = extract_csrf(client.get("/dang-ky"))
    resp = client.post(
        "/dang-ky",
        data={
            "full_name": "Khách Hồi Quy",
            "email": "cr23@demo.local",
            "password": "Manh#Pass2026x",
            "confirm_password": "Manh#Pass2026x",
            "csrf_token": token,
        },
    )
    assert resp.status_code in (200, 302)
    with sqlite3.connect(test_db_path) as conn:
        created = conn.execute("SELECT 1 FROM users WHERE email = 'cr23@demo.local'").fetchone()
    assert created is not None
