"""Kiểm thử WA02-01..12: CSRF toàn cục, token gắn với phiên phía máy chủ (TV2-03)."""
from __future__ import annotations

import sqlite3

import pytest

from flask_app import create_app
from tests.conftest import _SQLiteMySQLAdapter, extract_csrf, login_as

LOGIN_EMAIL = "an.nguyen@demo.local"
LOGIN_PASSWORD = "LanViet@An2026!"
REGISTER_EMAIL = "csrf.khach@demo.local"
VALID_PASSWORD = "Manh#Pass2026x"


def _rows(db_path, sql, params=()):
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def _login_token(client):
    return extract_csrf(client.get("/dang-nhap"))


def _register_data(token, **overrides):
    data = {
        "full_name": "Phạm Csrf",
        "email": REGISTER_EMAIL,
        "password": VALID_PASSWORD,
        "confirm_password": VALID_PASSWORD,
        "csrf_token": token,
    }
    data.update(overrides)
    return data


# WA02-01 ------------------------------------------------------------------
def test_wa02_01_valid_token_accepted(client):
    resp = client.post("/dang-ky", data=_register_data(_login_token(client)))
    assert resp.status_code == 302


# WA02-02 ------------------------------------------------------------------
def test_wa02_02_missing_token_rejected(client, test_db_path):
    before = len(_rows(test_db_path, "SELECT 1 FROM users"))
    data = _register_data("tam")
    data.pop("csrf_token")
    resp = client.post("/dang-ky", data=data)
    assert resp.status_code == 400
    assert len(_rows(test_db_path, "SELECT 1 FROM users")) == before


# WA02-03 ------------------------------------------------------------------
def test_wa02_03_invalid_token_rejected(client, test_db_path):
    before = len(_rows(test_db_path, "SELECT 1 FROM users"))
    resp = client.post("/dang-ky", data=_register_data("khong-phai-token"))
    assert resp.status_code == 400
    assert len(_rows(test_db_path, "SELECT 1 FROM users")) == before


# WA02-04 ------------------------------------------------------------------
def test_wa02_04_foreign_session_token_rejected(app, test_db_path):
    browser_a = app.test_client()
    browser_b = app.test_client()
    token_a = _login_token(browser_a)
    _login_token(browser_b)  # B có cookie/phiên riêng
    before = len(_rows(test_db_path, "SELECT 1 FROM users"))
    resp = browser_b.post("/dang-ky", data=_register_data(token_a))
    assert resp.status_code == 400
    assert len(_rows(test_db_path, "SELECT 1 FROM users")) == before


# WA02-05 ------------------------------------------------------------------
def test_wa02_05_pre_login_token_invalid_after_rotation(client):
    pre_login_token = _login_token(client)
    assert login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD).status_code == 302
    resp = client.post("/dang-ky", data=_register_data(pre_login_token))
    assert resp.status_code == 400


# WA02-06 ------------------------------------------------------------------
def test_wa02_06_revoked_session_token_rejected(client, test_db_path):
    login_resp = login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    stolen_cookie = login_resp.headers.get("Set-Cookie").split(";")[0]

    account_token = extract_csrf(client.get("/tai-khoan"))
    assert client.post("/dang-xuat", data={"csrf_token": account_token}).status_code == 302

    # Replay cookie cũ + token cũ sau khi phiên đã bị thu hồi
    resp = client.post(
        "/dang-xuat", data={"csrf_token": account_token}, headers={"Cookie": stolen_cookie}
    )
    assert resp.status_code == 400
    assert _rows(test_db_path, "SELECT 1 FROM sessions WHERE user_id IS NOT NULL") == []


# WA02-07 ------------------------------------------------------------------
def test_wa02_07_expired_token_rejected(test_db_path):
    class _Clock:
        now = 1_800_000_000_000

        def __call__(self):
            return self.now

    clock = _Clock()

    def _connector(_cfg):
        return _SQLiteMySQLAdapter(test_db_path)

    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret-key-for-tv3-suite",
            "DB_CONNECTOR": _connector,
            "SESSION_CLOCK": clock,
        }
    )
    client = app.test_client()
    token = _login_token(client)
    clock.now += 31 * 60 * 1000  # vượt idle timeout -> phiên hết hạn
    resp = client.post("/dang-ky", data=_register_data(token))
    assert resp.status_code == 400


# WA02-08 ------------------------------------------------------------------
def test_wa02_08_rejected_registration_creates_no_user(client, test_db_path):
    before = len(_rows(test_db_path, "SELECT 1 FROM users"))
    client.post("/dang-ky", data=_register_data("sai-token"))
    assert len(_rows(test_db_path, "SELECT 1 FROM users")) == before


# WA02-09 ------------------------------------------------------------------
def test_wa02_09_rejected_login_creates_no_authenticated_session(client, test_db_path):
    token = _login_token(client)
    resp = client.post(
        "/dang-nhap",
        data={"email": LOGIN_EMAIL, "password": LOGIN_PASSWORD, "csrf_token": "sai-token"},
    )
    assert resp.status_code == 400
    assert _rows(test_db_path, "SELECT 1 FROM sessions WHERE user_id IS NOT NULL") == []
    assert client.get("/tai-khoan").status_code == 302
    assert token  # token hợp lệ vẫn tồn tại cho request sau


# WA02-10 ------------------------------------------------------------------
def test_wa02_10_rejected_logout_keeps_valid_session(client, test_db_path):
    login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    resp = client.post("/dang-xuat", data={"csrf_token": "sai-token"})
    assert resp.status_code == 400
    assert len(_rows(test_db_path, "SELECT 1 FROM sessions WHERE user_id IS NOT NULL")) == 1
    assert client.get("/tai-khoan").status_code == 200


# WA02-11 ------------------------------------------------------------------
@pytest.mark.parametrize(
    "path, expected_action",
    [
        ("/dang-nhap", 'action="/dang-nhap"'),
        ("/dang-ky", 'action="/dang-ky"'),
    ],
)
def test_wa02_11_login_register_forms_have_hidden_token(client, path, expected_action):
    import re

    html = client.get(path).get_data(as_text=True)
    assert expected_action in html
    assert re.search(r'name="csrf_token" value="[^"]+"', html)


def test_wa02_11_logout_form_has_hidden_token(client):
    login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    html = client.get("/tai-khoan").get_data(as_text=True)
    assert 'action="/dang-xuat"' in html
    assert 'name="csrf_token"' in html


# WA02-12 ------------------------------------------------------------------
def test_wa02_12_global_csrf_enabled(app):
    from flask_wtf.csrf import CSRFProtect

    assert any(isinstance(ext, CSRFProtect) for ext in app.extensions.values())
    assert app.config.get("WTF_CSRF_ENABLED", True) is not False
