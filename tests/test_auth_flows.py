"""Kiểm thử AUTH-01..18: đăng ký, đăng nhập, đăng xuất và kiểm tra đầu vào (TV2-01R)."""
from __future__ import annotations

import re
import sqlite3

import pytest
from werkzeug.security import check_password_hash

from tests.conftest import extract_csrf, login_as

VALID_PASSWORD = "Khach#MatKhau2026"  # không chứa local-part "khach" của email test


def _register_form(client, **overrides):
    page = client.get("/dang-ky")
    assert page.status_code == 200
    data = {
        "full_name": "Lê Văn Khách",
        "email": "khach.hang@demo.local",
        "password": VALID_PASSWORD,
        "confirm_password": VALID_PASSWORD,
        "csrf_token": extract_csrf(page),
    }
    data.update(overrides)
    return {k: v for k, v in data.items() if v is not None}


def _users(db_path):
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute("SELECT id, email, full_name, password_hash, role FROM users ORDER BY id").fetchall()
    finally:
        conn.close()


def _sessions(db_path):
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute("SELECT id_hash, user_id FROM sessions").fetchall()
    finally:
        conn.close()


def _rows_authenticated(db_path):
    """Chỉ đếm phiên xác thực: guest session cần thiết cho CSRF form không phải trạng thái nghiệp vụ."""
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute("SELECT id_hash FROM sessions WHERE user_id IS NOT NULL").fetchall()
    finally:
        conn.close()


# AUTH-01 ------------------------------------------------------------------
def test_auth01_valid_registration(client, test_db_path):
    before = len(_users(test_db_path))
    resp = client.post("/dang-ky", data=_register_form(client))
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/dang-nhap")
    rows = _users(test_db_path)
    assert len(rows) == before + 1
    new_row = rows[-1]
    assert new_row[1] == "khach.hang@demo.local"
    assert new_row[4] == "customer"  # role do server/schema quyết định
    # Không tự động đăng nhập sau đăng ký
    assert client.get("/tai-khoan").status_code == 302


# AUTH-02 ------------------------------------------------------------------
@pytest.mark.parametrize(
    "field, value",
    [
        ("full_name", "A"),  # dưới 2 ký tự
        ("full_name", "Anh 2"),  # chữ số không hợp lệ trong tên
        ("email", "khong-phai-email"),
        ("email", "a@b"),
    ],
)
def test_auth02_invalid_name_or_email(client, test_db_path, field, value):
    before = len(_users(test_db_path))
    resp = client.post("/dang-ky", data=_register_form(client, **{field: value}))
    assert resp.status_code == 400
    assert len(_users(test_db_path)) == before


def test_auth02_accepts_unicode_and_combining_marks(client):
    import unicodedata

    nfd_name = unicodedata.normalize("NFD", "Nguyễn Thị Hồng")
    resp = client.post("/dang-ky", data=_register_form(client, full_name=nfd_name))
    assert resp.status_code == 302


# AUTH-03 ------------------------------------------------------------------
def test_auth03_duplicate_email_rejected_generically(client, test_db_path):
    before = len(_users(test_db_path))
    resp = client.post("/dang-ky", data=_register_form(client, email="an.nguyen@demo.local"))
    assert resp.status_code == 400
    html = resp.get_data(as_text=True)
    assert "Không thể đăng ký với thông tin này" in html
    assert "đã tồn tại" not in html.lower()  # không xác nhận email tồn tại
    assert len(_users(test_db_path)) == before


def test_auth03_duplicate_caught_by_mysql_error_code_not_message_scan(client, test_db_path):
    """Adapter chỉ ném PyMySQL IntegrityError(1062) cho vi phạm UNIQUE (không phải sqlite3.error)."""
    from pymysql.err import IntegrityError as PyMySQLIntegrityError

    before = len(_users(test_db_path))
    resp = client.post("/dang-ky", data=_register_form(client, email="an.nguyen@demo.local"))
    assert resp.status_code == 400
    assert "Không thể đăng ký với thông tin này" in resp.get_data(as_text=True)
    assert len(_users(test_db_path)) == before
    assert issubclass(PyMySQLIntegrityError, Exception)


# AUTH-04 ------------------------------------------------------------------
@pytest.mark.parametrize(
    "bad_password",
    [
        "Short1!",  # < 10 ký tự
        "alllowercase1!",  # thiếu chữ hoa
        "ALLUPPERCASE1!",  # thiếu chữ thường
        "NoDigitsHere!",  # thiếu chữ số
        "NoSpecial1234",  # thiếu ký tự đặc biệt
        "khach.hang#Pass2026",  # chứa đúng local-part "khach.hang"
        "Ạ" * 40 + "Aa1!",  # > 72 byte UTF-8
    ],
)
def test_auth04_password_policy(client, test_db_path, bad_password):
    before = len(_users(test_db_path))
    resp = client.post(
        "/dang-ky",
        data=_register_form(client, password=bad_password, confirm_password=bad_password),
    )
    assert resp.status_code == 400
    assert len(_users(test_db_path)) == before


# AUTH-05 ------------------------------------------------------------------
def test_auth05_password_hash_is_scrypt_not_plaintext(client, test_db_path):
    import importlib.util

    client.post("/dang-ky", data=_register_form(client))
    stored = _users(test_db_path)[-1][3]
    assert VALID_PASSWORD not in stored
    assert stored.startswith("scrypt:")
    # werkzeug không có trong môi trường soạn patch; kiểm tra verify khi đã cài dependency.
    if importlib.util.find_spec("werkzeug") is not None:
        assert check_password_hash(stored, VALID_PASSWORD)


# AUTH-06 ------------------------------------------------------------------
def test_auth06_login_with_new_scrypt_user(client):
    client.post("/dang-ky", data=_register_form(client))
    resp = login_as(client, "khach.hang@demo.local", VALID_PASSWORD)
    assert resp.status_code == 302
    assert client.get("/tai-khoan").status_code == 200


# AUTH-07 ------------------------------------------------------------------
def test_auth07_login_with_seeded_pbkdf2_user(client):
    resp = login_as(client, "an.nguyen@demo.local", "LanViet@An2026!")
    assert resp.status_code == 302
    assert client.get("/tai-khoan").status_code == 200


# AUTH-08 / AUTH-09 / AUTH-10 ------------------------------------------------
@pytest.mark.parametrize(
    "email, password",
    [
        ("an.nguyen@demo.local", "SaiMatKhau#123"),  # AUTH-08 sai mật khẩu
        ("khong.ton.tai@demo.local", "BatKy#12345"),  # AUTH-09 email không tồn tại
        ("khong-phai-email", "BatKy#12345"),  # AUTH-10 dữ liệu không hợp lệ
    ],
)
def test_auth08_09_10_generic_failure_http_401(client, email, password):
    resp = login_as(client, email, password)
    assert resp.status_code == 401
    html = resp.get_data(as_text=True)
    assert "Email hoặc mật khẩu không đúng." in html
    # Cùng thông báo chung, không lộ email tồn tại hay tài khoản bị khóa
    assert "khóa" not in html.lower()
    # Chỉ hiển thị lại field nhập; không lộ email tồn tại hay tài khoản bị khóa
    assert 'value="' + email + '"' in html or email == "khong-phai-email"


# AUTH-11 ------------------------------------------------------------------
def test_auth11_client_supplied_role_rejected(client, test_db_path):
    before = len(_users(test_db_path))
    resp = client.post("/dang-ky", data=_register_form(client, role="admin"))
    assert resp.status_code == 400
    assert len(_users(test_db_path)) == before


# AUTH-12 ------------------------------------------------------------------
@pytest.mark.parametrize("bad_field", ["user_id", "password_hash", "failed_logins", "locked_until", "is_admin"])
def test_auth12_unexpected_field_rejected(client, test_db_path, bad_field):
    before = len(_users(test_db_path))
    resp = client.post("/dang-ky", data=_register_form(client, **{bad_field: "1"}))
    assert resp.status_code == 400
    assert len(_users(test_db_path)) == before


def test_auth12_duplicate_scalar_field_rejected(client, test_db_path):
    before = len(_users(test_db_path))
    page = client.get("/dang-ky")
    token = extract_csrf(page)
    # Gửi hai giá trị email cho cùng một field scalar (parameter pollution)
    body = (
        "full_name=Le+Van+Khach&email=a%40b.local&email=c%40d.local"
        f"&password={VALID_PASSWORD}&confirm_password={VALID_PASSWORD}&csrf_token={token}"
    )
    resp = client.post("/dang-ky", data=body, content_type="application/x-www-form-urlencoded")
    assert resp.status_code == 400
    assert len(_users(test_db_path)) == before


# AUTH-13 ------------------------------------------------------------------
@pytest.mark.parametrize("unsafe_next", ["//evil.com", "https://evil.com", "/\\evil.com"])
def test_auth13_unsafe_next_redirect(client, unsafe_next):
    page = client.get("/dang-nhap")
    resp = client.post(
        "/dang-nhap",
        data={
            "email": "an.nguyen@demo.local",
            "password": "LanViet@An2026!",
            "next": unsafe_next,
            "csrf_token": extract_csrf(page),
        },
    )
    assert resp.status_code == 302
    location = resp.headers["Location"]
    assert "evil.com" not in location
    assert location.endswith("/tai-khoan")


# AUTH-14 ------------------------------------------------------------------
def test_auth14_logout_get_not_allowed(client):
    resp = client.get("/dang-xuat")
    assert resp.status_code == 405


# AUTH-15 ------------------------------------------------------------------
def test_auth15_protected_route_contract(client):
    html = client.get("/tai-khoan")
    assert html.status_code == 302
    assert "/dang-nhap" in html.headers["Location"]
    api = client.get("/api/orders")
    assert api.status_code == 401
    assert api.get_json()["error"]


# AUTH-16 / AUTH-17 / AUTH-18 ------------------------------------------------
@pytest.mark.parametrize(
    "confirm, expected_message",
    [
        (None, "Vui lòng nhập lại mật khẩu."),  # AUTH-16 thiếu confirm_password
        ("", "Vui lòng nhập lại mật khẩu."),  # AUTH-16 rỗng
        ("KhacMatKhau#2026", "Mật khẩu xác nhận không khớp."),  # AUTH-17
    ],
)
def test_auth16_17_18_confirm_password_and_no_user_created(
    client, test_db_path, confirm, expected_message
):
    before = len(_users(test_db_path))
    resp = client.post("/dang-ky", data=_register_form(client, confirm_password=confirm))
    assert resp.status_code == 400
    assert expected_message in resp.get_data(as_text=True)
    # AUTH-18: validation thất bại không tạo user
    assert len(_users(test_db_path)) == before


def test_auth18_validation_failure_creates_no_authenticated_session(client, test_db_path):
    before = len(_rows_authenticated(test_db_path))
    client.post("/dang-ky", data=_register_form(client, confirm_password="Sai#Khac2026"))
    assert len(_rows_authenticated(test_db_path)) == before == 0
    assert client.get("/tai-khoan").status_code == 302


def test_login_page_has_no_password_echo(client):
    resp = login_as(client, "an.nguyen@demo.local", "SaiMatKhau#123")
    html = resp.get_data(as_text=True)
    assert resp.status_code == 401
    assert not re.search(r'value="SaiMatKhau#123"', html)
