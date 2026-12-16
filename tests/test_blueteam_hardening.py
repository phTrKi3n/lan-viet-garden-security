"""Kiểm thử hồi quy phòng thủ (Blue Team) sau tích hợp 5 nhánh trên main."""
from __future__ import annotations

import importlib
import re
import sqlite3
from pathlib import Path

from flask_app import create_app
from flask_app.security.auth import safe_redirect
from scripts.tv4 import backup_restore
from tests.conftest import REPO_ROOT, _SQLiteMySQLAdapter, extract_csrf, login_as


def _extract_idempotency_key(response) -> str:
    html = response.get_data(as_text=True)
    match = re.search(r'name="idempotency_key"\s+value="([^"]+)"', html)
    assert match, "không tìm thấy idempotency_key trong form đặt hàng"
    return match.group(1)


def test_tv4_common_has_no_hardcoded_passwords_and_requires_env(monkeypatch):
    source = (REPO_ROOT / "scripts" / "tv4" / "common.py").read_text(encoding="utf-8")
    assert ("DemoRoot!" + "ChangeMe2026") not in source
    assert ("DemoApp!" + "ChangeMe2026") not in source

    monkeypatch.delenv("MYSQL_ROOT_PASSWORD", raising=False)
    monkeypatch.delenv("MYSQL_APP_PASSWORD", raising=False)
    monkeypatch.setattr("dotenv.load_dotenv", lambda *a, **k: False)
    from scripts.tv4 import common

    importlib.reload(common)
    assert common.ROOT_PASSWORD == ""
    assert common.APP_PASSWORD == ""

    try:
        try:
            common.root_connect()
        except RuntimeError as exc:
            assert "MYSQL_ROOT_PASSWORD" in str(exc)
        else:
            raise AssertionError("root_connect() phải fail-closed khi thiếu MYSQL_ROOT_PASSWORD")

        captured_cfg = {}

        def fake_connector(cfg):
            captured_cfg.update(cfg)
            return object()

        monkeypatch.setenv("MYSQL_SSL_CA", "certs/mysql/ca.pem")
        monkeypatch.setenv("MYSQL_REQUIRE_TLS", "1")
        monkeypatch.setattr("flask_app.db._default_connector", fake_connector)
        common.app_connect()
        assert captured_cfg["MYSQL_SSL_CA"] == "certs/mysql/ca.pem"
        assert captured_cfg["MYSQL_REQUIRE_TLS"] is True
    finally:
        monkeypatch.undo()
        importlib.reload(common)


def test_tv4_backup_option_file_chmod_600():
    cmd = backup_restore._WITH_OPTION_FILE
    chmod_pos = cmd.find('chmod 600 "$f";')
    printf_pos = cmd.find("printf ")
    assert chmod_pos != -1, "Thiếu chmod 600 trước khi ghi option file tạm"
    assert printf_pos != -1 and chmod_pos < printf_pos


def test_safe_redirect_blocks_open_redirect_vectors(client):
    assert safe_redirect("/san-pham?q=hoa") == "/san-pham?q=hoa"
    assert safe_redirect("/tai-khoan") == "/tai-khoan"
    for bad in (
        None,
        "",
        "//evil.com",
        "///evil.com",
        "/\\evil.com",
        "https://evil.com/phish",
        "http://127.0.0.1:9999/steal",
        "\t/gio-hang",
        "/gio-hang\r\nSet-Cookie: pwn=1",
        "javascript:alert(1)",
    ):
        assert safe_redirect(bad) == "/tai-khoan"

    login_page = client.get("/dang-nhap?next=https://evil.com/phish")
    token = extract_csrf(login_page)
    resp = client.post(
        "/dang-nhap?next=https://evil.com/phish",
        data={"email": "an.nguyen@demo.local", "password": "LanViet@An2026!", "csrf_token": token},
        follow_redirects=False,
    )
    assert resp.status_code in (302, 303)
    assert resp.headers["Location"].endswith("/tai-khoan")


def test_security_headers_corp_and_conditional_hsts(test_db_path: Path):
    def _connector(_cfg):
        return _SQLiteMySQLAdapter(test_db_path)

    http_app = create_app(
        {
            "TESTING": True,
            "DEBUG": False,
            "SECRET_KEY": "test-secret-http-app",
            "SESSION_COOKIE_SECURE": False,
            "DB_CONNECTOR": _connector,
        }
    )
    http_resp = http_app.test_client().get("/")
    assert http_resp.headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert "Strict-Transport-Security" not in http_resp.headers

    https_app = create_app(
        {
            "TESTING": True,
            "DEBUG": False,
            "SECRET_KEY": "test-secret-https-app",
            "SESSION_COOKIE_SECURE": True,
            "DB_CONNECTOR": _connector,
        }
    )
    https_resp = https_app.test_client().get("/")
    assert https_resp.headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert https_resp.headers["Strict-Transport-Security"] == "max-age=31536000; includeSubDomains"


def test_checkout_idempotency_blocks_replay(client, test_db_path: Path):
    assert login_as(client, "an.nguyen@demo.local", "LanViet@An2026!").status_code in (302, 303)
    csrf = extract_csrf(client.get("/gio-hang"))
    assert client.post("/gio-hang/them", data={"csrf_token": csrf, "product_id": 1, "quantity": 1}).status_code == 303

    cart_page = client.get("/gio-hang")
    csrf = extract_csrf(cart_page)
    idem_key = _extract_idempotency_key(cart_page)

    first = client.post(
        "/dat-hang",
        data={
            "csrf_token": csrf,
            "idempotency_key": idem_key,
            "phone": "0901234567",
            "address": "12 Nguyễn Trãi, Đà Lạt",
        },
        follow_redirects=False,
    )
    assert first.status_code == 303

    # Nạp lại giỏ hàng rồi replay đúng idempotency_key đã dùng -> phải bị chặn 409
    assert client.post("/gio-hang/them", data={"csrf_token": csrf, "product_id": 1, "quantity": 1}).status_code == 303
    replay = client.post(
        "/dat-hang",
        data={
            "csrf_token": csrf,
            "idempotency_key": idem_key,
            "phone": "0901234567",
            "address": "12 Nguyễn Trãi, Đà Lạt",
        },
        follow_redirects=False,
    )
    assert replay.status_code == 409

    # Gửi idempotency_key rỗng cũng phải bị chặn 409
    empty_key = client.post(
        "/dat-hang",
        data={
            "csrf_token": csrf,
            "idempotency_key": "",
            "phone": "0901234567",
            "address": "12 Nguyễn Trãi, Đà Lạt",
        },
        follow_redirects=False,
    )
    assert empty_key.status_code == 409

    with sqlite3.connect(test_db_path) as db:
        rows = db.execute("SELECT event FROM audit_log WHERE event = 'order_replay_blocked'").fetchall()
        assert len(rows) >= 2


def test_checkout_rate_limiter_enforces_429_with_retry_after(test_db_path: Path):
    def _connector(_cfg):
        return _SQLiteMySQLAdapter(test_db_path)

    limited_app = create_app(
        {
            "TESTING": True,
            "DEBUG": False,
            "SECRET_KEY": "test-secret-order-throttle",
            "ORDER_IP_MAX_REQUESTS": 2,
            "ORDER_IP_WINDOW_SECONDS": 60,
            "DB_CONNECTOR": _connector,
        }
    )
    c = limited_app.test_client()
    assert login_as(c, "an.nguyen@demo.local", "LanViet@An2026!").status_code in (302, 303)
    csrf = extract_csrf(c.get("/gio-hang"))
    payload = {
        "csrf_token": csrf,
        "phone": "0901234567",
        "address": "12 Nguyễn Trãi, Đà Lạt",
    }

    r1 = c.post("/dat-hang", data=payload)
    r2 = c.post("/dat-hang", data=payload)
    r3 = c.post("/dat-hang", data=payload)
    assert r1.status_code != 429
    assert r2.status_code != 429
    assert r3.status_code == 429
    assert int(r3.headers["Retry-After"]) >= 1
    assert "no-store" in r3.headers.get("Cache-Control", "")

    with sqlite3.connect(test_db_path) as db:
        rows = db.execute("SELECT event FROM audit_log WHERE event = 'order_rate_limited'").fetchall()
        assert len(rows) == 1


def test_malformed_cart_session_does_not_500(client):
    assert login_as(client, "an.nguyen@demo.local", "LanViet@An2026!").status_code in (302, 303)
    csrf = extract_csrf(client.get("/gio-hang"))
    with client.session_transaction() as sess:
        sess["cart"] = ["corrupted-not-a-dict"]

    view_resp = client.get("/gio-hang")
    assert view_resp.status_code == 200

    update_resp = client.post(
        "/gio-hang/sua",
        data={"csrf_token": csrf, "product_id": 1, "quantity": 1},
        follow_redirects=False,
    )
    assert update_resp.status_code == 404

    add_resp = client.post(
        "/gio-hang/them",
        data={"csrf_token": csrf, "product_id": 1, "quantity": 1},
        follow_redirects=False,
    )
    assert add_resp.status_code == 303
