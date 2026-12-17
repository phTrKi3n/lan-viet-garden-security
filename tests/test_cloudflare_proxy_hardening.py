"""Kiểm thử hồi quy lớp reverse-proxy Cloudflare Tunnel, chặn HEAD/OPTIONS, giới hạn guest session và Waitress."""
from __future__ import annotations

import re
import sqlite3
from pathlib import Path

from flask_app import create_app
from tests.conftest import _SQLiteMySQLAdapter, extract_csrf


def _rows(db_path: Path, sql: str, params=()):
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def _make_proxy_app(db_path: Path, *, trust_tunnel: bool, **overrides):
    config = {
        "TESTING": True,
        "DEBUG": False,
        "SECRET_KEY": "cf-proxy-test-secret-" + "k" * 24,
        "TRUST_CLOUDFLARE_TUNNEL": trust_tunnel,
        "DB_CONNECTOR": lambda _cfg: _SQLiteMySQLAdapter(db_path),
    }
    config.update(overrides)
    return create_app(config)


def test_default_mode_ignores_cf_connecting_ip_and_forwarded_proto(test_db_path: Path):
    app = _make_proxy_app(test_db_path, trust_tunnel=False)
    assert app.config["TRUST_CLOUDFLARE_TUNNEL"] is False
    assert app.config["SESSION_COOKIE_SECURE"] is False

    client = app.test_client()
    for i in range(5):
        page = client.get("/dang-ky", environ_base={"REMOTE_ADDR": "127.0.0.1"})
        resp = client.post(
            "/dang-ky",
            data={
                "csrf_token": extract_csrf(page),
                "full_name": "Khách Thử",
                "email": f"cf.off.{i}@example.com",
                "password": "StrongPassword#2026",
                "confirm_password": "StrongPassword#2026",
            },
            environ_base={"REMOTE_ADDR": "127.0.0.1"},
            headers={"CF-Connecting-IP": f"198.51.100.{i + 1}", "X-Forwarded-Proto": "https"},
        )
        assert resp.status_code == 302
        client.delete_cookie("session")

    page6 = client.get("/dang-ky", environ_base={"REMOTE_ADDR": "127.0.0.1"})
    blocked = client.post(
        "/dang-ky",
        data={
            "csrf_token": extract_csrf(page6),
            "full_name": "Khách Sáu",
            "email": "cf.off.6@example.com",
            "password": "StrongPassword#2026",
            "confirm_password": "StrongPassword#2026",
        },
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
        headers={"CF-Connecting-IP": "198.51.100.99", "X-Forwarded-Proto": "https"},
    )
    assert blocked.status_code == 429


def test_trusted_tunnel_isolates_cf_connecting_ip_and_records_real_audit_ip(test_db_path: Path):
    app = _make_proxy_app(test_db_path, trust_tunnel=True)
    client = app.test_client()

    # Khách A (198.51.100.10) qua loopback 127.0.0.1 dùng hết 5 lượt đăng ký -> lượt 6 bị 429
    for i in range(5):
        page = client.get(
            "/dang-ky",
            environ_base={"REMOTE_ADDR": "127.0.0.1"},
            headers={"CF-Connecting-IP": "198.51.100.10", "X-Forwarded-Proto": "https"},
        )
        resp = client.post(
            "/dang-ky",
            data={
                "csrf_token": extract_csrf(page),
                "full_name": "Khách A",
                "email": f"cf.a.{i}@example.com",
                "password": "StrongPassword#2026",
                "confirm_password": "StrongPassword#2026",
            },
            environ_base={"REMOTE_ADDR": "127.0.0.1"},
            headers={
                "CF-Connecting-IP": "198.51.100.10",
                "X-Forwarded-Proto": "https",
                "Referer": "https://localhost/dang-ky",
            },
        )
        assert resp.status_code == 302
        client.delete_cookie("session")

    page_a6 = client.get(
        "/dang-ky",
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
        headers={"CF-Connecting-IP": "198.51.100.10", "X-Forwarded-Proto": "https"},
    )
    blocked_a6 = client.post(
        "/dang-ky",
        data={
            "csrf_token": extract_csrf(page_a6),
            "full_name": "Khách A",
            "email": "cf.a.6@example.com",
            "password": "StrongPassword#2026",
            "confirm_password": "StrongPassword#2026",
        },
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
        headers={
            "CF-Connecting-IP": "198.51.100.10",
            "X-Forwarded-Proto": "https",
            "Referer": "https://localhost/dang-ky",
        },
    )
    assert blocked_a6.status_code == 429

    # Khách B (2001:db8::42) qua ::1 không bị ảnh hưởng bởi bucket của A
    page_b = client.get(
        "/dang-ky",
        environ_base={"REMOTE_ADDR": "::1"},
        headers={"CF-Connecting-IP": "2001:db8::42", "X-Forwarded-Proto": "https"},
    )
    resp_b = client.post(
        "/dang-ky",
        data={
            "csrf_token": extract_csrf(page_b),
            "full_name": "Khách B",
            "email": "cf.b@example.com",
            "password": "StrongPassword#2026",
            "confirm_password": "StrongPassword#2026",
        },
        environ_base={"REMOTE_ADDR": "::1"},
        headers={
            "CF-Connecting-IP": "2001:db8::42",
            "X-Forwarded-Proto": "https",
            "Referer": "https://localhost/dang-ky",
        },
    )
    assert resp_b.status_code == 302

    ips = {row[0] for row in _rows(test_db_path, "SELECT ip FROM audit_log")}
    assert "198.51.100.10" in ips
    assert "2001:db8::42" in ips
    assert "127.0.0.1" not in ips


def test_trusted_tunnel_rejects_non_loopback_peer_and_malformed_ip_header(test_db_path: Path):
    app = _make_proxy_app(test_db_path, trust_tunnel=True)
    client = app.test_client()

    # Non-loopback peer (203.0.113.50) KHÔNG được giả mạo CF-Connecting-IP
    for i in range(5):
        page = client.get("/dang-ky", environ_base={"REMOTE_ADDR": "203.0.113.50"})
        resp = client.post(
            "/dang-ky",
            data={
                "csrf_token": extract_csrf(page),
                "full_name": "Kẻ Giả Mạo",
                "email": f"spoof.{i}@example.com",
                "password": "StrongPassword#2026",
                "confirm_password": "StrongPassword#2026",
            },
            environ_base={"REMOTE_ADDR": "203.0.113.50"},
            headers={"CF-Connecting-IP": f"192.0.2.{i + 1}"},
        )
        assert resp.status_code == 302
        client.delete_cookie("session")

    page6 = client.get("/dang-ky", environ_base={"REMOTE_ADDR": "203.0.113.50"})
    blocked = client.post(
        "/dang-ky",
        data={
            "csrf_token": extract_csrf(page6),
            "full_name": "Kẻ Giả Mạo",
            "email": "spoof.6@example.com",
            "password": "StrongPassword#2026",
            "confirm_password": "StrongPassword#2026",
        },
        environ_base={"REMOTE_ADDR": "203.0.113.50"},
        headers={"CF-Connecting-IP": "192.0.2.99"},
    )
    assert blocked.status_code == 429

    # Header sai định dạng qua loopback bị bỏ qua và rơi về 127.0.0.1 trong audit_log
    page_bad = client.get(
        "/dang-ky",
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
        headers={"CF-Connecting-IP": "not-an-ip; DROP TABLE users", "X-Forwarded-Proto": "https"},
    )
    resp_bad = client.post(
        "/dang-ky",
        data={
            "csrf_token": extract_csrf(page_bad),
            "full_name": "Header Lỗi",
            "email": "badhdr@example.com",
            "password": "StrongPassword#2026",
            "confirm_password": "StrongPassword#2026",
        },
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
        headers={
            "CF-Connecting-IP": "not-an-ip; DROP TABLE users",
            "X-Forwarded-Proto": "https",
            "Referer": "https://localhost/dang-ky",
        },
    )
    assert resp_bad.status_code == 302
    ips = {row[0] for row in _rows(test_db_path, "SELECT ip FROM audit_log")}
    assert "127.0.0.1" in ips
    assert "not-an-ip; DROP TABLE users" not in ips


def test_trusted_tunnel_enforces_https_cookie_hsts_and_csrf_referer(test_db_path: Path):
    app = _make_proxy_app(test_db_path, trust_tunnel=True)
    assert app.config["SESSION_COOKIE_SECURE"] is True
    assert app.config["WTF_CSRF_SSL_STRICT"] is True

    client = app.test_client()
    page = client.get(
        "/dang-nhap",
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
        headers={"X-Forwarded-Proto": "https", "Host": "demo.trycloudflare.com"},
    )
    assert page.status_code == 200
    assert page.headers["Strict-Transport-Security"] == "max-age=31536000; includeSubDomains"
    assert "Secure" in page.headers.get("Set-Cookie", "")

    csrf_token = extract_csrf(page)
    # Cross-origin Referer bị WTF_CSRF_SSL_STRICT chặn 400 khi wsgi.url_scheme đã là https
    cross_origin = client.post(
        "/dang-nhap",
        data={"csrf_token": csrf_token, "email": "an.nguyen@demo.local", "password": "wrong"},
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
        headers={
            "X-Forwarded-Proto": "https",
            "Host": "demo.trycloudflare.com",
            "Referer": "https://evil.example/dang-nhap",
        },
    )
    assert cross_origin.status_code == 400


def test_head_options_and_guest_session_rate_limit(test_db_path: Path):
    app = _make_proxy_app(
        test_db_path,
        trust_tunnel=True,
        GUEST_SESSION_IP_MAX_REQUESTS=3,
        GUEST_SESSION_IP_WINDOW_SECONDS=900,
    )
    client = app.test_client()

    # HEAD và OPTIONS không tạo bản ghi sessions và không phát Set-Cookie
    for _ in range(4):
        r_head = client.head("/dang-nhap", environ_base={"REMOTE_ADDR": "127.0.0.1"})
        assert r_head.status_code == 200
        assert "Set-Cookie" not in r_head.headers

        r_opt = client.options("/dang-nhap", environ_base={"REMOTE_ADDR": "127.0.0.1"})
        assert r_opt.status_code == 204
        assert "GET" in r_opt.headers.get("Allow", "")
        assert "Set-Cookie" not in r_opt.headers

    assert _rows(test_db_path, "SELECT COUNT(*) FROM sessions")[0][0] == 0

    # 3 lượt GET cookie-less đầu tiên được phép -> 3 row; lượt thứ 4 bị 429 và không chèn row
    saved_cookie = None
    for idx in range(3):
        r_get = client.get(
            "/dang-nhap",
            environ_base={"REMOTE_ADDR": "127.0.0.1"},
            headers={"CF-Connecting-IP": "198.51.100.77", "X-Forwarded-Proto": "https"},
        )
        assert r_get.status_code == 200
        if idx == 0:
            saved_cookie = r_get.headers["Set-Cookie"].split(";", 1)[0]
        client.delete_cookie("session")

    assert _rows(test_db_path, "SELECT COUNT(*) FROM sessions")[0][0] == 3

    blocked_get = client.get(
        "/dang-nhap",
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
        headers={"CF-Connecting-IP": "198.51.100.77", "X-Forwarded-Proto": "https"},
    )
    assert blocked_get.status_code == 429
    assert blocked_get.headers.get("Retry-After")
    assert _rows(test_db_path, "SELECT COUNT(*) FROM sessions")[0][0] == 3

    # Trình duyệt đã có session cookie hợp lệ vẫn truy cập bình thường
    existing_client = app.test_client(use_cookies=False)
    existing_session = existing_client.get(
        "/dang-nhap",
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
        headers={"CF-Connecting-IP": "198.51.100.77", "X-Forwarded-Proto": "https", "Cookie": saved_cookie},
    )
    assert existing_session.status_code == 200


def test_run_py_uses_waitress_by_default(monkeypatch):
    import waitress
    import run as run_mod

    captured = {}

    def fake_serve(app_arg, **kwargs):
        captured["app"] = app_arg
        captured["kwargs"] = kwargs

    monkeypatch.setenv("USE_WAITRESS", "1")
    monkeypatch.setattr(waitress, "serve", fake_serve)
    run_mod.serve_app(run_mod.app, "127.0.0.1", 5000)

    assert captured["app"] is run_mod.app
    assert captured["kwargs"]["host"] == "127.0.0.1"
    assert captured["kwargs"]["port"] == 5000
    assert captured["kwargs"]["ident"] == "LanViet"
    assert captured["kwargs"]["max_request_body_size"] == 16 * 1024
