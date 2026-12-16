"""Kiểm thử hoàn thiện tính năng Web (responsive nav, /about-us, /lien-he, lọc sản phẩm, thanh toán mô phỏng)."""
from __future__ import annotations

import re
import sqlite3
from pathlib import Path

from flask_app import create_app
from tests.conftest import REPO_ROOT, _SQLiteMySQLAdapter, extract_csrf, login_as


def test_about_page_and_header_navigation(client):
    resp = client.get("/about-us")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Câu chuyện Lan Việt Garden" in html
    assert 'href="/san-pham"' in html
    assert 'href="/about-us"' in html
    assert 'href="/lien-he"' in html


def test_mobile_nav_css_no_longer_hides_links():
    css = (REPO_ROOT / "flask_app" / "static" / "css" / "global.css").read_text(encoding="utf-8")
    media_match = re.search(r"@media\s*\(max-width:\s*880px\)\s*\{(.+)", css, re.DOTALL)
    assert media_match, "Thiếu rule responsive @media (max-width: 880px)"
    media_section = media_match.group(1)
    nav_rule = re.search(r"\.nav\s*\{([^}]+)\}", media_section)
    assert nav_rule, "Thiếu rule .nav trong media query"
    assert "display: none" not in nav_rule.group(1)
    assert "display: flex" in nav_rule.group(1)


def test_contact_page_csrf_validation_xss_and_persist(client, test_db_path: Path):
    get_resp = client.get("/lien-he")
    assert get_resp.status_code == 200
    csrf = extract_csrf(get_resp)

    # Thiếu CSRF -> 400
    assert (
        client.post(
            "/lien-he",
            data={"name": "Khách Hàng", "email": "khach@example.com", "message": "Tôi muốn tư vấn lan hồ điệp."},
        ).status_code
        == 400
    )

    # Email sai định dạng + payload XSS trong tên -> 400 và tự escape
    bad_resp = client.post(
        "/lien-he",
        data={
            "csrf_token": csrf,
            "name": "<script>alert(1)</script>",
            "email": "not-an-email",
            "message": "Nội dung hợp lệ dài hơn mười ký tự.",
        },
    )
    assert bad_resp.status_code == 400
    bad_html = bad_resp.get_data(as_text=True)
    assert "<script>alert(1)</script>" not in bad_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in bad_html

    # Tin nhắn quá ngắn -> 400
    short_resp = client.post(
        "/lien-he",
        data={"csrf_token": csrf, "name": "Nguyễn An", "email": "an@example.com", "message": "Ngắn"},
    )
    assert short_resp.status_code == 400

    # Gửi hợp lệ -> lưu vào contact_messages + ghi audit_log
    ok_resp = client.post(
        "/lien-he",
        data={
            "csrf_token": csrf,
            "name": "Nguyễn Thị Lan",
            "email": "LAN@Example.com",
            "message": "Xin báo giá 10 chậu Hồ điệp Trắng Ngọc giao tại Đà Lạt.",
        },
    )
    assert ok_resp.status_code == 200
    assert "Cảm ơn bạn đã liên hệ" in ok_resp.get_data(as_text=True)

    with sqlite3.connect(test_db_path) as db:
        row = db.execute("SELECT name, email, message FROM contact_messages").fetchone()
        assert row == (
            "Nguyễn Thị Lan",
            "lan@example.com",
            "Xin báo giá 10 chậu Hồ điệp Trắng Ngọc giao tại Đà Lạt.",
        )
        audit = db.execute("SELECT event FROM audit_log WHERE event = 'contact_submitted'").fetchone()
        assert audit is not None


def test_contact_rate_limiter_enforces_429(test_db_path: Path):
    def _connector(_cfg):
        return _SQLiteMySQLAdapter(test_db_path)

    app = create_app(
        {
            "TESTING": True,
            "DEBUG": False,
            "SECRET_KEY": "test-contact-rate-limit",
            "CONTACT_IP_MAX_REQUESTS": 2,
            "CONTACT_IP_WINDOW_SECONDS": 60,
            "DB_CONNECTOR": _connector,
        }
    )
    c = app.test_client()
    csrf = extract_csrf(c.get("/lien-he"))
    payload = {
        "csrf_token": csrf,
        "name": "Trần Minh",
        "email": "minh@example.com",
        "message": "Cần tư vấn cách tưới lan Dendro vào mùa mưa.",
    }
    assert c.post("/lien-he", data=payload).status_code == 200
    assert c.post("/lien-he", data=payload).status_code == 200
    r3 = c.post("/lien-he", data=payload)
    assert r3.status_code == 429
    assert int(r3.headers["Retry-After"]) >= 1

    with sqlite3.connect(test_db_path) as db:
        audit = db.execute("SELECT event FROM audit_log WHERE event = 'contact_rate_limited'").fetchone()
        assert audit is not None


def test_catalog_filter_by_species_and_sort_price(client):
    sp_resp = client.get("/san-pham", query_string={"species": "Hồ điệp"})
    assert sp_resp.status_code == 200
    sp_html = sp_resp.get_data(as_text=True)
    assert "Hồ điệp Trắng Ngọc" in sp_html
    assert "Hồ điệp Tím Hoàng Gia" in sp_html
    assert "Dendro Hồng Phấn" not in sp_html

    asc_resp = client.get("/san-pham", query_string={"sort": "price_asc"})
    assert asc_resp.status_code == 200
    asc_html = asc_resp.get_data(as_text=True)
    assert asc_html.index("Dendro Hồng Phấn") < asc_html.index("Hồ điệp Tím Hoàng Gia")

    desc_resp = client.get("/san-pham", query_string={"sort": "price_desc"})
    assert desc_resp.status_code == 200
    desc_html = desc_resp.get_data(as_text=True)
    assert desc_html.index("Hồ điệp Tím Hoàng Gia") < desc_html.index("Dendro Hồng Phấn")

    bad_sort = client.get("/san-pham", query_string={"sort": "price DESC; DROP TABLE products"})
    assert bad_sort.status_code == 400


def test_checkout_simulated_payment_methods(client):
    assert login_as(client, "an.nguyen@demo.local", "LanViet@An2026!").status_code in (302, 303)
    csrf = extract_csrf(client.get("/gio-hang"))
    assert client.post("/gio-hang/them", data={"csrf_token": csrf, "product_id": 1, "quantity": 1}).status_code == 303

    # Từ chối phương thức không hợp lệ
    bad_pay = client.post(
        "/dat-hang",
        data={
            "csrf_token": csrf,
            "phone": "0901234567",
            "address": "12 Nguyễn Trãi, Đà Lạt",
            "payment_method": "credit_card",
        },
        follow_redirects=False,
    )
    assert bad_pay.status_code == 400

    # Đặt hàng với chuyển khoản mô phỏng QR
    ok_bank = client.post(
        "/dat-hang",
        data={
            "csrf_token": csrf,
            "phone": "0901234567",
            "address": "12 Nguyễn Trãi, Đà Lạt",
            "payment_method": "bank_transfer",
            "note": "Giao giờ hành chính",
        },
        follow_redirects=False,
    )
    assert ok_bank.status_code == 303
    detail = client.get(ok_bank.location)
    assert detail.status_code == 200
    detail_html = detail.get_data(as_text=True)
    assert "Chuyển khoản ngân hàng (mô phỏng QR)" in detail_html
    assert "Hướng dẫn chuyển khoản (mô phỏng)" in detail_html
    assert "LVG-" in detail_html
    assert "Giao giờ hành chính" in detail_html

    # Đặt hàng COD vẫn hoạt động và không hiện khung QR
    assert client.post("/gio-hang/them", data={"csrf_token": csrf, "product_id": 3, "quantity": 1}).status_code == 303
    ok_cod = client.post(
        "/dat-hang",
        data={
            "csrf_token": csrf,
            "phone": "0901234567",
            "address": "12 Nguyễn Trãi, Đà Lạt",
            "payment_method": "cod",
        },
        follow_redirects=False,
    )
    assert ok_cod.status_code == 303
    cod_html = client.get(ok_cod.location).get_data(as_text=True)
    assert "Thanh toán khi nhận hàng (COD)" in cod_html
    assert "Hướng dẫn chuyển khoản (mô phỏng)" not in cod_html
