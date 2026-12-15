"""Kiểm thử tự động WA-01: Chống XSS qua auto-escape của Jinja2, kiểm tra đầu vào & CSP."""
from __future__ import annotations

import re
from pathlib import Path

from flask_app import safe_hex_color
from tests.conftest import REPO_ROOT, login_as

XSS_PAYLOADS = [
    ("<script>alert(1)</script>", "&lt;script&gt;alert(1)&lt;/script&gt;"),
    ('"><img src=x onerror=alert(1)>', "&#34;&gt;&lt;img src=x onerror=alert(1)&gt;"),
    ("' onmouseover='alert(1)", "&#39; onmouseover=&#39;alert(1)"),
    ("<svg onload=alert('xss')>", "&lt;svg onload=alert(&#39;xss&#39;)&gt;"),
]


def test_reflected_xss_in_search_query_is_escaped(client):
    for payload, expected_escaped in XSS_PAYLOADS:
        resp = client.get("/san-pham", query_string={"q": payload})
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        # Thẻ/thuộc tính nguy hiểm không bao giờ xuất hiện nguyên dạng chưa escape
        assert payload not in html
        # Chuỗi đã được mã hóa HTML và hiển thị dưới dạng văn bản
        assert expected_escaped in html


def test_stored_xss_in_user_name_and_order_note_is_escaped(client):
    login_as(client, "xss.tester@demo.local", "LanViet@An2026!")

    account_resp = client.get("/tai-khoan")
    assert account_resp.status_code == 200
    account_html = account_resp.get_data(as_text=True)
    assert "<script>alert('stored-name')</script>" not in account_html
    assert "&lt;script&gt;alert(&#39;stored-name&#39;)&lt;/script&gt;" in account_html

    order_resp = client.get("/tai-khoan/don-hang/4")
    assert order_resp.status_code == 200
    order_html = order_resp.get_data(as_text=True)
    assert "<script>alert('stored-note')</script>" not in order_html
    assert "<img src=x onerror=alert(1)>" not in order_html
    assert "&lt;script&gt;alert(&#39;stored-note&#39;)&lt;/script&gt;" in order_html
    assert "&lt;img src=x onerror=alert(1)&gt;" in order_html


def test_security_headers_and_svg_hex_whitelist(client):
    resp = client.get("/san-pham")
    csp = resp.headers.get("Content-Security-Policy", "")
    assert "script-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"

    assert safe_hex_color("#8e3c9e") == "#8e3c9e"
    assert safe_hex_color('red" onload="alert(1)') == "#c2569b"


def test_templates_never_disable_autoescape_or_use_safe_filter():
    templates_dir = REPO_ROOT / "flask_app" / "templates"
    for tpl in templates_dir.rglob("*.html"):
        content = tpl.read_text(encoding="utf-8")
        assert not re.search(r"\|\s*safe\b", content), f"Unsafe |safe filter in {tpl}"
        assert not re.search(r"autoescape\s+false", content, re.IGNORECASE), (
            f"autoescape disabled in {tpl}"
        )
