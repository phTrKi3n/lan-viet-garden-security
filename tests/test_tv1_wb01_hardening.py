"""TV1 · WB-01: gia cố cấu hình máy chủ web (tắt debug, giới hạn kích thước request, ẩn phiên bản)."""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from flask import request

from flask_app import create_app
from flask_app.config import Config
from flask_app.security.web_hardening import (
    SERVER_HEADER,
    InsecureServerConfigError,
    QuietRequestHandler,
)
from tests.conftest import _SQLiteMySQLAdapter, extract_csrf, login_as

REPO_ROOT = Path(__file__).resolve().parent.parent
LIMIT = 16 * 1024


def _prod_like_app(test_db_path, **extra):
    """App KHÔNG ở chế độ TESTING (giống khi chạy thật) nhưng dùng CSDL SQLite của bộ test."""
    return create_app(
        {
            "SECRET_KEY": "wb01-" + "k" * 59,
            "DB_CONNECTOR": lambda _cfg: _SQLiteMySQLAdapter(test_db_path),
            **extra,
        }
    )


def _body_of_size(token: str, size: int) -> bytes:
    """Body urlencoded có kích thước CHÍNH XÁC `size` byte, chứa csrf_token hợp lệ."""
    head = f"csrf_token={token}&email=an.nguyen%40demo.local&password=x&next=%2F&pad="
    pad = size - len(head)
    assert pad > 0
    return (head + "a" * pad).encode()


# ---------------------------------------------------------------------------
# WB01-01..03: cấu hình hiệu lực + debug bị chặn
# ---------------------------------------------------------------------------


def test_wb01_01_effective_limits_and_debug_off():
    assert Config.DEBUG is False
    assert Config.MAX_CONTENT_LENGTH == LIMIT
    assert Config.MAX_FORM_MEMORY_SIZE == LIMIT
    assert Config.MAX_FORM_PARTS == 32


@pytest.mark.parametrize("flag", ["1", "true", "on"])
def test_wb01_02_debug_env_refuses_startup(monkeypatch, test_db_path, flag):
    """`flask run --debug`/FLASK_DEBUG=1 bật Werkzeug debugger (RCE) -> ứng dụng từ chối khởi động."""
    monkeypatch.setenv("FLASK_DEBUG", flag)
    with pytest.raises(InsecureServerConfigError, match="WB-01"):
        _prod_like_app(test_db_path)


def test_wb01_03_debug_config_refuses_startup_but_safe_config_starts(monkeypatch, test_db_path):
    monkeypatch.setenv("FLASK_DEBUG", "0")
    with pytest.raises(InsecureServerConfigError):
        _prod_like_app(test_db_path, DEBUG=True)
    with pytest.raises(InsecureServerConfigError):
        _prod_like_app(test_db_path, MAX_CONTENT_LENGTH=None)
    app = _prod_like_app(test_db_path)
    assert app.debug is False
    assert app.test_client().get("/san-pham").status_code == 200


# ---------------------------------------------------------------------------
# WB01-04..08: giới hạn kích thước request
# ---------------------------------------------------------------------------


def test_wb01_04_body_over_limit_rejected_413_without_details(client):
    page = client.get("/dang-nhap")
    resp = client.post(
        "/dang-nhap",
        data=_body_of_size(extract_csrf(page), LIMIT + 1),
        content_type="application/x-www-form-urlencoded",
    )
    assert resp.status_code == 413
    html = resp.get_data(as_text=True)
    assert "Yêu cầu quá lớn" in html
    assert "Traceback" not in html and "werkzeug" not in html.lower()


def test_wb01_05_body_exactly_at_limit_is_not_rejected_by_size(client):
    """Đúng 16 KB vẫn qua lớp giới hạn; route trả lỗi đăng nhập chung (401), không phải 413."""
    page = client.get("/dang-nhap")
    resp = client.post(
        "/dang-nhap",
        data=_body_of_size(extract_csrf(page), LIMIT),
        content_type="application/x-www-form-urlencoded",
    )
    assert resp.status_code != 413
    assert resp.status_code in (400, 401)


def test_wb01_06_declared_huge_content_length_rejected_before_reading(client):
    """Content-Length khai 10 MB -> 413 ngay, không đọc body (chống DoS bộ nhớ)."""
    resp = client.post(
        "/dang-nhap",
        data=b"x",
        content_type="application/x-www-form-urlencoded",
        # Test client tự tính Content-Length từ data: ghi đè trực tiếp trong WSGI environ.
        environ_overrides={"CONTENT_LENGTH": str(10 * 1024 * 1024)},
    )
    assert resp.status_code == 413


def test_wb01_07_too_many_multipart_parts_rejected(client):
    parts = {f"f{i}": "x" for i in range(40)}
    resp = client.post("/dang-nhap", data=parts, content_type="multipart/form-data")
    assert resp.status_code == 413


def test_wb01_08_api_paths_get_json_413(app):
    @app.route("/api/tv1-size-probe", methods=["POST"])
    def _probe():  # route chỉ tồn tại trong test
        return {"len": len(request.get_data())}

    client = app.test_client()
    resp = client.post("/api/tv1-size-probe", data=b"{" + b" " * LIMIT + b"}", content_type="application/json")
    assert resp.status_code == 413
    assert resp.is_json and resp.get_json() == {"error": "Dữ liệu gửi lên vượt quá kích thước cho phép."}


def test_wb01_09_normal_demo_flows_fit_under_limit(client):
    """Đăng nhập thật qua form vẫn chạy; form đặt hàng lớn nhất (địa chỉ 200 + ghi chú 300 ký tự có dấu)
    sau URL-encode vẫn nhỏ hơn giới hạn."""
    resp = login_as(client, "an.nguyen@demo.local", "LanViet@An2026!")
    assert resp.status_code == 302
    from urllib.parse import urlencode

    worst_checkout = urlencode(
        {"csrf_token": "t" * 100, "phone": "0901234567", "address": "Ậ" * 200, "note": "Ữ" * 300}
    ).encode()
    assert len(worst_checkout) < LIMIT // 2


# ---------------------------------------------------------------------------
# WB01-10..11: không lộ phiên bản phần mềm, run.py an toàn
# ---------------------------------------------------------------------------


def test_wb01_10_server_header_hides_werkzeug_and_python_versions():
    handler = QuietRequestHandler.__new__(QuietRequestHandler)  # không cần socket thật
    assert handler.version_string() == SERVER_HEADER == "LanViet"
    assert not re.search(r"werkzeug|python|\d+\.\d+", handler.version_string(), re.I)


def test_wb01_11_run_py_uses_hardened_server_options():
    source = (REPO_ROOT / "run.py").read_text(encoding="utf-8")
    assert "debug=False" in source
    assert "request_handler=QuietRequestHandler" in source
    assert "use_debugger" not in source and "use_reloader=True" not in source
