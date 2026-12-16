"""TV1 · WB-01: gia cố cấu hình máy chủ web Flask.

- Từ chối khởi động khi chế độ debug được bật ngoài môi trường test: ``flask run --debug`` /
  ``FLASK_DEBUG=1`` bật Werkzeug debugger tương tác (chạy được mã Python tùy ý trên máy chủ) và trả
  stack trace cho người dùng.
- Giới hạn kích thước request theo luồng demo (MAX_CONTENT_LENGTH, MAX_FORM_MEMORY_SIZE, MAX_FORM_PARTS
  trong ``flask_app/config.py``); vượt giới hạn -> 413 với thông báo chung, không lộ chi tiết.
- Không quảng bá phiên bản phần mềm qua header ``Server``: Werkzeug gửi ``Werkzeug/<ver> Python/<ver>`` ngay ở
  tầng HTTP (``send_response``), app không ghi đè được -> ``run.py`` dùng ``QuietRequestHandler``.
"""
from __future__ import annotations

import logging
import os

from flask import Flask, Response, jsonify, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.serving import WSGIRequestHandler

log = logging.getLogger(__name__)

_TRUE = frozenset({"1", "true", "yes", "on"})
SERVER_HEADER = "LanViet"


class QuietRequestHandler(WSGIRequestHandler):
    """Request handler của máy chủ Werkzeug không lộ tên/phiên bản Werkzeug và Python trong header Server."""

    def version_string(self) -> str:
        return SERVER_HEADER


class InsecureServerConfigError(RuntimeError):
    """Cấu hình máy chủ web không an toàn: ứng dụng từ chối khởi động."""


def debug_requested(app: Flask) -> bool:
    """Debug được yêu cầu qua cấu hình app hoặc biến môi trường mà Flask CLI/Werkzeug đọc."""
    env_flag = os.environ.get("FLASK_DEBUG", "").strip().lower() in _TRUE
    return bool(app.config.get("DEBUG")) or bool(app.debug) or env_flag


def assert_safe_server_config(app: Flask) -> None:
    """Fail-fast trước khi phục vụ request (bỏ qua khi TESTING để test tự kiểm soát cấu hình)."""
    if app.config.get("TESTING"):
        return
    if debug_requested(app):
        raise InsecureServerConfigError(
            "WB-01: từ chối khởi động vì chế độ debug đang bật (DEBUG/FLASK_DEBUG). "
            "Đặt FLASK_DEBUG=0 và không dùng `flask run --debug`."
        )
    max_len = app.config.get("MAX_CONTENT_LENGTH")
    if not isinstance(max_len, int) or isinstance(max_len, bool) or max_len <= 0:
        raise InsecureServerConfigError("WB-01: MAX_CONTENT_LENGTH phải là số nguyên dương (giới hạn kích thước request).")


def init_web_hardening(app: Flask) -> None:
    """Đăng ký kiểm tra cấu hình và xử lý 413 cho app."""
    assert_safe_server_config(app)

    @app.errorhandler(RequestEntityTooLarge)
    def handle_too_large(_err: RequestEntityTooLarge):
        log.warning(
            "request too large: method=%s path=%s content_length=%s",
            request.method,
            request.path[:120],
            request.content_length,
        )
        message = "Dữ liệu gửi lên vượt quá kích thước cho phép."
        if request.path.startswith("/api/"):
            response = jsonify({"error": message})
            response.status_code = 413
        else:
            response = Response(
                render_template("404.html", status_code=413, title="Yêu cầu quá lớn", message=message),
                status=413,
                mimetype="text/html",
            )
        # Không giữ kết nối để đọc tiếp phần body còn lại của request quá lớn.
        response.headers["Connection"] = "close"
        return response
