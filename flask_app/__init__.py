"""Khởi tạo ứng dụng Flask (Lan Việt Garden - phiên bản Python/MySQL 8.4)."""
from __future__ import annotations

import os
from datetime import datetime
from typing import Any

from flask import Flask, jsonify, render_template, request

from flask_app.config import Config
from flask_app.db import close_db
from flask_app.routes.cart import cart_bp
from flask_app.routes.catalog import catalog_bp
from flask_app.routes.orders import orders_bp
from flask_app.security.auth import auth_bp, get_current_user
from flask_app.security.csrf import init_csrf
from flask_app.security.deploy_files import init_deploy_file_protection
from flask_app.security.proxy import LoopbackCloudflareProxyMiddleware
from flask_app.security.session import init_session
from flask_app.security.throttle import init_throttle
from flask_app.security.validate import PATTERNS, ValidationError
from flask_app.security.web_hardening import init_web_hardening

ORDER_STATUS_LABELS = {
    "pending": "Chờ xác nhận",
    "shipping": "Đang giao",
    "done": "Hoàn tất",
    "cancelled": "Đã hủy",
}


def format_vnd(value: int | float) -> str:
    """Định dạng tiền tệ VND giống giao diện gốc."""
    return f"{int(value):,}".replace(",", ".") + " ₫"


def format_ms_date(ms: int | None) -> str:
    """Định dạng timestamp mili-giây sang dd/mm/yyyy HH:MM."""
    if not ms:
        return ""
    dt = datetime.fromtimestamp(ms / 1000.0)
    return dt.strftime("%d/%m/%Y %H:%M")


def safe_hex_color(value: str | None, fallback: str = "#c2569b") -> str:
    """Chỉ cho phép mã màu #RRGGBB hợp lệ trước khi chèn vào SVG."""
    if isinstance(value, str) and PATTERNS["hex_color"].match(value):
        return value
    return fallback


def create_app(config_override: dict[str, Any] | None = None) -> Flask:
    """App factory chuẩn hóa bảo mật cho toàn nhóm."""
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.from_object(Config)
    app.config.update(Config.from_env())
    if config_override:
        app.config.update(config_override)
    if app.config.get("TRUST_CLOUDFLARE_TUNNEL") and not (
        config_override and "SESSION_COOKIE_SECURE" in config_override
    ):
        app.config["SESSION_COOKIE_SECURE"] = True
    explicit_secret = bool(config_override and config_override.get("SECRET_KEY"))
    if not app.config.get("TESTING") and not explicit_secret and not os.environ.get("FLASK_SECRET_KEY"):
        # Fail-fast: SECRET_KEY sinh lại mỗi tiến trình sẽ làm mọi cookie phiên mất hiệu lực sau restart.
        raise RuntimeError(
            "Thiếu FLASK_SECRET_KEY. Đặt biến môi trường (xem .env.flask.example) trước khi chạy ứng dụng."
        )

    # WB-05 (TV4): chỉ phục vụ static/, cấu hình-log-sao lưu ngoài webroot, chặn tệp nhạy cảm
    init_deploy_file_protection(app)

    # Bật autoescape cho mọi template HTML/Jinja2 (nền tảng chống XSS - WA-01)
    app.jinja_options = {**app.jinja_options, "autoescape": True}

    app.teardown_appcontext(close_db)

    # WB-01 (TV1): từ chối debug, giới hạn kích thước request (413), ẩn phiên bản trong header Server
    init_web_hardening(app)

    app.jinja_env.filters["vnd"] = format_vnd
    app.jinja_env.filters["fmt_date"] = format_ms_date
    app.jinja_env.filters["order_status_vi"] = lambda s: ORDER_STATUS_LABELS.get(s, s)
    app.jinja_env.filters["safe_hex"] = safe_hex_color

    @app.context_processor
    def inject_globals():
        return {
            "current_user": get_current_user(),
            "current_year": datetime.now().year,
        }

    @app.after_request
    def apply_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "form-action 'self'; "
            "frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if app.config.get("SESSION_COOKIE_SECURE"):
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    # Thứ tự hook before_request (đăng ký trước chạy trước):
    # 1) load_session  -> 2) sync_csrf_seed -> 3) CSRFProtect.validate_csrf -> 4) route auth
    init_session(app)
    init_throttle(app)
    init_csrf(app, secure=bool(app.config.get("SESSION_COOKIE_SECURE")))

    app.register_blueprint(auth_bp)
    app.register_blueprint(catalog_bp)
    app.register_blueprint(orders_bp)
    app.register_blueprint(cart_bp)

    @app.errorhandler(ValidationError)
    def handle_validation_error(err: ValidationError):
        if request.path.startswith("/api/"):
            return jsonify({"error": err.message, "field": err.field}), err.status
        if err.status == 404:
            return render_template("404.html", status_code=404, title="Không tìm thấy trang"), 404
        return (
            render_template(
                "404.html",
                status_code=err.status,
                title="Dữ liệu không hợp lệ",
                message=err.message,
            ),
            err.status,
        )

    @app.errorhandler(404)
    def handle_not_found(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Không tìm thấy."}), 404
        return render_template("404.html", status_code=404, title="Không tìm thấy trang"), 404

    @app.errorhandler(500)
    def handle_server_error(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Đã có lỗi xảy ra. Vui lòng thử lại sau."}), 500
        return (
            render_template(
                "404.html",
                status_code=500,
                title="Lỗi hệ thống",
                message="Đã có lỗi xảy ra. Vui lòng thử lại sau.",
            ),
            500,
        )

    if app.config.get("TRUST_CLOUDFLARE_TUNNEL"):
        app.wsgi_app = LoopbackCloudflareProxyMiddleware(app.wsgi_app)

    return app
