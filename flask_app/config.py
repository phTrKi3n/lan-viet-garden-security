"""Cấu hình ứng dụng Flask đọc từ biến môi trường (không hardcode bí mật)."""
from __future__ import annotations

import os
import secrets
from typing import Any

from dotenv import load_dotenv

load_dotenv()


class Config:
    """Cấu hình mặc định theo hướng an toàn (tắt debug, giới hạn kích thước request, bảo vệ cookie)."""

    DEBUG: bool = False
    TESTING: bool = False
    # Giá trị dự phòng chỉ ổn định trong một tiến trình; create_app() fail-fast nếu chạy
    # ngoài TESTING mà FLASK_SECRET_KEY chưa được cấu hình (xem README/.env.flask.example).
    SECRET_KEY: str = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
    # WB-01 (TV1): body lớn nhất của luồng demo là form đặt hàng (địa chỉ 200 + ghi chú 300 ký tự tiếng Việt
    # sau URL-encode ~5 KB). 16 KB đủ dư cho mọi form; lớn hơn -> 413 trước khi route xử lý.
    MAX_CONTENT_LENGTH: int = 16 * 1024
    MAX_FORM_MEMORY_SIZE: int = 16 * 1024  # giới hạn từng trường form không phải file
    # Số phần tối đa của form multipart/form-data (Werkzeug chỉ áp cho multipart); form urlencoded đã bị
    # chặn bởi MAX_CONTENT_LENGTH và whitelisted_form (trường lạ -> 400).
    MAX_FORM_PARTS: int = 32

    # Cookie ký chứa SID đục, seed CSRF và mã + số lượng trong giỏ. Không đặt Domain.
    TRUST_CLOUDFLARE_TUNNEL: bool = os.environ.get("TRUST_CLOUDFLARE_TUNNEL", "0") == "1"
    SESSION_COOKIE_HTTPONLY: bool = True
    SESSION_COOKIE_SAMESITE: str = "Strict"
    SESSION_COOKIE_PATH: str = "/"
    SESSION_COOKIE_SECURE: bool = (
        os.environ.get("FORCE_HTTPS", "0") == "1"
        or os.environ.get("TRUST_CLOUDFLARE_TUNNEL", "0") == "1"
    )
    SESSION_IDLE_TIMEOUT_MS: int = 30 * 60 * 1000  # 30 phút
    SESSION_ABSOLUTE_TIMEOUT_MS: int = 8 * 60 * 60 * 1000  # 8 giờ

    # WA-04: khóa tài khoản theo số lần đăng nhập sai (lưu MySQL, đơn vị mili-giây)
    LOGIN_MAX_FAILURES: int = 5
    LOGIN_LOCK_MS: int = 15 * 60 * 1000  # 15 phút
    # WA-04: giới hạn tần suất theo IP trong tiến trình (không thay thế khóa tài khoản)
    LOGIN_IP_MAX_REQUESTS: int = 10
    LOGIN_IP_WINDOW_SECONDS: int = 15 * 60
    REGISTER_IP_MAX_REQUESTS: int = 5
    REGISTER_IP_WINDOW_SECONDS: int = 60 * 60
    ORDER_IP_MAX_REQUESTS: int = 30
    ORDER_IP_WINDOW_SECONDS: int = 15 * 60
    CONTACT_IP_MAX_REQUESTS: int = 5
    CONTACT_IP_WINDOW_SECONDS: int = 60 * 60
    GUEST_SESSION_IP_MAX_REQUESTS: int = 60
    GUEST_SESSION_IP_WINDOW_SECONDS: int = 15 * 60
    THROTTLE_MAX_KEYS: int = 10_000

    MYSQL_HOST: str = os.environ.get("MYSQL_HOST", "127.0.0.1")
    MYSQL_PORT: int = int(os.environ.get("MYSQL_PORT", "3306"))
    MYSQL_DATABASE: str = os.environ.get("MYSQL_DATABASE", "lan_viet_garden")
    # DB-01: không có mật khẩu mặc định. Thiếu MYSQL_APP_PASSWORD -> lỗi cấu hình khi mở kết nối thật.
    # MYSQL_USER/MYSQL_PASSWORD rỗng ở đây: _default_connector lấy credential qua db_config
    # (env hoặc TV2_MYSQL_SECRET_FILE, env thắng file) và kiểm tra trước khi kết nối.
    MYSQL_USER: str = os.environ.get("MYSQL_APP_USER", "lanviet_app")
    MYSQL_PASSWORD: str = os.environ.get("MYSQL_APP_PASSWORD", "")
    TV2_MYSQL_SECRET_FILE: str = os.environ.get("TV2_MYSQL_SECRET_FILE", "")
    # DB-10 (TV1): CA để xác minh chứng chỉ máy chủ MySQL; MYSQL_REQUIRE_TLS=1 -> thiếu CA thì từ chối kết nối.
    MYSQL_SSL_CA: str = os.environ.get("MYSQL_SSL_CA", "")
    MYSQL_REQUIRE_TLS: bool = os.environ.get("MYSQL_REQUIRE_TLS", "0") == "1"
    MYSQL_CONNECT_TIMEOUT: int = int(os.environ.get("MYSQL_CONNECT_TIMEOUT", "5"))
    MYSQL_READ_TIMEOUT: int = int(os.environ.get("MYSQL_READ_TIMEOUT", "10"))
    MYSQL_WRITE_TIMEOUT: int = int(os.environ.get("MYSQL_WRITE_TIMEOUT", "10"))

    @classmethod
    def from_env(cls) -> dict[str, Any]:
        """Đọc lại biến môi trường động mỗi khi khởi tạo app từ create_app()."""
        return {
            "SECRET_KEY": os.environ.get("FLASK_SECRET_KEY") or cls.SECRET_KEY,
            "TRUST_CLOUDFLARE_TUNNEL": os.environ.get("TRUST_CLOUDFLARE_TUNNEL", "0") == "1",
            "SESSION_COOKIE_SECURE": (
                os.environ.get("FORCE_HTTPS", "0") == "1"
                or os.environ.get("TRUST_CLOUDFLARE_TUNNEL", "0") == "1"
            ),
            "MYSQL_HOST": os.environ.get("MYSQL_HOST", "127.0.0.1"),
            "MYSQL_PORT": int(os.environ.get("MYSQL_PORT", "3306")),
            "MYSQL_DATABASE": os.environ.get("MYSQL_DATABASE", "lan_viet_garden"),
            "MYSQL_USER": os.environ.get("MYSQL_APP_USER", "lanviet_app"),
            "MYSQL_PASSWORD": os.environ.get("MYSQL_APP_PASSWORD", ""),
            "TV2_MYSQL_SECRET_FILE": os.environ.get("TV2_MYSQL_SECRET_FILE", ""),
            "MYSQL_SSL_CA": os.environ.get("MYSQL_SSL_CA", ""),
            "MYSQL_REQUIRE_TLS": os.environ.get("MYSQL_REQUIRE_TLS", "0") == "1",
            "MYSQL_CONNECT_TIMEOUT": int(os.environ.get("MYSQL_CONNECT_TIMEOUT", "5")),
            "MYSQL_READ_TIMEOUT": int(os.environ.get("MYSQL_READ_TIMEOUT", "10")),
            "MYSQL_WRITE_TIMEOUT": int(os.environ.get("MYSQL_WRITE_TIMEOUT", "10")),
        }
