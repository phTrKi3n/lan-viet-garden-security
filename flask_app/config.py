"""Cấu hình ứng dụng Flask đọc từ biến môi trường (không hardcode bí mật)."""
from __future__ import annotations

import os
import secrets
from datetime import timedelta
from typing import Any

from dotenv import load_dotenv

load_dotenv()


class Config:
    """Cấu hình mặc định theo hướng an toàn (tắt debug, giới hạn kích thước request, bảo vệ cookie)."""

    DEBUG: bool = False
    TESTING: bool = False
    SECRET_KEY: str = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
    MAX_CONTENT_LENGTH: int = 64 * 1024  # 64 KB (WB-01 sẽ tinh chỉnh theo luồng demo)

    SESSION_COOKIE_HTTPONLY: bool = True
    SESSION_COOKIE_SAMESITE: str = "Strict"
    SESSION_COOKIE_SECURE: bool = os.environ.get("FORCE_HTTPS", "0") == "1"
    PERMANENT_SESSION_LIFETIME: timedelta = timedelta(minutes=30)

    MYSQL_HOST: str = os.environ.get("MYSQL_HOST", "127.0.0.1")
    MYSQL_PORT: int = int(os.environ.get("MYSQL_PORT", "3306"))
    MYSQL_DATABASE: str = os.environ.get("MYSQL_DATABASE", "lan_viet_garden")
    MYSQL_USER: str = os.environ.get("MYSQL_APP_USER", "lanviet_app")
    MYSQL_PASSWORD: str = os.environ.get("MYSQL_APP_PASSWORD", "DemoApp!ChangeMe2026")
    MYSQL_CONNECT_TIMEOUT: int = int(os.environ.get("MYSQL_CONNECT_TIMEOUT", "5"))
    MYSQL_READ_TIMEOUT: int = int(os.environ.get("MYSQL_READ_TIMEOUT", "10"))
    MYSQL_WRITE_TIMEOUT: int = int(os.environ.get("MYSQL_WRITE_TIMEOUT", "10"))

    @classmethod
    def from_env(cls) -> dict[str, Any]:
        """Đọc lại biến môi trường động mỗi khi khởi tạo app từ create_app()."""
        load_dotenv()
        return {
            "SECRET_KEY": os.environ.get("FLASK_SECRET_KEY") or cls.SECRET_KEY,
            "SESSION_COOKIE_SECURE": os.environ.get("FORCE_HTTPS", "0") == "1",
            "MYSQL_HOST": os.environ.get("MYSQL_HOST", "127.0.0.1"),
            "MYSQL_PORT": int(os.environ.get("MYSQL_PORT", "3306")),
            "MYSQL_DATABASE": os.environ.get("MYSQL_DATABASE", "lan_viet_garden"),
            "MYSQL_USER": os.environ.get("MYSQL_APP_USER", "lanviet_app"),
            "MYSQL_PASSWORD": os.environ.get("MYSQL_APP_PASSWORD", "DemoApp!ChangeMe2026"),
            "MYSQL_CONNECT_TIMEOUT": int(os.environ.get("MYSQL_CONNECT_TIMEOUT", "5")),
            "MYSQL_READ_TIMEOUT": int(os.environ.get("MYSQL_READ_TIMEOUT", "10")),
            "MYSQL_WRITE_TIMEOUT": int(os.environ.get("MYSQL_WRITE_TIMEOUT", "10")),
        }
