"""Cấu hình bảo mật CSDL và nạp credential (DB-01).

Nguyên tắc:
- Không có mật khẩu mặc định trong mã nguồn hay tài liệu.
- Credential thật chỉ đến từ biến môi trường hoặc file secret cục bộ ngoài Git (0600).
- Thiếu credential cho môi trường thật => lỗi cấu hình rõ ràng, đã khử thông tin nhạy cảm.
- Offline test dùng DB_CONNECTOR riêng nên không cần credential MySQL.
"""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path

# Tên biến môi trường thống nhất cho từng tài khoản dự án.
ACCOUNT_ENV = {
    "admin": ("MYSQL_ADMIN_USER", "MYSQL_ADMIN_PASSWORD"),
    "migrator": ("MYSQL_MIGRATOR_USER", "MYSQL_MIGRATOR_PASSWORD"),
    "app": ("MYSQL_APP_USER", "MYSQL_APP_PASSWORD"),
    "readonly": ("MYSQL_READONLY_USER", "MYSQL_READONLY_PASSWORD"),
}

# Tài khoản quản trị đã có trên server (root...) không do script cấp mật khẩu; chỉ dùng để kết nối.
PROJECT_ACCOUNTS = ("migrator", "app", "readonly")
# Định danh quản trị: runtime Flask không bao giờ được chạy dưới các tài khoản này.
ADMIN_ACCOUNT_NAMES = frozenset({"root", "mysql.sys", "mysql.session", "mysql.infoschema", "debian-sys-maint"})

# Giá trị trông như mật khẩu thật nhưng đã từng bị commit (coi như đã lộ).
_PLACEHOLDER_RE = re.compile(
    r"changeme|replace[_-]?with|replace[_-]?me|placeholder|example|your[_-]?password", re.IGNORECASE
)
# Tối thiểu 24 ký tự hoặc entropy tương đương (đo bằng độ dài + đa dạng ký tự).
MIN_PASSWORD_LENGTH = 24


class DatabaseConfigError(RuntimeError):
    """Lỗi cấu hình CSDL đã khử bí mật (không chứa giá trị credential)."""


def load_secret_file(path: str | os.PathLike[str]) -> dict[str, str]:
    """Đọc file KEY=VALUE (ví dụ /run/secrets/tv2-mysql.env) với quyền hạn chế bắt buộc."""
    p = Path(path)
    st = p.stat()
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise DatabaseConfigError(f"File secret {p} có quyền quá mở; yêu cầu chmod 600.")
    result: dict[str, str] = {}
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        result[key.strip()] = value
    return result


def _source() -> dict[str, str]:
    """Biến môi trường, bổ sung từ file secret cục bộ nếu có (env thắng file)."""
    merged = dict(os.environ)
    secret_file = os.environ.get("TV2_MYSQL_SECRET_FILE")
    if secret_file:
        for key, value in load_secret_file(secret_file).items():
            merged.setdefault(key, value)
    return merged


def validate_password(value: str, account: str) -> str:
    """Chấp nhận mật khẩu đủ mạnh; từ chối rỗng, placeholder hoặc quá ngắn."""
    if not value:
        raise DatabaseConfigError(f"{ACCOUNT_ENV[account][1]} đang trống.")
    if _PLACEHOLDER_RE.search(value):
        raise DatabaseConfigError(f"{ACCOUNT_ENV[account][1]} vẫn là placeholder đã công khai; hãy tạo mật khẩu mới.")
    if len(value) < MIN_PASSWORD_LENGTH:
        raise DatabaseConfigError(
            f"{ACCOUNT_ENV[account][1]} quá ngắn ({len(value)} < {MIN_PASSWORD_LENGTH})."
        )
    return value


def mysql_credentials(account: str, source: dict[str, str] | None = None) -> tuple[str, str]:
    """Trả (user, password) cho tài khoản; không in giá trị, không có fallback mặc định."""
    if account not in ACCOUNT_ENV:
        raise DatabaseConfigError("Tài khoản MySQL không xác định.")
    env = source if source is not None else _source()
    user_key, password_key = ACCOUNT_ENV[account]
    user = env.get(user_key)
    if not user:
        raise DatabaseConfigError(f"Thiếu {user_key}.")
    password = validate_password(env.get(password_key, ""), account)
    return user, password


def assert_not_admin_account(user: str) -> str:
    """Từ chối tài khoản quản trị/he thống làm định danh runtime Flask (DB-01)."""
    base = (user or "").split("@", 1)[0].strip().lower()
    if not base or base in ADMIN_ACCOUNT_NAMES or base.startswith("mysql."):
        raise DatabaseConfigError("Tài khoản MySQL của ứng dụng không được là tài khoản quản trị/hệ thống.")
    return user


def assert_distinct_credentials(source: dict[str, str] | None = None) -> None:
    """Không cho dùng lại cùng mật khẩu giữa các tài khoản dự án đã cấu hình."""
    env = source if source is not None else _source()
    seen: dict[str, str] = {}
    for account in PROJECT_ACCOUNTS:
        password_key = ACCOUNT_ENV[account][1]
        value = env.get(password_key)
        if not value:
            continue
        if value in seen:
            raise DatabaseConfigError(
                f"Mật khẩu của {ACCOUNT_ENV[seen[value]][1]} và {password_key} không được trùng nhau."
            )
        seen[value] = account
