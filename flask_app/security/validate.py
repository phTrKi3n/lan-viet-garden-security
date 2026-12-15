"""Kiểm tra dữ liệu đầu vào phía máy chủ (chuẩn hóa Unicode NFC + whitelist)."""
from __future__ import annotations

import re
import unicodedata
from typing import Mapping

from werkzeug.datastructures import MultiDict


class ValidationError(ValueError):
    """Ngoại lệ khi dữ liệu đầu vào không đạt yêu cầu kiểm tra phía máy chủ."""

    def __init__(self, field: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.field = field
        self.message = message
        self.status = status


CONTROL_CHARS_RE = re.compile(r"[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]")

PATTERNS = {
    "slug": re.compile(r"^[a-z0-9-]{1,80}$"),
    "id": re.compile(r"^[1-9][0-9]{0,9}$"),
    "email": re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,185}\.[A-Za-z]{2,24}$"),
    "phone": re.compile(r"^(0|\+84)[0-9]{9,10}$"),
    "hex_color": re.compile(r"^#[0-9a-fA-F]{6}$"),
    # Tên người: bắt đầu bằng chữ cái Unicode, các ký tự sau là chữ cái, dấu kết hợp,
    # khoảng trắng, nháy đơn, gạch nối, dấu chấm (tương đương \p{L}[\p{L}\p{M} .'-]* của policy Node).
    "person_name": re.compile(r"^[^\W\d_](?:[^\W\d_]|[ .'-])*$"),
}


def clean_str(
    value: object,
    field: str,
    *,
    min_len: int = 1,
    max_len: int = 255,
    pattern: re.Pattern[str] | None = None,
    multiline: bool = False,
    optional: bool = False,
) -> str:
    """Chuẩn hóa NFC + trim rồi kiểm tra độ dài, ký tự điều khiển và regex whitelist."""
    if value is None or value == "":
        if optional:
            return ""
        raise ValidationError(field, "Trường này là bắt buộc.")
    if not isinstance(value, str):
        raise ValidationError(field, "Dữ liệu không hợp lệ.")

    normalized = unicodedata.normalize("NFC", value).strip()
    if not normalized and optional:
        return ""
    if len(normalized) < min_len:
        raise ValidationError(field, f"Cần ít nhất {min_len} ký tự.")
    if len(normalized) > max_len:
        raise ValidationError(field, f"Tối đa {max_len} ký tự.")
    if CONTROL_CHARS_RE.search(normalized) or (not multiline and ("\r" in normalized or "\n" in normalized)):
        raise ValidationError(field, "Chứa ký tự không hợp lệ.")
    if pattern is not None and not pattern.match(normalized):
        raise ValidationError(field, "Định dạng không hợp lệ.")
    return normalized


def validate_int(value: object, field: str, *, min_val: int, max_val: int) -> int:
    """Kiểm tra số nguyên nằm trong khoảng [min_val, max_val]."""
    if isinstance(value, bool) or not isinstance(value, int) or value < min_val or value > max_val:
        raise ValidationError(field, f"Phải là số nguyên từ {min_val} đến {max_val}.")
    return value


def validate_positive_id(raw_id: object, field: str = "id") -> int:
    """Kiểm tra ID nguyên dương (1..9999999999)."""
    if isinstance(raw_id, int) and not isinstance(raw_id, bool):
        if 1 <= raw_id <= 9_999_999_999:
            return raw_id
        raise ValidationError(field, "Mã định danh không hợp lệ.", status=404)
    cleaned = clean_str(raw_id, field, max_len=10, pattern=PATTERNS["id"])
    return int(cleaned)


# ---------------------------------------------------------------------------
# Kiểm tra riêng cho xác thực (TV2: TV2-01R authentication)
# ---------------------------------------------------------------------------

_EMAIL_MAX = 254
_PASSWORD_MIN_CHARS = 10
_PASSWORD_MAX_BYTES = 72  # Giới hạn legacy: phần sau 72 byte không bao giờ được xét khi verify


def normalize_email(value: object) -> str:
    """Chuẩn hóa email dùng chung cho đăng nhập và đăng ký (NFC + trim + lowercase)."""
    return clean_str(value, "email", min_len=5, max_len=_EMAIL_MAX, pattern=PATTERNS["email"]).lower()


def password(value: object, field: str = "password", email_addr: str = "") -> str:
    """Chính sách mật khẩu legacy: 10 ký tự – 72 byte UTF-8, đủ 4 loại ký tự, không chứa local-part.

    Không trim/normalize: mật khẩu được kiểm tra và băm nguyên văn.
    """
    if not isinstance(value, str) or not value:
        raise ValidationError(field, "Vui lòng nhập mật khẩu.")
    if len(value) < _PASSWORD_MIN_CHARS or len(value.encode("utf-8")) > _PASSWORD_MAX_BYTES:
        raise ValidationError(field, "Mật khẩu phải dài từ 10 ký tự (tối đa 72 byte).")
    kinds = sum(
        1
        for kind in (re.compile(r"[a-z]"), re.compile(r"[A-Z]"), re.compile(r"[0-9]"), re.compile(r"[^A-Za-z0-9]"))
        if kind.search(value)
    )
    if kinds < 4:
        raise ValidationError(field, "Mật khẩu phải có chữ thường, chữ hoa, chữ số và ký tự đặc biệt.")
    local = email_addr.split("@")[0].lower() if email_addr else ""
    if len(local) >= 3 and local in value.lower():
        raise ValidationError(field, "Mật khẩu không được chứa tên đăng nhập.")
    return value


def whitelisted_form(form: MultiDict[str, str], allowed: tuple[str, ...]) -> dict[str, str]:
    """Chỉ nhận đúng các field cho phép, từ chối field lạ hoặc field scalar bị gửi nhiều giá trị.

    Chống mass assignment (role, user_id, password_hash, failed_logins, locked_until...) và
    chống parameter pollution trên các field scalar.
    """
    if not isinstance(form, Mapping):
        raise ValidationError("body", "Dữ liệu gửi lên không hợp lệ.")
    values: dict[str, str] = {}
    for key in form.keys():
        if key not in allowed:
            raise ValidationError(str(key), "Trường không được phép.")
        all_values = form.getlist(key)
        if len(all_values) > 1:
            raise ValidationError(str(key), "Trường không được gửi nhiều giá trị.")
        values[str(key)] = all_values[0]
    return values
