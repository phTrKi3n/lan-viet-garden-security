"""Xác thực cơ bản và decorator bảo vệ route (TV2 sẽ mở rộng thêm WB-02, WA-02, WA-04)."""
from __future__ import annotations

from functools import wraps
from typing import Any, Callable

from flask import Blueprint, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

from flask_app.db import query_one
from flask_app.security.audit import record_audit
from flask_app.security.validate import PATTERNS, ValidationError, clean_str

auth_bp = Blueprint("auth", __name__)

# Hash giả để giữ thời gian kiểm tra ổn định khi email không tồn tại
_DUMMY_HASH = (
    "pbkdf2:sha256:1000000$3veNvsGXXHZgycA7$"
    "436f726e70d0f1bab7c8f5af8741e93be6b192269ed045324c183950a72cb58e"
)


def safe_redirect(target: str | None, fallback: str = "/tai-khoan") -> str:
    """Chỉ cho phép chuyển hướng nội bộ bắt đầu bằng '/', chặn '//evil.com'."""
    if not target or not isinstance(target, str):
        return fallback
    if not target.startswith("/") or target.startswith("//") or target.startswith("/\\"):
        return fallback
    return target


def get_current_user() -> dict[str, Any] | None:
    """Đọc lại thông tin người dùng hiện tại từ CSDL ở mỗi request."""
    if hasattr(g, "current_user"):
        return g.current_user
    uid = session.get("user_id")
    if not isinstance(uid, int):
        g.current_user = None
        return None
    user = query_one(
        "SELECT id, email, full_name, role, locked_until FROM users WHERE id = %s",
        (uid,),
    )
    if user is None:
        session.clear()
    g.current_user = user
    return user


def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
    """Bắt buộc đăng nhập; trả 401 cho API và chuyển hướng đăng nhập cho trang HTML."""

    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any):
        user = get_current_user()
        if user is None:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Vui lòng đăng nhập để tiếp tục."}), 401
            next_path = safe_redirect(request.full_path.rstrip("?"), "/tai-khoan")
            return redirect(url_for("auth.login", next=next_path))
        return view(*args, **kwargs)

    return wrapped


@auth_bp.route("/dang-nhap", methods=["GET", "POST"])
def login():
    """Trang đăng nhập nền cho luồng demo (đổi phiên khi đăng nhập thành công)."""
    if get_current_user() is not None:
        return redirect(safe_redirect(request.args.get("next"), "/tai-khoan"))

    error = ""
    email_val = ""
    if request.method == "POST":
        try:
            email_val = clean_str(
                request.form.get("email", ""), "email", min_len=5, max_len=254, pattern=PATTERNS["email"]
            ).lower()
            raw_pw = request.form.get("password", "")
            if not isinstance(raw_pw, str) or not raw_pw:
                raise ValidationError("password", "Vui lòng nhập email và mật khẩu.")
            user = query_one(
                "SELECT id, email, full_name, password_hash, role FROM users WHERE email = %s",
                (email_val,),
            )
            pw_hash = user["password_hash"] if user else _DUMMY_HASH
            if not check_password_hash(pw_hash, raw_pw) or user is None:
                record_audit("login_failed", user["id"] if user else None, {"email": email_val})
                error = "Email hoặc mật khẩu không đúng."
            else:
                # Đổi phiên mới khi đăng nhập (chống session fixation)
                session.clear()
                session.permanent = True
                session["user_id"] = int(user["id"])
                record_audit("login_success", int(user["id"]))
                return redirect(safe_redirect(request.form.get("next") or request.args.get("next"), "/tai-khoan"))
        except ValidationError:
            error = "Email hoặc mật khẩu không đúng."

    return render_template("login.html", error=error, email=email_val, next_url=safe_redirect(request.args.get("next"), "/tai-khoan"))


@auth_bp.route("/dang-xuat", methods=["POST"])
def logout():
    """Đăng xuất và xóa sạch dữ liệu phiên."""
    user = get_current_user()
    if user is not None:
        record_audit("logout", int(user["id"]))
    session.clear()
    return redirect(url_for("home"))
