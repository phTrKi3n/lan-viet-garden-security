"""Xác thực (TV2-01R) và decorator bảo vệ route dựa trên phiên phía máy chủ (WB-02)."""
from __future__ import annotations

import hmac
import logging
import secrets
import time
from dataclasses import dataclass
from functools import wraps
from typing import Any, Callable
from urllib.parse import urlsplit

from flask import Blueprint, Response, current_app, g, jsonify, redirect, render_template, request, url_for
from pymysql.err import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from flask_app.db import query_one, transaction
from flask_app.security.audit import record_audit
from flask_app.security.session import (
    _publish_rotation,
    _rotate_in_transaction,
    get_server_session,
    revoke_session,
)
from flask_app.security.throttle import client_ip
from flask_app.security.validate import (
    PATTERNS,
    ValidationError,
    clean_str,
    normalize_email,
    password,
    whitelisted_form,
)

log = logging.getLogger(__name__)

auth_bp = Blueprint("auth", __name__)

_GENERIC_AUTH_ERROR = "Email hoặc mật khẩu không đúng."
_ER_DUP_ENTRY = 1062  # MySQL ER_DUP_ENTRY (SQLSTATE 23000)
_MAX_LOGIN_PASSWORD_BYTES = 1024  # chặn input khổng lồ trước khi verify đắt tiền (không cắt cụt)

# Hash giả độc lập, không thuộc seeded accounts. Chỉ giảm chênh lệch thời gian theo nhánh
# "email tồn tại hay không"; KHÔNG chứng minh timing indistinguishability tuyệt đối vì
# PBKDF2 (seeded users) và scrypt (user mới) có chi phí khác nhau.
_DUMMY_HASH = generate_password_hash(secrets.token_urlsafe(32), method="pbkdf2:sha256")

_LOGIN_FORM_FIELDS = ("email", "password", "next", "csrf_token")
_REGISTER_FORM_FIELDS = ("full_name", "email", "password", "confirm_password", "csrf_token")


def safe_redirect(target: str | None, fallback: str = "/tai-khoan") -> str:
    """Chỉ cho phép chuyển hướng nội bộ cùng origin, chặn '//evil.com', '///evil.com', '\\', và ký tự điều khiển."""
    if not target or not isinstance(target, str):
        return fallback
    if target != target.strip() or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in target) or "\\" in target:
        return fallback
    if not target.startswith("/") or target.startswith("//"):
        return fallback
    parsed = urlsplit(target)
    if parsed.scheme or parsed.netloc:
        return fallback
    if not parsed.path.startswith("/") or parsed.path.startswith("//"):
        return fallback
    return target


def get_current_user() -> dict[str, Any] | None:
    """Resolve user từ session row có thẩm quyền (không tin user_id trong cookie)."""
    if hasattr(g, "current_user"):
        return g.current_user
    ss = get_server_session()
    if ss is None or ss.user_id is None:
        g.current_user = None
        return None
    user = query_one(
        "SELECT id, email, full_name, role, locked_until FROM users WHERE id = %s",
        (ss.user_id,),
    )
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


def _constant_time_equal(a: str, b: str) -> bool:
    """So sánh hằng thời gian cho mật khẩu Unicode (compare_digest chỉ nhận ASCII)."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _verify_password(stored_hash: str | None, raw_password: str) -> bool:
    """Luôn chạy một phép verify (kể cả khi không có user) và không cắt cụt mật khẩu."""
    candidate_hash = stored_hash or _DUMMY_HASH
    ok = check_password_hash(candidate_hash, raw_password)
    return ok and stored_hash is not None


# ---------------------------------------------------------------------------
# WA-04: khóa tài khoản + giới hạn tần suất + phản hồi chung
# ---------------------------------------------------------------------------


def _now_ms() -> int:
    """Thời gian hiện tại theo mili-giây, cùng nguồn đồng hồ với session (SESSION_CLOCK)."""
    clock = current_app.config.get("SESSION_CLOCK")
    if clock is not None:
        return int(clock())
    return int(time.time() * 1000)


def _lockout_config(app) -> tuple[int, int]:
    max_failures = app.config.get("LOGIN_MAX_FAILURES")
    lock_ms = app.config.get("LOGIN_LOCK_MS")
    if not isinstance(max_failures, int) or max_failures <= 0:
        raise RuntimeError("LOGIN_MAX_FAILURES phải là số nguyên dương")
    if not isinstance(lock_ms, int) or lock_ms <= 0:
        raise RuntimeError("LOGIN_LOCK_MS phải là số nguyên dương")
    return max_failures, lock_ms


@dataclass
class _AuthOutcome:
    authenticated: bool = False
    user_id: int | None = None
    session: object | None = None


def _authenticate(email: str, raw_password: str) -> _AuthOutcome:
    """Xác thực và thiết lập phiên trong MỘT transaction khóa row user (WA-04, CR-20).

    Thứ tự: khóa row user -> kiểm tra lockout -> verify mật khẩu -> cập nhật bộ đếm ->
    thu hồi phiên cũ -> chèn phiên mới -> COMMIT -> mới phát cookie xác thực.
    Mọi thay đổi trạng thái tài khoản và phiên dùng cùng connection: lỗi bất kỳ bước nào rollback
    toàn bộ (không reset bộ đếm, không phát cookie nếu transaction tạo phiên thất bại).
    Phản hồi ra ngoài luôn chung một thông báo cho mọi nhánh thất bại.
    """
    app = current_app
    max_failures, lock_ms = _lockout_config(app)
    outcome = _AuthOutcome()

    with transaction() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, password_hash, failed_logins, locked_until FROM users WHERE email = %s FOR UPDATE",
                (email,),
            )
            row = cur.fetchone()
            if row is None:
                # Không có row để khóa: vẫn chạy verify giả để giảm chênh lệch thời gian.
                _verify_password(None, raw_password)
                return outcome

            # CR-25: mốc thời gian có thẩm quyền được lấy SAU khi đã giữ khóa row user.
            # Nếu request phải chờ khóa trong lúc khóa cũ hết hạn, quyết định dùng thời điểm hiện tại.
            now = _now_ms()
            user_id = int(row["id"])
            failed = int(row["failed_logins"] or 0)
            locked_until = row["locked_until"]
            locked_until = int(locked_until) if locked_until is not None else None

            if locked_until is not None and locked_until > now:
                # Đang khóa: luôn verify (giảm chênh lệch thời gian), không đổi bộ đếm/hạn khóa.
                _verify_password(row["password_hash"], raw_password)
                record_audit("login_blocked_locked", user_id)
                return outcome

            if locked_until is not None:
                # Khóa cũ đã hết hạn: reset trạng thái trước khi xử lý lượt mới.
                failed = 0
                cur.execute(
                    "UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = %s",
                    (user_id,),
                )

            if _verify_password(row["password_hash"], raw_password):
                cur.execute(
                    "UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = %s",
                    (user_id,),
                )
                # Chèn phiên mới trong CÙNG transaction: nếu thất bại, reset bộ đếm cũng rollback.
                outcome.session = _rotate_in_transaction(cur, user_id)
                outcome.authenticated = True
                outcome.user_id = user_id
                return outcome

            failed += 1
            if failed >= max_failures:
                # CR-25: mốc bắt đầu khóa luôn tính từ thời điểm chạm ngưỡng, nhất quán.
                new_locked_until = now + lock_ms
                cur.execute(
                    "UPDATE users SET failed_logins = %s, locked_until = %s WHERE id = %s",
                    (failed, new_locked_until, user_id),
                )
                record_audit("account_locked", user_id, {"locked_until": new_locked_until})
            else:
                cur.execute("UPDATE users SET failed_logins = %s WHERE id = %s", (failed, user_id))
            record_audit("login_failed", user_id, {"reason": "invalid_credentials"})
            return outcome


def _rate_limited(limiter_name: str, event: str, user_id: int | None = None) -> Response | None:
    """Đếm lượt POST vào limiter IP. Vượt hạn mức -> 429 + Retry-After (không ghi nhận lượt)."""
    limiter = current_app.extensions[limiter_name]
    allowed, retry_after = limiter.check(client_ip())
    if allowed:
        return None
    record_audit(event, user_id, {"path": request.path[:120]})
    response = Response(
        "<!doctype html><html lang=\"vi\"><meta charset=\"utf-8\">"
        "<title>429 – Quá nhiều yêu cầu</title>"
        "<h1>429 – Quá nhiều yêu cầu</h1>"
        "<p>Bạn đã thử quá nhiều lần. Vui lòng thử lại sau.</p></html>",
        status=429,
        mimetype="text/html",
    )
    response.headers["Retry-After"] = str(retry_after)
    response.headers["Cache-Control"] = "no-store"
    return response


@auth_bp.route("/dang-nhap", methods=["GET", "POST"])
def login():
    """Đăng nhập; thành công thì rotate sang phiên xác thực phía máy chủ mới."""
    if get_current_user() is not None:
        return redirect(safe_redirect(request.args.get("next"), "/tai-khoan"))

    error = ""
    email_val = ""
    if request.method == "POST":
        # Limiter IP chạy trước mọi bước verify đắt tiền và độc lập với sự tồn tại tài khoản.
        limited = _rate_limited("login_ip_limiter", "login_rate_limited")
        if limited is not None:
            return limited
        try:
            form = whitelisted_form(request.form, _LOGIN_FORM_FIELDS)
            email_val = normalize_email(form.get("email", ""))
            raw_pw = form.get("password", "")
            if not isinstance(raw_pw, str) or not raw_pw or len(raw_pw.encode("utf-8")) > _MAX_LOGIN_PASSWORD_BYTES:
                raise ValidationError("password", _GENERIC_AUTH_ERROR)
            outcome = _authenticate(email_val, raw_pw)
            if not outcome.authenticated:
                error = _GENERIC_AUTH_ERROR
            else:
                # Transaction (xác thực + rotation) đã commit: giờ mới phát cookie xác thực.
                _publish_rotation(outcome.session)
                record_audit("login_success", int(outcome.user_id))
                return redirect(safe_redirect(form.get("next") or request.args.get("next"), "/tai-khoan"))
        except ValidationError:
            error = _GENERIC_AUTH_ERROR

    status = 401 if request.method == "POST" and error else 200
    return (
        render_template(
            "login.html",
            error=error,
            email=email_val,
            next_url=safe_redirect(request.args.get("next"), "/tai-khoan"),
        ),
        status,
    )


@auth_bp.route("/dang-ky", methods=["GET", "POST"])
def register():
    """Đăng ký tài khoản; role do server quyết định (schema default 'customer')."""
    if get_current_user() is not None:
        return redirect("/tai-khoan")

    errors: dict[str, str] = {}
    form_values = {"full_name": "", "email": ""}
    status = 200
    if request.method == "POST":
        # WA-04: giới hạn IP cho đăng ký trước khi băm scrypt/INSERT; không tạo user khi bị chặn.
        limited = _rate_limited("register_ip_limiter", "register_rate_limited")
        if limited is not None:
            return limited
        try:
            form = whitelisted_form(request.form, _REGISTER_FORM_FIELDS)
            form_values["full_name"] = form.get("full_name", "")
            form_values["email"] = form.get("email", "")
            full_name = clean_str(
                form.get("full_name"),
                "full_name",
                min_len=2,
                max_len=80,
                pattern=PATTERNS["person_name"],
            )
            email_val = normalize_email(form.get("email", ""))
            raw_pw = password(form.get("password"), "password", email_val)
            confirm = form.get("confirm_password")
            if not isinstance(confirm, str) or not confirm:
                raise ValidationError("confirm_password", "Vui lòng nhập lại mật khẩu.")
            if not _constant_time_equal(confirm, raw_pw):
                raise ValidationError("confirm_password", "Mật khẩu xác nhận không khớp.")

            pw_hash = generate_password_hash(raw_pw, method="scrypt")
            try:
                with transaction() as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            "INSERT INTO users (email, full_name, password_hash, created_at) "
                            "VALUES (%s, %s, %s, %s)",
                            (email_val, full_name, pw_hash, int(time.time() * 1000)),
                        )
                        new_id = int(cur.lastrowid or 0)
            except IntegrityError as exc:
                code = exc.args[0] if exc.args else None
                if code != _ER_DUP_ENTRY:
                    raise
                # Thông báo chung: không xác nhận email đã tồn tại.
                errors["email"] = "Không thể đăng ký với thông tin này. Vui lòng kiểm tra lại."
                status = 400
            else:
                record_audit("register", new_id)
                return redirect(url_for("auth.login"))
        except ValidationError as exc:
            errors[exc.field] = exc.message
            status = 400

    return render_template("register.html", errors=errors, values=form_values), status


@auth_bp.route("/dang-xuat", methods=["POST"])
def logout():
    """Đăng xuất: thu hồi phiên phía máy chủ trước, xóa cookie và cache request-local."""
    ss = get_server_session()
    user_id = ss.user_id if ss is not None else None
    revoked = revoke_session()
    if user_id is not None:
        record_audit("logout", int(user_id))
    if not revoked:
        # Không render template (base.html sẽ truy vấn CSDL đang lỗi lần nữa).
        return Response(
            "<!doctype html><html lang=\"vi\"><meta charset=\"utf-8\">"
            "<title>503 – Hệ thống tạm thời không khả dụng</title>"
            "<h1>503 – Hệ thống tạm thời không khả dụng</h1>"
            "<p>Không thể kết thúc phiên lúc này. Vui lòng thử lại.</p></html>",
            status=503,
            mimetype="text/html",
        )
    return redirect("/")
