"""CSRF Protection (WA-02) với Flask-WTF; seed có thẩm quyền nằm ở sessions.csrf_token."""
from __future__ import annotations

import logging

from flask import Flask, Response, current_app, g, jsonify, render_template, request, session
from flask_wtf import CSRFProtect
from flask_wtf.csrf import CSRFError

from flask_app.security.session import ensure_csrf_seed, get_server_session
from flask_app.security.throttle import client_ip

log = logging.getLogger(__name__)

csrf = CSRFProtect()

# Khóa Flask-WTF dùng để lưu token gốc trong Flask session (mặc định WTF_CSRF_FIELD_NAME).
_WTF_SESSION_KEY = "csrf_token"
_SEED_MARKER_KEY = "_lv_csrf_seed"
# Chỉ các trang render form thay đổi dữ liệu mới cần guest session khi GET.
_CSRF_FORM_ENDPOINTS = frozenset({"auth.login", "auth.register", "catalog.contact_page"})


def init_csrf(app: Flask, *, secure: bool) -> None:
    """Bật CSRF toàn cục; không exempt login/register/logout.

    WTF_CSRF_SSL_STRICT chỉ là kiểm tra Referer cho request HTTPS - KHÔNG phải cơ chế
    liên kết seed với phiên phía máy chủ.
    """
    # CR-09: token CSRF có thời hạn 30 phút, do Flask-WTF ký/kiểm tra timestamp.
    # Hết hạn token bị từ chối kể cả khi phiên phía máy chủ còn hiệu lực.
    app.config.setdefault("WTF_CSRF_TIME_LIMIT", 1800)
    app.config.setdefault("WTF_CSRF_SSL_STRICT", secure)

    # Đăng ký TRƯỚC csrf.init_app để chạy trước validate_csrf trong chuỗi before_request.
    app.before_request(sync_csrf_seed)
    csrf.init_app(app)

    @app.errorhandler(CSRFError)
    def handle_csrf_error(err: CSRFError) -> Response:
        log.warning("csrf rejected: %s path=%s", err.description, request.path)
        _record_csrf_rejection(err.description)
        if request.path.startswith("/api/"):
            return jsonify({"error": "Phiên làm việc không hợp lệ. Vui lòng tải lại trang và thử lại."}), 400
        reason = "hết hạn" if "expired" in (err.description or "").lower() else "không hợp lệ"
        return (
            render_template(
                "404.html",
                status_code=400,
                title="Phiên làm việc không hợp lệ",
                message=f"Mã bảo vệ CSRF đã {reason}. Vui lòng tải lại trang và thử lại.",
            ),
            400,
        )

    @app.after_request
    def no_store_auth_pages(response: Response) -> Response:
        if request.endpoint in {"auth.login", "auth.register"}:
            response.headers["Cache-Control"] = "no-store"
        return response


def sync_csrf_seed() -> Response | None:
    """Sau khi phiên phía máy chủ hợp lệ được nạp, ép seed CSRF có thẩm quyền vào Flask session.

    - Không tạo guest session cho HEAD/OPTIONS hoặc route không có form thay đổi dữ liệu.
    - Giới hạn tần suất tạo guest session theo IP đối với GET cookie-less trên form endpoint.
    - Không tin seed nằm trong signed cookie nếu không khớp session row.
    - Khi SID/seed rotate, token dẫn xuất cũ bị bỏ để Flask-WTF sinh lại từ seed mới.
    """
    ss = get_server_session()
    if ss is None:
        if request.endpoint in _CSRF_FORM_ENDPOINTS:
            if request.method == "HEAD":
                session.pop(_WTF_SESSION_KEY, None)
                session.pop(_SEED_MARKER_KEY, None)
                return Response("", status=200, mimetype="text/html")
            if request.method == "OPTIONS":
                session.pop(_WTF_SESSION_KEY, None)
                session.pop(_SEED_MARKER_KEY, None)
                resp = Response("", status=204, mimetype="text/plain")
                resp.headers["Allow"] = "GET, POST"
                return resp
            if request.method == "GET":
                limiter = current_app.extensions.get("guest_session_ip_limiter")
                if limiter is not None:
                    allowed, retry_after = limiter.check(client_ip())
                    if not allowed:
                        from flask_app.security.audit import record_audit

                        record_audit("guest_session_rate_limited", None, {"path": request.path[:120]})
                        resp = Response(
                            "<!doctype html><html lang=\"vi\"><meta charset=\"utf-8\">"
                            "<title>429 – Quá nhiều yêu cầu</title>"
                            "<h1>429 – Quá nhiều yêu cầu</h1>"
                            "<p>Bạn đã tải trang quá nhiều lần. Vui lòng thử lại sau.</p></html>",
                            status=429,
                            mimetype="text/html",
                        )
                        resp.headers["Retry-After"] = str(retry_after)
                        resp.headers["Cache-Control"] = "no-store"
                        return resp
                seed = ensure_csrf_seed()
            else:
                session.pop(_WTF_SESSION_KEY, None)
                session.pop(_SEED_MARKER_KEY, None)
                return None
        else:
            # Không có phiên hợp lệ cho request thay đổi dữ liệu: không tạo row, không tin
            # seed cũ trong cookie. Flask-WTF sẽ từ chối vì thiếu token gốc trong session.
            session.pop(_WTF_SESSION_KEY, None)
            session.pop(_SEED_MARKER_KEY, None)
            return None
    else:
        seed = ss.csrf_seed

    if session.get(_SEED_MARKER_KEY) != seed:
        session.pop(_WTF_SESSION_KEY, None)
        session[_SEED_MARKER_KEY] = seed
    # Flask-WTF so sánh token gửi lên với session[WTF_CSRF_FIELD_NAME]; đặt bằng seed có thẩm quyền.
    session[_WTF_SESSION_KEY] = seed
    return None


def _record_csrf_rejection(reason: str) -> None:
    """Ghi audit an toàn (không chứa token) khi CSRF bị từ chối."""
    from flask_app.security.audit import record_audit

    ss = get_server_session()
    record_audit(
        "csrf_rejected",
        ss.user_id if ss is not None else None,
        {"reason": (reason or "")[:80], "method": request.method, "path": request.path[:120]},
    )
