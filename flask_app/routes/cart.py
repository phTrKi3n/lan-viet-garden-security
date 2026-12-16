"""WB-03: giỏ hàng trong phiên Flask đã ký, không lưu giá hay địa chỉ vào cookie."""
import hmac
import secrets

from flask import Blueprint, redirect, render_template, request, session, url_for

from flask_app.repositories.catalog_repo import get_product_by_id
from flask_app.repositories.order_repo import create_order_atomic
from flask_app.security.audit import record_audit
from flask_app.security.auth import _rate_limited, get_current_user, login_required
from flask_app.security.validate import (
    PATTERNS, ValidationError, clean_str, validate_int, validate_positive_id, whitelisted_form,
)

cart_bp = Blueprint("cart", __name__)
BANK_TRANSFER_PREFIX = "[PTTT: Chuyển khoản ngân hàng]"


@cart_bp.after_request
def prevent_cache(response):
    response.headers["Cache-Control"] = "no-store"
    return response


def _safe_cart() -> dict[str, int]:
    """Đọc session['cart'] phòng thủ, luôn trả về dict hợp lệ kể cả khi cookie bị giả mạo/sai kiểu."""
    raw = session.get("cart")
    if not isinstance(raw, dict):
        return {}
    clean: dict[str, int] = {}
    for k, v in raw.items():
        if isinstance(k, str) and k.isdigit() and isinstance(v, int) and not isinstance(v, bool) and v > 0:
            clean[k] = v
    return clean


@cart_bp.get("/gio-hang")
@login_required
def view():
    lines = []
    total = 0
    available = True
    for key, qty in _safe_cart().items():
        product = get_product_by_id(int(key))
        if not product or product["stock"] < qty:
            available = False
        subtotal = product["price"] * qty if product else 0
        total += subtotal
        lines.append(dict(id=key, product=product, qty=qty, subtotal=subtotal))
    if not session.get("checkout_token"):
        session["checkout_token"] = secrets.token_urlsafe(24)
    return render_template(
        "cart.html",
        lines=lines,
        total=total,
        available=available,
        checkout_token=session["checkout_token"],
    )


@cart_bp.post("/gio-hang/<action>")
@login_required
def change(action):
    if action not in ("them", "sua", "xoa"):
        raise ValidationError("action", "Thao tác không hợp lệ.", 404)
    fields = ("csrf_token", "product_id")
    data = whitelisted_form(request.form, fields if action == "xoa" else fields + ("quantity",))
    pid = validate_positive_id(data.get("product_id"), "product_id")
    key = str(pid)
    cart = _safe_cart()
    if action != "them" and key not in cart:
        raise ValidationError("product_id", "Sản phẩm không có trong giỏ.", 404)
    if action == "xoa":
        del cart[key]
    else:
        raw = clean_str(data.get("quantity"), "quantity", max_len=2, pattern=PATTERNS["id"])
        qty = int(raw) + (cart.get(key, 0) if action == "them" else 0)
        validate_int(qty, "quantity", min_val=1, max_val=20)
        if key not in cart and len(cart) >= 20:
            raise ValidationError("items", "Giỏ hàng tối đa 20 loại sản phẩm.")
        product = get_product_by_id(pid)
        if not product:
            raise ValidationError("product_id", "Sản phẩm không tồn tại.", 404)
        if product["stock"] < qty:
            raise ValidationError("quantity", "Không đủ hàng trong kho.", 409)
        cart[key] = qty
    session["cart"] = cart
    return redirect(url_for("cart.view"), 303)


@cart_bp.post("/dat-hang")
@login_required
def checkout():
    user_id = int(get_current_user()["id"])
    blocked = _rate_limited("order_ip_limiter", "order_rate_limited", user_id=user_id)
    if blocked is not None:
        return blocked

    data = whitelisted_form(request.form, ("csrf_token", "phone", "address", "note", "idempotency_key", "payment_method"))
    phone = clean_str(data.get("phone"), "phone", max_len=15, pattern=PATTERNS["phone"])
    address = clean_str(data.get("address"), "address", min_len=10, max_len=200)
    payment_method = (data.get("payment_method") or "cod").strip()
    if payment_method not in ("cod", "bank_transfer"):
        raise ValidationError("payment_method", "Phương thức thanh toán không hợp lệ.")
    if payment_method == "bank_transfer":
        raw_note = clean_str(data.get("note"), "note", max_len=260, optional=True, multiline=True)
        stored_note = f"{BANK_TRANSFER_PREFIX} {raw_note}" if raw_note else BANK_TRANSFER_PREFIX
    else:
        stored_note = clean_str(data.get("note"), "note", max_len=300, optional=True, multiline=True)

    if "idempotency_key" in data:
        submitted_key = clean_str(data.get("idempotency_key"), "idempotency_key", max_len=128, optional=True) or ""
        expected_key = session.pop("checkout_token", None)
        if not submitted_key or not isinstance(expected_key, str) or not hmac.compare_digest(expected_key, submitted_key):
            record_audit("order_replay_blocked", user_id, {"reason": "invalid_or_reused_idempotency_key"})
            return (
                render_template(
                    "404.html",
                    status_code=409,
                    title="Đơn hàng đã được xử lý",
                    message="Phiên đặt hàng này đã được gửi hoặc hết hạn. Vui lòng tải lại giỏ hàng để kiểm tra.",
                ),
                409,
            )

    items = [(int(key), qty) for key, qty in _safe_cart().items()]
    order_id = create_order_atomic(user_id, items, phone, address, stored_note)
    session.pop("cart", None)
    session.pop("checkout_token", None)
    record_audit("order_created", user_id, {"orderId": order_id, "paymentMethod": payment_method})
    return redirect(url_for("orders.order_detail_page", raw_order_id=order_id), 303)
