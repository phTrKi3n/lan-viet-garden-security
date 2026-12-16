"""WB-03: giỏ hàng trong phiên Flask đã ký, không lưu giá hay địa chỉ vào cookie."""
from flask import Blueprint, redirect, render_template, request, session, url_for

from flask_app.repositories.catalog_repo import get_product_by_id
from flask_app.repositories.order_repo import create_order_atomic
from flask_app.security.audit import record_audit
from flask_app.security.auth import get_current_user, login_required
from flask_app.security.validate import (
    PATTERNS, ValidationError, clean_str, validate_int, validate_positive_id, whitelisted_form,
)

cart_bp = Blueprint("cart", __name__)


@cart_bp.after_request
def prevent_cache(response):
    response.headers["Cache-Control"] = "no-store"
    return response


@cart_bp.get("/gio-hang")
@login_required
def view():
    lines = []
    total = 0
    available = True
    for key, qty in session.get("cart", {}).items():
        product = get_product_by_id(int(key))
        if not product or product["stock"] < qty:
            available = False
        subtotal = product["price"] * qty if product else 0
        total += subtotal
        lines.append(dict(id=key, product=product, qty=qty, subtotal=subtotal))
    return render_template("cart.html", lines=lines, total=total, available=available)


@cart_bp.post("/gio-hang/<action>")
@login_required
def change(action):
    if action not in ("them", "sua", "xoa"):
        raise ValidationError("action", "Thao tác không hợp lệ.", 404)
    fields = ("csrf_token", "product_id")
    data = whitelisted_form(request.form, fields if action == "xoa" else fields + ("quantity",))
    pid = validate_positive_id(data.get("product_id"), "product_id")
    key = str(pid)
    cart = dict(session.get("cart", {}))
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
    data = whitelisted_form(request.form, ("csrf_token", "phone", "address", "note"))
    phone = clean_str(data.get("phone"), "phone", max_len=15, pattern=PATTERNS["phone"])
    address = clean_str(data.get("address"), "address", min_len=10, max_len=200)
    note = clean_str(data.get("note"), "note", max_len=300, optional=True, multiline=True)
    user_id = int(get_current_user()["id"])
    items = [(int(key), qty) for key, qty in session.get("cart", {}).items()]
    order_id = create_order_atomic(user_id, items, phone, address, note)
    session.pop("cart", None)
    record_audit("order_created", user_id, {"orderId": order_id})
    return redirect(url_for("orders.order_detail_page", raw_order_id=order_id), 303)
