"""Routes tài khoản và xem đơn hàng có kiểm soát truy cập theo chủ sở hữu (TV3: WB-04, WA-01, WA-03)."""
from __future__ import annotations

from flask import Blueprint, jsonify, make_response, render_template

from flask_app.repositories.order_repo import (
    get_order_for_user,
    list_order_items_for_user,
    list_orders_for_user,
)
from flask_app.security.audit import record_audit
from flask_app.security.auth import get_current_user, login_required
from flask_app.security.validate import ValidationError, validate_positive_id

orders_bp = Blueprint("orders", __name__)


def _no_store(response):
    response.headers["Cache-Control"] = "no-store"
    return response


@orders_bp.route("/tai-khoan")
@login_required
def account_page():
    """Trang tài khoản chỉ liệt kê đơn hàng thuộc về người dùng đang đăng nhập."""
    user = get_current_user()
    assert user is not None
    orders = list_orders_for_user(int(user["id"]))
    resp = make_response(render_template("account.html", user=user, orders=orders))
    return _no_store(resp)


@orders_bp.route("/tai-khoan/don-hang/<raw_order_id>")
@login_required
def order_detail_page(raw_order_id: str):
    """Xem chi tiết đơn hàng khi và chỉ khi đã xác thực và đúng chủ sở hữu (WB-04)."""
    user = get_current_user()
    assert user is not None
    user_id = int(user["id"])

    try:
        order_id = validate_positive_id(raw_order_id, "id")
    except ValidationError:
        return _no_store(make_response(render_template("404.html"), 404))

    order = get_order_for_user(order_id, user_id)
    if order is None:
        # Không tiết lộ đơn hàng thuộc người khác hay không tồn tại; ghi log kiểm toán
        record_audit("order_access_denied", user_id, {"orderId": order_id})
        return _no_store(make_response(render_template("404.html"), 404))

    items = list_order_items_for_user(order_id, user_id)
    raw_note = str(order.get("note") or "")
    prefix = "[PTTT: Chuyển khoản ngân hàng]"
    if raw_note.startswith(prefix):
        payment_method = "bank_transfer"
        payment_label = "Chuyển khoản ngân hàng (mô phỏng QR)"
        display_note = raw_note[len(prefix) :].strip()
    else:
        payment_method = "cod"
        payment_label = "Thanh toán khi nhận hàng (COD)"
        display_note = raw_note
    resp = make_response(
        render_template(
            "order_detail.html",
            order=order,
            items=items,
            payment_method=payment_method,
            payment_label=payment_label,
            display_note=display_note,
        )
    )
    return _no_store(resp)


@orders_bp.route("/api/orders")
@login_required
def api_orders():
    """API JSON trả danh sách đơn hàng của chính tài khoản đang đăng nhập."""
    user = get_current_user()
    assert user is not None
    orders = list_orders_for_user(int(user["id"]))
    return _no_store(jsonify({"orders": orders}))


@orders_bp.route("/api/orders/<raw_order_id>")
@login_required
def api_order_detail(raw_order_id: str):
    """API JSON xem chi tiết đơn hàng; trả 404 nếu đơn không thuộc về người dùng."""
    user = get_current_user()
    assert user is not None
    user_id = int(user["id"])

    try:
        order_id = validate_positive_id(raw_order_id, "id")
    except ValidationError:
        return _no_store(make_response(jsonify({"error": "Không tìm thấy đơn hàng."}), 404))

    order = get_order_for_user(order_id, user_id)
    if order is None:
        record_audit("order_access_denied", user_id, {"orderId": order_id})
        return _no_store(make_response(jsonify({"error": "Không tìm thấy đơn hàng."}), 404))

    items = list_order_items_for_user(order_id, user_id)
    return _no_store(jsonify({"order": order, "items": items}))
