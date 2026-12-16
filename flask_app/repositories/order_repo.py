"""Repository đơn hàng gắn chặt kiểm soát chủ sở hữu và truy vấn tham số hóa (WB-04, WA-03, DB-02)."""
from __future__ import annotations

import time
from typing import Any, Sequence

from flask_app.db import execute, query_all, query_one, transaction
from flask_app.security.validate import ValidationError, validate_int


def list_orders_for_user(user_id: int, limit: int = 100) -> list[dict[str, Any]]:
    """Chỉ trả về các đơn hàng thuộc về `user_id` hiện tại."""
    return query_all(
        "SELECT id, total, status, created_at FROM orders "
        "WHERE user_id = %s ORDER BY id DESC LIMIT %s",
        (int(user_id), int(limit)),
    )


def get_order_for_user(order_id: int, user_id: int) -> dict[str, Any] | None:
    """Lấy chi tiết đơn hàng khi và chỉ khi `orders.user_id == user_id` (chống IDOR - WB-04)."""
    return query_one(
        "SELECT id, user_id, total, status, phone, address, note, created_at "
        "FROM orders WHERE id = %s AND user_id = %s",
        (int(order_id), int(user_id)),
    )


def list_order_items_for_user(order_id: int, user_id: int) -> list[dict[str, Any]]:
    """Lấy danh sách mặt hàng trong đơn, đồng thời tái kiểm tra chủ sở hữu đơn ở lớp SQL."""
    return query_all(
        "SELECT p.name, p.slug, oi.quantity, oi.unit_price "
        "FROM order_items oi "
        "JOIN orders o ON o.id = oi.order_id "
        "JOIN products p ON p.id = oi.product_id "
        "WHERE oi.order_id = %s AND o.user_id = %s "
        "ORDER BY oi.product_id ASC",
        (int(order_id), int(user_id)),
    )


def create_order_atomic(
    user_id: int,
    items: Sequence[tuple[int, int]],
    phone: str,
    address: str,
    note: str = "",
) -> int:
    """Hợp đồng đặt hàng nguyên tử dùng chung cho TV5 (tính giá phía server + trừ tồn kho có điều kiện)."""
    if not items or len(items) > 20:
        raise ValidationError("items", "Giỏ hàng không hợp lệ.")

    seen = set()
    for product_id, quantity in items:
        validate_int(product_id, "product_id", min_val=1, max_val=9_999_999_999)
        validate_int(quantity, "quantity", min_val=1, max_val=20)
        if product_id in seen:
            raise ValidationError("items", "Mã sản phẩm bị lặp.")
        seen.add(product_id)

    with transaction():
        total = 0
        priced: list[tuple[int, int, int]] = []
        # Khóa theo cùng thứ tự giữa các đơn để hạn chế deadlock.
        for product_id, quantity in sorted(items):
            product = query_one(
                "SELECT id, name, price, stock FROM products WHERE id = %s FOR UPDATE",
                (int(product_id),),
            )
            if product is None:
                raise ValidationError("items", "Sản phẩm không tồn tại.")
            if int(product["stock"]) < int(quantity):
                raise ValidationError(
                    "items",
                    f'"{product["name"]}" chỉ còn {product["stock"]} chậu.',
                    status=409,
                )
            unit_price = int(product["price"])
            total += unit_price * int(quantity)
            priced.append((int(product_id), int(quantity), unit_price))

        validate_int(total, "total", min_val=1, max_val=2_147_483_647)
        _, order_id = execute(
            "INSERT INTO orders (user_id, total, phone, address, note, created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (int(user_id), total, phone, address, note, int(time.time() * 1000)),
        )
        for product_id, quantity, unit_price in priced:
            updated, _ = execute(
                "UPDATE products SET stock = stock - %s WHERE id = %s AND stock >= %s",
                (quantity, product_id, quantity),
            )
            if updated != 1:
                raise ValidationError("items", "Sản phẩm vừa hết hàng.", status=409)
            execute(
                "INSERT INTO order_items (order_id, product_id, quantity, unit_price) "
                "VALUES (%s, %s, %s, %s)",
                (order_id, product_id, quantity, unit_price),
            )
        return order_id
