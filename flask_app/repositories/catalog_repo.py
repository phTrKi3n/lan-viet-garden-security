"""Repository danh mục & tìm kiếm sản phẩm hoa lan (WA-03, DB-02)."""
from __future__ import annotations

import time
from typing import Any

from flask_app.db import escape_like, execute, query_all, query_one

PRODUCT_COLUMNS = (
    "id, slug, name, species, description, care, price, stock, color, accent, featured"
)


def list_products(limit: int = 50) -> list[dict[str, Any]]:
    """Lấy danh sách sản phẩm nổi bật trước, giới hạn tối đa `limit` bản ghi."""
    return query_all(
        f"SELECT {PRODUCT_COLUMNS} FROM products ORDER BY featured DESC, id ASC LIMIT %s",
        (int(limit),),
    )


def list_featured(limit: int = 8) -> list[dict[str, Any]]:
    """Lấy tối đa `limit` sản phẩm nổi bật cho trang chủ."""
    return query_all(
        f"SELECT {PRODUCT_COLUMNS} FROM products WHERE featured = 1 ORDER BY id ASC LIMIT %s",
        (int(limit),),
    )


def search_products(keyword: str, limit: int = 50) -> list[dict[str, Any]]:
    """Tìm kiếm sản phẩm theo tên hoặc dòng lan với LIKE đã escape và tham số hóa."""
    escaped = escape_like(keyword)
    like_pattern = f"%{escaped}%"
    return query_all(
        f"SELECT {PRODUCT_COLUMNS} FROM products "
        "WHERE name LIKE %s ESCAPE '\\\\' OR species LIKE %s ESCAPE '\\\\' "
        "ORDER BY featured DESC, id ASC LIMIT %s",
        (like_pattern, like_pattern, int(limit)),
    )


def get_product_by_slug(slug: str) -> dict[str, Any] | None:
    """Tra cứu chi tiết một sản phẩm theo slug đã kiểm tra whitelist."""
    return query_one(
        f"SELECT {PRODUCT_COLUMNS} FROM products WHERE slug = %s",
        (slug,),
    )


def get_product_by_id(product_id: int) -> dict[str, Any] | None:
    """Hợp đồng dùng chung cho TV5 khi xác thực sản phẩm và tính giá phía máy chủ."""
    return query_one(
        "SELECT id, name, price, stock FROM products WHERE id = %s",
        (int(product_id),),
    )


def list_species() -> list[str]:
    """Lấy danh sách các dòng lan hiện có để hiển thị bộ lọc."""
    rows = query_all("SELECT DISTINCT species FROM products ORDER BY species ASC")
    return [str(r["species"]) for r in rows if r.get("species")]


def filter_products(
    keyword: str = "",
    species: str = "",
    sort: str = "default",
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Lọc theo từ khóa, dòng lan và sắp xếp giá bằng truy vấn tham số hóa 100%."""
    like_pattern = f"%{escape_like(keyword)}%" if keyword else ""
    sort_mode = sort if sort in ("price_asc", "price_desc") else "default"
    return query_all(
        f"SELECT {PRODUCT_COLUMNS} FROM products "
        "WHERE (%s = '' OR name LIKE %s ESCAPE '\\\\' OR species LIKE %s ESCAPE '\\\\') "
        "AND (%s = '' OR species = %s) "
        "ORDER BY CASE WHEN %s = 'price_asc' THEN price WHEN %s = 'price_desc' THEN -price END ASC, "
        "featured DESC, id ASC LIMIT %s",
        (
            keyword,
            like_pattern,
            like_pattern,
            species,
            species,
            sort_mode,
            sort_mode,
            int(limit),
        ),
    )


def create_contact_message(name: str, email: str, message: str) -> int:
    """Lưu tin nhắn liên hệ từ biểu mẫu công khai (chỉ dùng INSERT trên contact_messages)."""
    _, msg_id = execute(
        "INSERT INTO contact_messages (name, email, message, created_at) VALUES (%s, %s, %s, %s)",
        (name, email, message, int(time.time() * 1000)),
    )
    return msg_id
