"""Routes danh mục, tìm kiếm và chi tiết sản phẩm (TV3: WA-01, WA-03, DB-02)."""
from __future__ import annotations

from flask import Blueprint, jsonify, render_template, request

from flask_app.repositories.catalog_repo import (
    get_product_by_slug,
    list_featured,
    list_products,
    search_products,
)
from flask_app.security.validate import PATTERNS, clean_str

catalog_bp = Blueprint("catalog", __name__)


@catalog_bp.route("/")
def home():
    """Trang chủ hiển thị tối đa 8 sản phẩm hoa lan nổi bật."""
    featured = list_featured(limit=8)
    return render_template("home.html", featured=featured)


@catalog_bp.route("/san-pham")
def products_page():
    """Danh mục và tìm kiếm sản phẩm; đầu ra tự động escape bởi Jinja2 (chống XSS - WA-01)."""
    raw_q = request.args.get("q", "")
    keyword = clean_str(raw_q, "q", min_len=1, max_len=60, optional=True)
    products = search_products(keyword) if keyword else list_products()
    return render_template("products.html", products=products, q=keyword)


@catalog_bp.route("/san-pham/<slug>")
def product_detail_page(slug: str):
    """Chi tiết sản phẩm theo slug hợp lệ."""
    clean_slug = clean_str(slug, "slug", min_len=1, max_len=80, pattern=PATTERNS["slug"])
    product = get_product_by_slug(clean_slug)
    if product is None:
        return render_template("404.html"), 404
    return render_template("product_detail.html", product=product)


@catalog_bp.route("/api/products")
def api_products():
    """API JSON trả danh sách/tìm kiếm sản phẩm với cùng logic kiểm tra đầu vào."""
    if request.args.get("featured") == "1":
        return jsonify({"products": list_featured(limit=8)})
    raw_q = request.args.get("q", "")
    keyword = clean_str(raw_q, "q", min_len=1, max_len=60, optional=True)
    products = search_products(keyword) if keyword else list_products()
    return jsonify({"products": products})


@catalog_bp.route("/api/products/<slug>")
def api_product_detail(slug: str):
    """API JSON trả chi tiết sản phẩm theo slug."""
    clean_slug = clean_str(slug, "slug", min_len=1, max_len=80, pattern=PATTERNS["slug"])
    product = get_product_by_slug(clean_slug)
    if product is None:
        return jsonify({"error": "Không tìm thấy sản phẩm."}), 404
    return jsonify({"product": product})
