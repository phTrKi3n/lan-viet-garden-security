"""Routes danh mục, tìm kiếm và chi tiết sản phẩm (TV3: WA-01, WA-03, DB-02)."""
from __future__ import annotations

from flask import Blueprint, jsonify, make_response, render_template, request

from flask_app.repositories.catalog_repo import (
    create_contact_message,
    filter_products,
    get_product_by_slug,
    list_featured,
    list_products,
    list_species,
    search_products,
)
from flask_app.security.audit import record_audit
from flask_app.security.auth import _rate_limited, get_current_user
from flask_app.security.validate import PATTERNS, ValidationError, clean_str, normalize_email, whitelisted_form

catalog_bp = Blueprint("catalog", __name__)


@catalog_bp.route("/")
def home():
    """Trang chủ hiển thị tối đa 8 sản phẩm hoa lan nổi bật."""
    featured = list_featured(limit=8)
    return render_template("home.html", featured=featured)


@catalog_bp.route("/san-pham")
def products_page():
    """Danh mục, lọc theo dòng lan, sắp xếp và tìm kiếm sản phẩm (chống XSS - WA-01)."""
    keyword = clean_str(request.args.get("q", ""), "q", min_len=1, max_len=60, optional=True)
    species = clean_str(request.args.get("species", ""), "species", min_len=1, max_len=80, optional=True)
    sort = clean_str(request.args.get("sort", ""), "sort", min_len=1, max_len=20, optional=True) or "default"
    if sort not in ("default", "price_asc", "price_desc"):
        raise ValidationError("sort", "Tùy chọn sắp xếp không hợp lệ.")
    products = filter_products(keyword=keyword, species=species, sort=sort)
    return render_template(
        "products.html",
        products=products,
        q=keyword,
        selected_species=species,
        selected_sort=sort,
        species_list=list_species(),
    )


@catalog_bp.route("/about-us")
def about_page():
    """Trang giới thiệu vườn lan (chuyển đổi đầy đủ từ bản gốc web_lan_viet)."""
    return render_template("about.html")


@catalog_bp.route("/lien-he", methods=["GET", "POST"])
def contact_page():
    """Trang liên hệ & gửi lời nhắn tư vấn (CSRF + validation whitelist + rate limit)."""
    if request.method == "GET":
        resp = make_response(render_template("contact.html", form_values={}))
        resp.headers["Cache-Control"] = "no-store"
        return resp

    user = get_current_user()
    user_id = int(user["id"]) if user is not None else None
    blocked = _rate_limited("contact_ip_limiter", "contact_rate_limited", user_id=user_id)
    if blocked is not None:
        return blocked

    data = whitelisted_form(request.form, ("csrf_token", "name", "email", "message"))
    form_values = {
        "name": str(data.get("name") or "")[:80],
        "email": str(data.get("email") or "")[:254],
        "message": str(data.get("message") or "")[:2000],
    }
    try:
        name = clean_str(data.get("name"), "name", min_len=2, max_len=80, pattern=PATTERNS["person_name"])
        email = normalize_email(data.get("email"))
        message = clean_str(data.get("message"), "message", min_len=10, max_len=2000, multiline=True)
    except ValidationError as err:
        resp = make_response(render_template("contact.html", error_message=err.message, form_values=form_values), 400)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    create_contact_message(name, email, message)
    record_audit("contact_submitted", user_id, {"email": email})
    resp = make_response(
        render_template(
            "contact.html",
            success_message="Cảm ơn bạn đã liên hệ! Vườn lan sẽ phản hồi sớm nhất.",
            form_values={},
        )
    )
    resp.headers["Cache-Control"] = "no-store"
    return resp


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
