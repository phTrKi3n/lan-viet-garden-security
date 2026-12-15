"""Kiểm thử tự động WA-03 & DB-02: Chống SQL Injection và kiểm tra tĩnh 100% truy vấn tham số hóa."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from flask_app import create_app
from flask_app.repositories.order_repo import create_order_atomic, get_order_for_user, list_order_items_for_user
from flask_app.security.validate import ValidationError
from tests.conftest import REPO_ROOT, login_as, mysql_is_reachable

SQLI_PAYLOADS = [
    "' OR '1'='1",
    "' OR 1=1 -- ",
    "%' UNION SELECT 1,2,3,4,5,6,7,8,9,10,11 -- ",
    "'; DROP TABLE products; --",
    "\" OR \"\"=\"",
]


def test_sqli_payloads_in_product_search_return_no_leak_and_keep_table_intact(client):
    for payload in SQLI_PAYLOADS:
        resp = client.get("/api/products", query_string={"q": payload})
        assert resp.status_code == 200
        assert resp.get_json()["products"] == []

        page = client.get("/san-pham", query_string={"q": payload})
        assert page.status_code == 200

    # Bảng products vẫn nguyên vẹn với 5 sản phẩm test
    all_resp = client.get("/api/products")
    assert all_resp.status_code == 200
    assert len(all_resp.get_json()["products"]) == 5


def test_like_wildcards_percent_and_underscore_are_escaped(client):
    # Tìm '%' chỉ khớp đúng sản phẩm có chữ '%' thật ("Lan 100% Tự Nhiên_VIP"), không khớp tất cả 5 sản phẩm
    resp_pct = client.get("/api/products", query_string={"q": "%"})
    assert resp_pct.status_code == 200
    slugs_pct = [p["slug"] for p in resp_pct.get_json()["products"]]
    assert slugs_pct == ["lan-100-phan-tram"]

    # Tìm '_' chỉ khớp sản phẩm có dấu '_' thật
    resp_underscore = client.get("/api/products", query_string={"q": "_VIP"})
    assert resp_underscore.status_code == 200
    slugs_u = [p["slug"] for p in resp_underscore.get_json()["products"]]
    assert slugs_u == ["lan-100-phan-tram"]


def test_sqli_payloads_in_slug_and_order_id_are_rejected(client):
    login_as(client, "an.nguyen@demo.local", "LanViet@An2026!")

    for bad_slug in ("ho-diep' OR '1'='1", "1; DROP TABLE products", "../../etc/passwd"):
        assert client.get(f"/api/products/{bad_slug}").status_code in (400, 404)
        assert client.get(f"/san-pham/{bad_slug}").status_code in (400, 404)

    for bad_id in ("1 OR 1=1", "1 UNION SELECT 1,2,3,4,5,6,7,8"):
        assert client.get(f"/api/orders/{bad_id}").status_code == 404
        assert client.get(f"/tai-khoan/don-hang/{bad_id}").status_code == 404


def test_static_ast_audit_no_sql_string_interpolation_in_flask_app():
    """Rà mã tĩnh AST: mọi câu SQL gọi DAL chỉ được phép nội suy hằng cột cố định, không nối biến đầu vào."""
    target_dir = REPO_ROOT / "flask_app"
    db_funcs = {"query_all", "query_one", "execute"}

    # Cho phép duy nhất hằng PRODUCT_COLUMNS (tên cột tĩnh) được f-string trong catalog_repo.py
    allowed_fstring_names = {"PRODUCT_COLUMNS"}

    for py_file in target_dir.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func_name = None
                if isinstance(node.func, ast.Name):
                    func_name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    func_name = node.func.attr

                if func_name in db_funcs or (func_name == "execute" and isinstance(node.func, ast.Attribute)):
                    if not node.args:
                        continue
                    sql_arg = node.args[0]
                    for sub in ast.walk(sql_arg):
                        if isinstance(sub, ast.FormattedValue):
                            assert isinstance(sub.value, ast.Name) and sub.value.id in allowed_fstring_names, (
                                f"Dynamic SQL f-string in {py_file}:{node.lineno}"
                            )
                        if isinstance(sub, ast.BinOp) and isinstance(sub.op, (ast.Mod, ast.Add)):
                            # Chỉ cho phép ghép 2 chuỗi literal liên tiếp (không có ast.Name/Call bên phải)
                            if not (isinstance(sub.left, ast.Constant) and isinstance(sub.right, ast.Constant)):
                                raise AssertionError(f"Dynamic SQL concatenation/% in {py_file}:{node.lineno}")
                        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == "format":
                            raise AssertionError(f"Dynamic SQL .format() in {py_file}:{node.lineno}")


def test_create_order_atomic_contract_handles_sqli_and_rollback(app):
    """Kiểm tra hợp đồng đặt hàng nguyên tử dùng chung cho TV5 (WA-03, DB-02)."""
    with app.app_context():
        sqli_addr = "123 Lê Lợi'; DROP TABLE orders; --"
        sqli_note = "' OR '1'='1"
        order_id = create_order_atomic(
            user_id=1,
            items=[(1, 2), (3, 1)],
            phone="0901234567",
            address=sqli_addr,
            note=sqli_note,
        )
        created = get_order_for_user(order_id, 1)
        assert created is not None
        assert created["total"] == 1250000 * 2 + 420000
        assert created["address"] == sqli_addr
        assert created["note"] == sqli_note
        assert len(list_order_items_for_user(order_id, 1)) == 2

        # Vượt tồn kho -> ném ValidationError(409) và rollback toàn bộ
        with pytest.raises(ValidationError) as exc_stock:
            create_order_atomic(
                user_id=1,
                items=[(1, 999)],
                phone="0901234567",
                address="12 Nguyễn Trãi, Q1",
            )
        assert exc_stock.value.status == 409

        # Mã sản phẩm không tồn tại -> ném ValidationError(400)
        with pytest.raises(ValidationError) as exc_missing:
            create_order_atomic(
                user_id=1,
                items=[(999999, 1)],
                phone="0901234567",
                address="12 Nguyễn Trãi, Q1",
            )
        assert exc_missing.value.status == 400


def test_validation_error_page_shows_400_instead_of_404(client):
    resp = client.get("/san-pham", query_string={"q": "x" * 61})
    assert resp.status_code == 400
    html = resp.get_data(as_text=True)
    assert "400 – Dữ liệu không hợp lệ" in html
    assert "404 – Không tìm thấy trang" not in html


@pytest.mark.mysql_live
def test_live_mysql84_utf8_search_sqli_and_idor():
    """Kiểm chứng trực tiếp luồng TV3 trên MySQL 8.4 bằng tài khoản ứng dụng lanviet_app."""
    if not mysql_is_reachable():
        pytest.skip("MySQL 8.4 Docker container chưa chạy trên 127.0.0.1:3306")

    live_app = create_app({"TESTING": True})
    live_client = live_app.test_client()

    # 1. Tìm kiếm tiếng Việt có dấu hoạt động đúng (không lỗi mojibake)
    resp_vn = live_client.get("/api/products", query_string={"q": "Hồ điệp"})
    assert resp_vn.status_code == 200
    names = [p["name"] for p in resp_vn.get_json()["products"]]
    assert names == ["Hồ điệp Trắng Ngọc", "Hồ điệp Tím Hoàng Gia"]

    # 2. Payload SQLi & ký tự đại diện '%' bị vô hiệu hóa trên MySQL 8.4 thật
    for payload in SQLI_PAYLOADS + ["%"]:
        r = live_client.get("/api/products", query_string={"q": payload})
        assert r.status_code == 200
        assert r.get_json()["products"] == []

    # 3. IDOR trên MySQL 8.4 thật: An chỉ xem được đơn #1/#2, bị chặn đơn #3 của Bình
    login_resp = live_client.post(
        "/dang-nhap",
        data={"email": "an.nguyen@demo.local", "password": "LanViet@An2026!"},
        follow_redirects=False,
    )
    assert login_resp.status_code == 302
    assert live_client.get("/api/orders/1").status_code == 200
    assert live_client.get("/api/orders/3").status_code == 404

    # 4. Hợp đồng đặt hàng nguyên tử rollback sạch khi vượt tồn kho trên MySQL 8.4
    with live_app.app_context():
        with pytest.raises(ValidationError) as exc_info:
            create_order_atomic(
                user_id=1,
                items=[(1, 999)],
                phone="0901234567",
                address="12 Nguyễn Trãi, Quận 1",
            )
        assert exc_info.value.status == 409

