"""Kiểm thử tự động WA-03 & DB-02: Chống SQL Injection và kiểm tra tĩnh 100% truy vấn tham số hóa."""
from __future__ import annotations

import ast
from pathlib import Path

from tests.conftest import REPO_ROOT, login_as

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
