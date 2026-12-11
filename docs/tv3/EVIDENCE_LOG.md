# Nhật ký bằng chứng kiểm thử TV3

Ngày ghi nhận: `2026-12-11`  
Nhánh: `tv3`

## 1. Lệnh chạy kiểm thử tự động (`pytest -v`)

```text
$ .\.venv\Scripts\python.exe -m pytest -v
============================= test session starts =============================
platform win32 -- Python 3.14.6, pytest-9.2.0, pluggy-1.7.0 -- .\.venv\Scripts\python.exe
cachedir: .pytest_cache
rootdir: C:\Users\Admin\Documents\i dont know\an toan ung dung web CSDL\lan-viet-garden-security
configfile: pytest.ini
testpaths: tests
collecting ... collected 15 items

tests/test_db03_privileges.py::test_privilege_sql_script_enforces_least_privilege_separation PASSED [  6%]
tests/test_db03_privileges.py::test_live_mysql84_privileges_and_crud_enforcement SKIPPED [ 13%]
tests/test_wa01_xss.py::test_reflected_xss_in_search_query_is_escaped PASSED [ 20%]
tests/test_wa01_xss.py::test_stored_xss_in_user_name_and_order_note_is_escaped PASSED [ 26%]
tests/test_wa01_xss.py::test_security_headers_and_svg_hex_whitelist PASSED [ 33%]
tests/test_wa01_xss.py::test_templates_never_disable_autoescape_or_use_safe_filter PASSED [ 40%]
tests/test_wa03_db02_sqli.py::test_sqli_payloads_in_product_search_return_no_leak_and_keep_table_intact PASSED [ 46%]
tests/test_wa03_db02_sqli.py::test_like_wildcards_percent_and_underscore_are_escaped PASSED [ 53%]
tests/test_wa03_db02_sqli.py::test_sqli_payloads_in_slug_and_order_id_are_rejected PASSED [ 60%]
tests/test_wa03_db02_sqli.py::test_static_ast_audit_no_sql_string_interpolation_in_flask_app PASSED [ 66%]
tests/test_wb04_access_control.py::test_unauthenticated_cannot_view_orders_or_account PASSED [ 73%]
tests/test_wb04_access_control.py::test_user1_can_only_list_and_view_own_orders PASSED [ 80%]
tests/test_wb04_access_control.py::test_user1_blocked_from_user2_order_and_audited PASSED [ 86%]
tests/test_wb04_access_control.py::test_user2_can_view_order3_but_blocked_from_user1_orders PASSED [ 93%]
tests/test_wb04_access_control.py::test_invalid_order_id_formats_return_404 PASSED [100%]

======================== 14 passed, 1 skipped in 8.23s ========================
```

## 2. Phần việc còn lại để hoàn tất bằng chứng MySQL 8.4 trực tiếp (`DB-02`, `DB-03`)

Tại thời điểm chạy kiểm thử, Docker Desktop trên máy chưa được khởi động nên bài test `test_live_mysql84_privileges_and_crud_enforcement` tự động ở trạng thái `SKIPPED`. Sau khi mở Docker Desktop, chạy các lệnh sau để thu nốt kết quả trên container MySQL 8.4 thật và cập nhật lại bảng trạng thái:

```powershell
Copy-Item .env.flask.example .env
docker compose up -d
.\.venv\Scripts\python.exe db\verify_privileges.py
.\.venv\Scripts\python.exe -m pytest -v -m mysql_live
```
