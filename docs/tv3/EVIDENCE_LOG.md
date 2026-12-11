# Nhật ký bằng chứng kiểm thử TV3

Ngày ghi nhận: `2026-12-11`  
Nhánh: `tv3`  
CSDL chạy thật: Container `lanviet-mysql-84` (`mysql:8.4`, phiên bản `8.4.13`, `local_infile=0`)

## 1. Kết quả kiểm chứng ma trận đặc quyền trực tiếp trên MySQL 8.4.13 (`DB-03`)

```text
$ .\.venv\Scripts\python.exe db\verify_privileges.py
MySQL version=8.4.13 local_infile=0
GRANTS[lanviet_app]: GRANT USAGE ON *.* TO `lanviet_app`@`%` | GRANT INSERT ON `lan_viet_garden`.`audit_log` TO `lanviet_app`@`%` | GRANT INSERT ON `lan_viet_garden`.`contact_messages` TO `lanviet_app`@`%` | GRANT SELECT, INSERT ON `lan_viet_garden`.`order_items` TO `lanviet_app`@`%` | GRANT SELECT, INSERT ON `lan_viet_garden`.`orders` TO `lanviet_app`@`%` | GRANT SELECT, UPDATE (`stock`) ON `lan_viet_garden`.`products` TO `lanviet_app`@`%` | GRANT SELECT, INSERT, UPDATE, DELETE ON `lan_viet_garden`.`sessions` TO `lanviet_app`@`%` | GRANT SELECT, INSERT, UPDATE (`failed_logins`, `locked_until`, `password_hash`) ON `lan_viet_garden`.`users` TO `lanviet_app`@`%`
GRANTS[lanviet_readonly]: GRANT USAGE ON *.* TO `lanviet_readonly`@`%` | GRANT SELECT ON `lan_viet_garden`.`products` TO `lanviet_readonly`@`%`
GRANTS[lanviet_migrator]: GRANT USAGE ON *.* TO `lanviet_migrator`@`%` | GRANT ALL PRIVILEGES ON `lan_viet_garden`.* TO `lanviet_migrator`@`%`
ALLOWED SELECT products: count=8
ALLOWED SELECT orders(user_id=1): rows=2
ALLOWED UPDATE products.stock (column-level no-op)
ALLOWED INSERT audit_log (append-only)
DENIED DROP TABLE products: code=1142 msg=DROP command denied to user 'lanviet_app'@'172.21.0.1' for table 'products'
DENIED ALTER TABLE products: code=1142 msg=ALTER command denied to user 'lanviet_app'@'172.21.0.1' for table 'products'
DENIED DELETE FROM products: code=1142 msg=DELETE command denied to user 'lanviet_app'@'172.21.0.1' for table 'products'
DENIED UPDATE products.price: code=1143 msg=UPDATE command denied to user 'lanviet_app'@'172.21.0.1' for column 'price' in table 'products'
DENIED UPDATE users.role: code=1143 msg=UPDATE command denied to user 'lanviet_app'@'172.21.0.1' for column 'role' in table 'users'
DENIED DELETE FROM audit_log: code=1142 msg=DELETE command denied to user 'lanviet_app'@'172.21.0.1' for table 'audit_log'
DENIED UPDATE audit_log: code=1142 msg=UPDATE command denied to user 'lanviet_app'@'172.21.0.1' for table 'audit_log'
DENIED CREATE USER: code=1227 msg=Access denied; you need (at least one of) the CREATE USER privilege(s) for this operation
DENIED readonly SELECT users: code=1142
ALL_LIVE_MYSQL_PRIVILEGE_CHECKS_PASSED
```

## 2. Kết quả chạy toàn bộ bộ kiểm thử tự động (`pytest -v`)

```text
$ .\.venv\Scripts\python.exe -m pytest -v
============================= test session starts =============================
platform win32 -- Python 3.14.6, pytest-9.2.0, pluggy-1.7.0 -- .\.venv\Scripts\python.exe
cachedir: .pytest_cache
rootdir: C:\Users\Admin\Documents\i dont know\an toan ung dung web CSDL\lan-viet-garden-security
configfile: pytest.ini
testpaths: tests
collecting ... collected 18 items

tests/test_db03_privileges.py::test_privilege_sql_script_enforces_least_privilege_separation PASSED [  5%]
tests/test_db03_privileges.py::test_live_mysql84_privileges_and_crud_enforcement PASSED [ 11%]
tests/test_wa01_xss.py::test_reflected_xss_in_search_query_is_escaped PASSED [ 16%]
tests/test_wa01_xss.py::test_stored_xss_in_user_name_and_order_note_is_escaped PASSED [ 22%]
tests/test_wa01_xss.py::test_security_headers_and_svg_hex_whitelist PASSED [ 27%]
tests/test_wa01_xss.py::test_templates_never_disable_autoescape_or_use_safe_filter PASSED [ 33%]
tests/test_wa03_db02_sqli.py::test_sqli_payloads_in_product_search_return_no_leak_and_keep_table_intact PASSED [ 38%]
tests/test_wa03_db02_sqli.py::test_like_wildcards_percent_and_underscore_are_escaped PASSED [ 44%]
tests/test_wa03_db02_sqli.py::test_sqli_payloads_in_slug_and_order_id_are_rejected PASSED [ 50%]
tests/test_wa03_db02_sqli.py::test_static_ast_audit_no_sql_string_interpolation_in_flask_app PASSED [ 55%]
tests/test_wa03_db02_sqli.py::test_create_order_atomic_contract_handles_sqli_and_rollback PASSED [ 61%]
tests/test_wa03_db02_sqli.py::test_validation_error_page_shows_400_instead_of_404 PASSED [ 66%]
tests/test_wa03_db02_sqli.py::test_live_mysql84_utf8_search_sqli_and_idor PASSED [ 72%]
tests/test_wb04_access_control.py::test_unauthenticated_cannot_view_orders_or_account PASSED [ 77%]
tests/test_wb04_access_control.py::test_user1_can_only_list_and_view_own_orders PASSED [ 83%]
tests/test_wb04_access_control.py::test_user1_blocked_from_user2_order_and_audited PASSED [ 88%]
tests/test_wb04_access_control.py::test_user2_can_view_order3_but_blocked_from_user1_orders PASSED [ 94%]
tests/test_wb04_access_control.py::test_invalid_order_id_formats_return_404 PASSED [100%]

============================= 18 passed in 7.98s ==============================
```
