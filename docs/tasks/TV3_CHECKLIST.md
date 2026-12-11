# Checklist công việc TV3 · Nhánh `tv3`

Phạm vi theo `Ke_Hoach_Phan_Cong_Lan_Viet_Garden_5_Thanh_Vien.docx`:
- Chuyển danh mục (`/san-pham`, `/san-pham/<slug>`), tìm kiếm (`?q=`) và xem đơn hàng (`/tai-khoan`, `/tai-khoan/don-hang/<id>`) sang Python Flask + Jinja2 + MySQL 8.4.
- Phối hợp TV4 (schema/seed MySQL) và TV5 (thống nhất lớp truy vấn tham số hóa `flask_app/db.py` & `flask_app/repositories/`).

| Ngày | Mã / Người làm | Việc đã làm / Bước tiếp | Trạng thái | Góp ý AI / Bằng chứng |
| --- | --- | --- | --- | --- |
| 11/12/2026 | `WB-04` · TV3 | Kiểm soát truy cập xem danh sách & chi tiết đơn theo `user_id` phiên đăng nhập (`flask_app/routes/orders.py`, `order_repo.py`); ghi log `order_access_denied` khi truy cập chéo | **Đạt** | 5/5 test `tests/test_wb04_access_control.py` + kiểm chứng live MySQL 8.4 trên 2 tài khoản (`an.nguyen@demo.local` / `binh.tran@demo.local`) **PASSED** |
| 11/12/2026 | `WA-01` · TV3 | Bật `autoescape=True` toàn cục Jinja2, kiểm tra `safe_hex` cho SVG, header `CSP`/`nosniff`/`X-Frame-Options`, tuyệt đối không dùng `\|safe` | **Đạt** | 4/4 test `tests/test_wa01_xss.py` **PASSED** (Reflected XSS, Stored XSS, Headers, rà tĩnh template) |
| 11/12/2026 | `WA-03` · TV3 | 100% truy vấn tham số hóa `%s` trong `catalog_repo.py` và `order_repo.py`, `escape_like()` cho ký tự `%` / `_` / `\`, validate `slug` và `order_id`, kiểm chứng cả hàm đặt hàng dùng chung TV5 | **Đạt** | 7/7 test `tests/test_wa03_db02_sqli.py` **PASSED** (payload SQLi, wildcard LIKE, rà tĩnh AST, `create_order_atomic()`, live MySQL 8.4 UTF-8 + SQLi + IDOR) |
| 11/12/2026 | `DB-02` · TV3 | Chuẩn hóa lớp DAL tham số hóa dùng chung (`flask_app/db.py`), nạp UTF-8 sạch trên MySQL 8.4.13 (`SET NAMES utf8mb4`) và hợp đồng `create_order_atomic()` cho TV5 | **Đạt** | Rà tĩnh AST toàn `flask_app/`, test `create_order_atomic()` và `test_live_mysql84_utf8_search_sqli_and_idor` trên MySQL 8.4.13 **PASSED** |
| 11/12/2026 | `DB-03` · TV3 | Tách 3 tài khoản MySQL (`lanviet_migrator`, `lanviet_app`, `lanviet_readonly`), soạn `db/init/03_privileges.sql`, `db/verify_privileges.py` và ma trận đặc quyền | **Đạt** | `db/verify_privileges.py` (`ALL_LIVE_MYSQL_PRIVILEGE_CHECKS_PASSED`) và 2/2 test `tests/test_db03_privileges.py` trên MySQL 8.4.13 **PASSED** |
