# Checklist công việc TV3 · Nhánh `tv3`

Phạm vi theo `Ke_Hoach_Phan_Cong_Lan_Viet_Garden_5_Thanh_Vien.docx`:
- Chuyển danh mục (`/san-pham`, `/san-pham/<slug>`), tìm kiếm (`?q=`) và xem đơn hàng (`/tai-khoan`, `/tai-khoan/don-hang/<id>`) sang Python Flask + Jinja2 + MySQL 8.4.
- Phối hợp TV4 (schema/seed MySQL) và TV5 (thống nhất lớp truy vấn tham số hóa `flask_app/db.py` & `flask_app/repositories/`).

| Ngày | Mã / Người làm | Việc đã làm / Bước tiếp | Trạng thái | Góp ý AI / Bằng chứng |
| --- | --- | --- | --- | --- |
| 11/12/2026 | `WB-04` · TV3 | Kiểm soát truy cập xem danh sách & chi tiết đơn theo `user_id` phiên đăng nhập (`flask_app/routes/orders.py`, `order_repo.py`); ghi log `order_access_denied` khi truy cập chéo | **Đạt** | 5 test tự động trong `tests/test_wb04_access_control.py` PASS trên 2 tài khoản tách biệt (`an.nguyen@demo.local` / `binh.tran@demo.local`) |
| 11/12/2026 | `WA-01` · TV3 | Bật `autoescape=True` toàn cục Jinja2, kiểm tra `safe_hex` cho SVG, header `CSP`/`nosniff`/`X-Frame-Options`, tuyệt đối không dùng `\|safe` | **Đạt** | 4 test trong `tests/test_wa01_xss.py` PASS (Reflected XSS, Stored XSS, Headers, rà tĩnh template) |
| 11/12/2026 | `WA-03` · TV3 | 100% truy vấn tham số hóa `%s` trong `catalog_repo.py` và `order_repo.py`, `escape_like()` cho ký tự `%` / `_` / `\`, validate `slug` và `order_id` bằng whitelist | **Đạt** | 4 test trong `tests/test_wa03_db02_sqli.py` PASS (payload SQLi, wildcard LIKE, rà tĩnh AST toàn `flask_app/`) |
| 11/12/2026 | `DB-02` · TV3 | Chuẩn hóa lớp DAL tham số hóa dùng chung (`flask_app/db.py`) và hợp đồng `create_order_atomic()` để TV5 tái sử dụng | **Đang làm** *(đã đạt kiểm chứng Flask/AST; chờ chạy MySQL 8.4)* | Kiểm chứng tĩnh AST & luồng tìm kiếm/xem đơn PASS; cần bật Docker Desktop chạy `docker compose up -d` để chạy thêm trên MySQL 8.4 thật |
| 11/12/2026 | `DB-03` · TV3 | Tách 3 tài khoản MySQL (`lanviet_migrator`, `lanviet_app`, `lanviet_readonly`), soạn `db/init/03_privileges.sql`, `db/verify_privileges.py` và ma trận đặc quyền | **Đang làm** *(đã đạt kiểm chứng tĩnh SQL; chờ chạy MySQL 8.4)* | `test_privilege_sql_script_enforces_least_privilege_separation` PASS; cần bật Docker Desktop chạy `python db/verify_privileges.py` và `pytest -v -m mysql_live` |
