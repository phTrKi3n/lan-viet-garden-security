# Báo cáo phần triển khai của Thành viên 3 (TV3)

**Đề tài**: Website bán hoa lan **Lan Việt Garden** (phiên bản chuyển đổi sang **Python Flask + Jinja2 + MySQL 8.4** từ repo nền `https://github.com/panno1vn/web_lan_viet`).  
**Phạm vi TV3**: Nghiệp vụ danh mục, tìm kiếm sản phẩm, xem danh sách/chi tiết đơn hàng của chính tài khoản, cùng 5 tiêu chí bảo mật: **WB-04**, **WA-01**, **WA-03**, **DB-02**, **DB-03**.

---

## 1. Cơ sở lý thuyết đối chiếu theo giáo trình môn học

1. **Kiểm soát truy cập phía máy chủ (`WB-04`)**: Theo *Bài giảng An toàn Ứng dụng Web và CSDL* (TS. Hoàng Xuân Dậu, Chương 3 — Mục 3.2.1, trang 72–76), hệ thống điều khiển truy nhập gồm 3 dịch vụ: *Xác thực (Authentication)*, *Trao quyền (Authorization)* và *Quản trị (Administration)*. Sau khi xác thực danh tính người dùng, mọi yêu cầu truy xuất tài nguyên riêng tư (như chi tiết đơn hàng `/tai-khoan/don-hang/<id>`) phải được máy chủ kiểm tra lại quyền sở hữu theo đúng định danh phiên, tránh lỗ hổng tham chiếu đối tượng trực tiếp không an toàn (IDOR / OWASP A01).
2. **Phòng chống tấn công XSS (`WA-01`)**: Theo Chương 2 — Mục 2.1.3 (trang 37–39), cần kết hợp **kiểm tra dữ liệu đầu vào phía máy chủ** và **thoát ký tự đầu ra (Output Escaping)** thay vì chỉ dựa vào bộ lọc ở máy khách. Mọi dữ liệu hiển thị (từ khóa tìm kiếm `q`, tên tài khoản, địa chỉ, ghi chú đơn hàng) phải được mã hóa các ký tự đặc biệt (`<`, `>`, `'`, `"`) thành thực thể HTML an toàn.
3. **Phòng chống chèn mã SQL (`WA-03`, `DB-02`)**: Theo Chương 2 — Mục 2.3.6 (trang 48) và Chương 5 — Mục 5.4.2 (trang 121–122), nguyên nhân gốc rễ của SQL Injection là ghép nối trực tiếp dữ liệu người dùng vào chuỗi lệnh SQL. Biện pháp phòng chống triệt để là dùng **truy vấn tham số hóa (Parameterized Queries)** để tách biệt mã lệnh SQL và dữ liệu tham số, kết hợp kiểm tra kiểu/định dạng đầu vào theo whitelist và escape ký tự đại diện (`%`, `_`, `\`) trong mệnh đề `LIKE`.
4. **Hạn chế đặc quyền quá mức trong CSDL (`DB-03`)**: Theo Chương 3 — Mục 3.2.3.1 (trang 83), Chương 5 — Mục 5.4.2 (trang 122–123) và Chương 6 — Mục 6.1–6.2, 6.5.2 (trang 127–138), tuyệt đối không dùng tài khoản quản trị (`root`, `sa`) cho kết nối từ ứng dụng Web. Phải tách riêng tài khoản khởi tạo schema với tài khoản ứng dụng và chỉ `GRANT` đúng quyền nghiệp vụ tối thiểu theo từng bảng/cột.

---

## 2. Thiết kế và triển khai mã nguồn (TV3)

### 2.1. Tầng truy cập dữ liệu và tham số hóa truy vấn (`WA-03`, `DB-02`)
- **DAL dùng chung (`flask_app/db.py`)**: Cung cấp các hàm `query_all(sql, params)`, `query_one(sql, params)`, `execute(sql, params)`, `transaction()` và `escape_like(term)`. Khi kết nối MySQL qua `PyMySQL`, tham số luôn truyền tách biệt qua tuple `params` với placeholder `%s`; đồng thời tắt `local_infile=False` ở phía client.
- **Repository danh mục (`flask_app/repositories/catalog_repo.py`)**:
  - `search_products(keyword)` gọi `escape_like(keyword)` để vô hiệu hóa ký tự đại diện `%`, `_`, `\` trước khi gắn vào `WHERE name LIKE %s ESCAPE '\\' OR species LIKE %s ESCAPE '\\'`.
  - `get_product_by_slug(slug)` chỉ nhận `slug` đã vượt qua whitelist `^[a-z0-9-]{1,80}$`.
  - `get_product_by_id(product_id)` được thiết kế sẵn làm hợp đồng dùng chung với TV5.
- **Repository đơn hàng (`flask_app/repositories/order_repo.py`)**:
  - `list_orders_for_user(user_id)` lọc bắt buộc `WHERE user_id = %s`.
  - `get_order_for_user(order_id, user_id)` lọc đồng thời `WHERE id = %s AND user_id = %s`.
  - `list_order_items_for_user(order_id, user_id)` `JOIN orders o ON o.id = oi.order_id` kèm điều kiện `WHERE oi.order_id = %s AND o.user_id = %s` để phòng thủ theo chiều sâu.
  - `create_order_atomic(...)` định nghĩa sẵn giao dịch nguyên tử tính giá phía máy chủ và trừ tồn kho có điều kiện (`stock >= %s`) để TV5 tích hợp đồng nhất một chuẩn truy vấn tham số hóa.

### 2.2. Kiểm soát truy cập xem đơn hàng (`WB-04`)
- Route `/tai-khoan`, `/tai-khoan/don-hang/<raw_order_id>`, `/api/orders` và `/api/orders/<raw_order_id>` trong `flask_app/routes/orders.py` đều được bảo vệ bởi decorator `@login_required`.
- `get_current_user()` (`flask_app/security/auth.py`) đọc lại bản ghi người dùng từ CSDL ở mỗi request thay vì tin dữ liệu tĩnh trong cookie.
- Khi người dùng truy cập `/tai-khoan/don-hang/<id>`:
  1. Kiểm tra `id` phải khớp biểu thức `^[1-9][0-9]{0,9}$`.
  2. Truy vấn `get_order_for_user(order_id, current_user["id"])`.
  3. Nếu đơn không tồn tại hoặc thuộc tài khoản khác: ghi sự kiện `order_access_denied` vào bảng `audit_log` (append-only) và trả về HTTP `404` với thông báo chung, không tiết lộ sự tồn tại của đơn hàng khác.
  4. Mọi phản hồi tài khoản/đơn hàng đều gắn header `Cache-Control: no-store`.

### 2.3. Phòng chống XSS & Gia cố đầu ra (`WA-01`)
- Trong `flask_app/__init__.py`, cấu hình `autoescape=True` được bật cho toàn bộ template Jinja2.
- Mọi template (`products.html`, `product_detail.html`, `account.html`, `order_detail.html`, `base.html`) tuyệt đối không dùng bộ lọc `|safe` trên dữ liệu người dùng hoặc dữ liệu từ CSDL.
- Màu sắc SVG trong `_orchid_art.html` đi qua bộ lọc `safe_hex` (`^#[0-9a-fA-F]{6}$`) trước khi render vào thuộc tính SVG.
- Phản hồi HTTP gắn đầy đủ header: `Content-Security-Policy` (`script-src 'self'; object-src 'none'; frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`.

### 2.4. Ma trận đặc quyền tối thiểu MySQL 8.4 (`DB-03`)
- Triển khai tại `db/init/03_privileges.sql` và tài liệu chi tiết tại [`MA_TRAN_DAC_QUYEN_MYSQL.md`](./MA_TRAN_DAC_QUYEN_MYSQL.md).
- Tách 3 tài khoản: `lanviet_migrator` (DDL/khởi tạo), `lanviet_app` (ứng dụng Web), `lanviet_readonly` (đọc danh mục).
- `lanviet_app` bị `REVOKE ALL PRIVILEGES, GRANT OPTION` trước khi chỉ được cấp quyền theo từng bảng và cột (ví dụ chỉ `UPDATE (stock)` trên `products`, chỉ `INSERT` trên `audit_log` và `contact_messages`, không có `DROP`/`ALTER`/`DELETE` trên các bảng nghiệp vụ cốt lõi).

---

## 3. Kết quả kiểm thử và đối chiếu bằng chứng

Chi tiết nhật ký lệnh chạy thực tế xem tại [`EVIDENCE_LOG.md`](./EVIDENCE_LOG.md).

| Mã tiêu chí | Phạm vi kiểm tra | Kết quả thực tế đã chạy | Trạng thái |
| --- | --- | --- | --- |
| **WB-04** | Chặn xem đơn khi chưa đăng nhập; cô lập dữ liệu 2 tài khoản `an.nguyen@demo.local` (đơn `#1, #2`) và `binh.tran@demo.local` (đơn `#3`); ghi log từ chối; chặn ID sai định dạng | 5/5 test `test_wb04_access_control.py` + kiểm chứng live trên MySQL 8.4.13 **PASSED** | **Đạt** |
| **WA-01** | Escape payload Reflected XSS tại `/san-pham?q=`, Stored XSS tại tên user & ghi chú đơn hàng, kiểm tra header CSP/nosniff/XFO, rà tĩnh toàn bộ template không có `\|safe` | 4/4 test `test_wa01_xss.py` **PASSED** | **Đạt** |
| **WA-03** | Chống SQLi tại tìm kiếm, slug, order ID; escape `%` và `_` trong `LIKE`; rà tĩnh AST toàn bộ `flask_app/`; kiểm thử `create_order_atomic()` của luồng đặt hàng TV5 | 7/7 test `test_wa03_db02_sqli.py` **PASSED** | **Đạt** |
| **DB-02** | Xác thực lớp DAL tham số hóa trên kiểm thử ứng dụng + rà AST + truy vấn tiếng Việt UTF-8 và payload SQLi trực tiếp trên MySQL 8.4.13 | `test_static_ast_audit_no_sql_string_interpolation_in_flask_app`, `test_create_order_atomic_contract_handles_sqli_and_rollback` và `test_live_mysql84_utf8_search_sqli_and_idor` **PASSED** | **Đạt** |
| **DB-03** | Kiểm tra tĩnh `03_privileges.sql` + kiểm chứng thực tế `SHOW GRANTS` và các phép thử `ALLOWED` / `DENIED` (Error `1142`, `1143`, `1227`) trên MySQL 8.4.13 | `db/verify_privileges.py` (`ALL_LIVE_MYSQL_PRIVILEGE_CHECKS_PASSED`) và 2/2 test `test_db03_privileges.py` **PASSED** | **Đạt** |
