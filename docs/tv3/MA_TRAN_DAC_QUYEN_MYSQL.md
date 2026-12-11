# Ma trận đặc quyền MySQL 8.4 · Nhiệm vụ DB-03 (TV3)

Căn cứ lý thuyết:
- `[1] Bai giang An toan Ung dung Web va CSDL.pdf`: Chương 3 (mục 3.2.3.1, trang 83 — ánh xạ nhóm người dùng Web sang tài khoản CSDL), Chương 5 (mục 5.4.2, trang 122–123 — lỗ hổng *Excessive User & Group Privileges*), Chương 6 (mục 6.1–6.2 & 6.5.2, trang 127–138 — nguyên tắc đặc quyền tối thiểu và `GRANT`/`REVOKE` trong MySQL).

## 1. Phân tách tài khoản CSDL theo vai trò

| Tài khoản MySQL | Vai trò sử dụng | Phạm vi đối tượng | Lý do tách biệt |
| --- | --- | --- | --- |
| `'lanviet_migrator'@'%'` | Khởi tạo schema & cập nhật cấu trúc bảng/trigger (chỉ dùng khi triển khai) | `ALL PRIVILEGES ON lan_viet_garden.*` (không có `*.*`, không có `WITH GRANT OPTION`) | Ứng dụng web không bao giờ kết nối bằng tài khoản có quyền DDL (`CREATE`, `ALTER`, `DROP`) |
| `'lanviet_app'@'%'` | Tài khoản duy nhất ứng dụng Flask sử dụng khi chạy (`flask_app/config.py`) | Quyền DML tối thiểu theo từng bảng/cột trong `lan_viet_garden` | Nếu ứng dụng bị khai thác ở tầng Web, kẻ tấn công không thể `DROP TABLE`, sửa `price`, đổi `role`, xóa `audit_log` hay tạo tài khoản MySQL mới |
| `'lanviet_readonly'@'%'` | Tài khoản tra cứu danh mục / kiểm thử đọc công khai | `SELECT ON lan_viet_garden.products` | Cô lập truy vấn đọc danh mục công khai khỏi dữ liệu định danh (`users`, `sessions`, `orders`) |

## 2. Ma trận quyền chi tiết cho tài khoản ứng dụng `'lanviet_app'@'%'`

| Bảng (`lan_viet_garden.*`) | Quyền được cấp (`GRANT`) | Quyền bị từ chối / không cấp | Mục đích nghiệp vụ & Cơ sở bảo mật |
| --- | --- | --- | --- |
| `products` | `SELECT`, `UPDATE (stock)` | `INSERT`, `DELETE`, `UPDATE (price, slug, name, ...)`, `ALTER`, `DROP` | TV3 chỉ cần `SELECT` để hiển thị/tìm kiếm; TV5 chỉ cần `UPDATE (stock)` khi trừ tồn kho trong giao dịch đặt hàng. Chặn tuyệt đối sửa đơn giá `price` từ tài khoản app |
| `users` | `SELECT`, `INSERT`, `UPDATE (password_hash, failed_logins, locked_until)` | `DELETE`, `UPDATE (role, email, id)`, `ALTER`, `DROP` | Cho phép đăng ký (`INSERT`), đăng nhập/đổi mật khẩu/khóa tạm (`SELECT`, `UPDATE` 3 cột chỉ định); chặn leo thang cột `role='admin'` |
| `sessions` | `SELECT`, `INSERT`, `UPDATE`, `DELETE` | `ALTER`, `DROP`, `CREATE` | Quản lý vòng đời phiên đăng nhập và xóa phiên khi đăng xuất / hết hạn |
| `orders` | `SELECT`, `INSERT` | `UPDATE`, `DELETE`, `ALTER`, `DROP` | TV5 tạo đơn mới (`INSERT`); TV3 đọc đơn theo `user_id` (`SELECT`). Không cho phép sửa/xóa đơn hàng trực tiếp |
| `order_items` | `SELECT`, `INSERT` | `UPDATE`, `DELETE`, `ALTER`, `DROP` | Lưu và đọc chi tiết dòng hàng; kết hợp trigger `order_items_immutable` chặn chỉnh sửa sau khi đặt |
| `contact_messages` | `INSERT` | `SELECT`, `UPDATE`, `DELETE`, `ALTER`, `DROP` | Khách gửi liên hệ từ Web; tài khoản Web thông thường không cần đọc/xóa tin nhắn người khác |
| `audit_log` | `INSERT` | `SELECT`, `UPDATE`, `DELETE`, `ALTER`, `DROP` | Mô hình **append-only**: Web chỉ được ghi nhật ký kiểm toán (`INSERT`), không được xóa hay sửa dấu vết; kết hợp trigger `audit_log_no_update` và `audit_log_no_delete` |

## 3. Lệnh đối chiếu kiểm chứng trên MySQL 8.4

- Script khởi tạo quyền: [`db/init/03_privileges.sql`](../../db/init/03_privileges.sql)
- Script kiểm thử thực tế (`SHOW GRANTS` + phép thử `ALLOWED` / `DENIED`): [`db/verify_privileges.py`](../../db/verify_privileges.py)
- Kiểm thử tự động trong pytest: [`tests/test_db03_privileges.py`](../../tests/test_db03_privileges.py)
