# TV2 Security Report

Nhánh `tv2`, commit `ee3c605`, ngày 2026-12-15.

## Phạm vi

WB-02 (phiên), WA-02 (CSRF), WA-04 (brute-force), DB-01 (mật khẩu/tài khoản MySQL), DB-07 (leo thang đặc quyền).

## Biện pháp theo tiêu chí

### WB-02 — Phiên phía máy chủ
- Cookie phiên `HttpOnly`, `SameSite=Strict` (cấu hình được), `Secure` khi bật.
- Xoay phiên khi đăng nhập; hủy phiên khi đăng xuất.
- Xác thực phiên có khóa dòng (`SELECT ... FOR UPDATE`), đọc đầy đủ trạng thái, lấy thời gian *sau* khóa, kiểm tra hết hạn idle + tuyệt đối, cập nhật `last_seen` đơn điệu rồi commit trước khi công bố session request-local.
- Không làm mới phiên đã hết hạn; không tái tạo phiên đã thu hồi; dòng thiếu → không xác thực; lỗi DB → fail closed.

### WA-02 — CSRF
- Flask-WTF cấp token; mọi biểu mẫu POST có `csrf_token`.
- Kiểm tra hết hạn token cô lập với đồng hồ signing thật; cookie trình duyệt và phiên máy chủ vẫn hợp lệ khi chỉ token hết hạn.

### WA-04 — Brute-force
- 5 lần sai → khóa 15 phút (`locked_until`), phản hồi 401 chung chung.
- Đồng hồ được lấy *sau* khi khóa dòng `users`, tránh thời gian cũ khi chờ khóa.
- Cập nhật khóa + xoay phiên nguyên tử trong cùng transaction.

### DB-01 / DB-07 — MySQL
- Provisioning hai pha: ghi secret tạm (0600) trước DDL không thể rollback; từ chối ghi đè tài khoản hiện có nếu không có `--rotate`.
- `_default_connector` kiểm tra credential trước khi mở kết nối; từ chối placeholder/yếu/rỗng; từ chối root làm identity runtime.
- `lanviet_app` không có quyền GRANT/quản trị tài khoản; rà quyền hiệu lực qua `SHOW GRANTS`, `mysql.role_edges`, `mysql.default_roles`.

## Kết quả kiểm chứng

- Offline/mặc định: 218 passed, 19 deselected.
- Live MySQL 8.4.13: 19 passed.
- HTTP smoke: 401 (sai) → 302 `/tai-khoan` (đúng) → 200 → 302 (đăng xuất).

## Rủi ro còn lại

- HTTPS end-to-end phụ thuộc TV1.
- Live tests cần môi trường MySQL dùng một lần được xác minh ownership.
