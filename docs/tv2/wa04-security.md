# WA-04 — Chống đoán mật khẩu (brute-force) và tăng cường xác thực

## 1. Mô hình mối đe dọa

| Mối đe dọa | Cơ chế giảm thiểu | Mức độ |
| --- | --- | --- |
| Đoán mật khẩu lặp lại cho một tài khoản | Khóa tài khoản theo `failed_logins`/`locked_until` (MySQL, 5 lần sai → khóa 15 phút) | Giảm mạnh |
| Thử sai lặp lại qua nhiều phiên trình duyệt | Bộ đếm lưu theo tài khoản trong MySQL, không phụ thuộc cookie | Giảm mạnh |
| Thử sai đồng thời (concurrent) | `SELECT ... FOR UPDATE` khóa row user, mọi cập nhật bộ đếm tuần tự | Giảm mạnh (xác minh thật cần MySQL live) |
| Liệt kê tài khoản qua phản hồi | Cùng HTTP 401 + cùng thông báo chung cho mọi nhánh thất bại | Giảm |
| Vượt giới hạn bằng cách xóa cookie | Limiter IP in-process theo `remote_addr` | Giảm |
| Tiếp tục đoán khi tài khoản đang khóa | Nhánh khóa vẫn chạy verify nhưng không đổi bộ đếm/hạn khóa | Giảm |
| Tiêu tốn CPU do verify lặp lại | Limiter IP chạy trước verify đắt tiền; giới hạn kích thước mật khẩu | Giảm |

**Không tuyên bố** bảo vệ hoàn toàn trước credential stuffing phân tán, botnet nhiều IP, hay mọi kênh dò thời gian (timing side channel). Không mở rộng thành WAF tổng quát.

## 2. Khóa tài khoản (MySQL)

- Cấu hình: `LOGIN_MAX_FAILURES = 5`, `LOGIN_LOCK_MS = 900000` (15 phút, mili-giây như schema).
- Toàn bộ quyết định nằm trong MỘT transaction (`_authenticate`): `SELECT ... FOR UPDATE` row user → kiểm tra khóa → verify → cập nhật bộ đếm.
- Lần sai 1–4: tăng `failed_logins`, chưa khóa. Lần thứ 5: `locked_until = now + 15 phút`.
- Đang khóa (`locked_until > now`): từ chối cả khi mật khẩu đúng, không kéo dài `locked_until`, không reset bộ đếm, không tạo phiên.
- Hết khóa (`locked_until <= now`): reset trạng thái cũ trước khi xử lý lượt mới; sai lại bắt đầu từ 1.
- Đăng nhập thành công: `failed_logins = 0`, `locked_until = NULL`, rồi rotate phiên; cookie xác thực chỉ phát sau COMMIT của rotation.
- Rotation xảy ra SAU khi transaction xác thực commit → không lồng `transaction()`.

## 3. Giới hạn tần suất (in-process)

`SlidingWindowLimiter` (`flask_app/security/throttle.py`): cửa sổ trượt, lock thread-safe, mỗi khóa giữ tối đa `max_requests` timestamp, tối đa `THROTTLE_MAX_KEYS` khóa (LRU), dọn entry hết hạn lười.

- Đăng nhập: 10 lượt / 15 phút / IP → lượt thứ 11 trả **429** kèm `Retry-After`.
- Đăng ký: 5 lượt / 60 phút / IP.
- Chỉ tính POST; GET form không bị tính.
- Limiter chạy sau CSRFProtect: **request bị CSRF từ chối (400) không bị tính** vào limiter xác thực.
- Không đọc `X-Forwarded-For`/`X-Real-IP`; dùng `request.remote_addr`. Không bật `ProxyFix` tự động.

### Hạn chế đã biết
- Bộ đếm IP mất khi process restart, không chia sẻ giữa nhiều worker/tiến trình.
- IP công cộng dùng chung có thể ảnh hưởng người dùng hợp lệ.
- Chưa có giới hạn IP bền vững đa instance (đề xuất cho TV4 nếu cần).
- Khóa tài khoản trong MySQL vẫn hiệu lực qua restart; bộ đếm IP thì không.

Nếu triển khai sau reverse proxy, cần phối hợp TV1 để bật `ProxyFix` với đúng số hop tin cậy.

## 4. Phản hồi chung

Email không tồn tại, sai mật khẩu, input không hợp lệ và tài khoản đang khóa đều trả **401** với cùng thông báo `Email hoặc mật khẩu không đúng.` Không dùng 423. **429** chỉ dành cho giới hạn IP, độc lập với việc tài khoản có tồn tại hay không. Vẫn chạy verify giả độc lập cho email không tồn tại.

## 5. Audit

Dùng `record_audit()` sẵn có (append-only, không chặn luồng chính nếu lỗi): `login_failed`, `login_success`, `account_locked`, `login_blocked_locked`, `login_rate_limited`, `register_rate_limited`. Không ghi mật khẩu, hash, SID thô, CSRF token, thông tin đăng nhập CSDL hay email thô. Audit dùng cùng kết nối request; lỗi audit bị nuốt và không thể tạo phản hồi đăng nhập thành công sau transaction thất bại (phản hồi lỗi sinh ra trước audit).

## 6. Kiểm thử

- Offline (SQLite): WA04-01..42, WB02-16..20.
- Live (opt-in, `mysql_live`, chưa chạy): WA04-LIVE-01..04, WB02-13.
- SQLite không hỗ trợ `FOR UPDATE` (adapter test loại bỏ khóa) → không chứng minh được tuần tự hóa thật; cần MySQL 8.4 live để xác minh.
