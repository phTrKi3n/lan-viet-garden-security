# TV2 Demo Guide

Chuẩn bị: đã bootstrap MySQL 8.4 và Flask như `docs/tv2/bootstrap-mysql84.md`.

Tài khoản demo seed (`db/init/02_seed.sql`):
- `an.nguyen@demo.local` / mật khẩu demo trong `README-NHOM.md`
- `binh.tran@demo.local`

## 1. WB-02 — Phiên
1. Đăng nhập tại `/dang-nhap`.
2. Mở DevTools → Cookies: `HttpOnly` = true, `SameSite` = Strict. (Cổng HTTPS sẽ có `Secure`.)
3. Đăng xuất tại form `/dang-xuat`.
4. Thử truy cập `/tai-khoan` sau đăng xuất → chuyển hướng đăng nhập.

## 2. WA-02 — CSRF
1. Mở form đăng nhập, xóa input `csrf_token` rồi gửi → bị từ chối (400).
2. Gửi lại với token còn hạn → thành công.
3. Token hết hạn (test `test_csrf_expiry_optin.py`) → bị từ chối đúng lý do token hết hạn, không có thay đổi nghiệp vụ.

## 3. WA-04 — Brute-force
1. Nhập sai mật khẩu 5 lần cho một tài khoản → nhận 401 chung chung.
2. Thử mật khẩu đúng ngay sau → vẫn 401 (đang khóa 15 phút).
3. Đợi hết khóa (hoặc dùng đồng hồ test có kiểm soát) → đăng nhập được.

## 4. DB-01 — Tài khoản/mật khẩu MySQL
1. Chạy `python db/verify_privileges.py` → xem báo cáo đã che bí mật.
2. Đặt `MYSQL_APP_PASSWORD=changeme` → khởi động Flask bị từ chối (fail closed).
3. Kiểm tra secret file (0600) ngoài repo.

## 5. DB-07 — Không leo thang đặc quyền
1. Trong MySQL: `SHOW GRANTS FOR 'lanviet_app'@'%';` → không có `GRANT OPTION`, không có quyền tạo/cấp tài khoản.
2. Đăng nhập bằng tài khoản app, thử `GRANT ALL ON *.* TO ...` → bị từ chối.

## Kiểm thử tự động

```bash
FLASK_SECRET_KEY=x .venv/bin/python -m pytest -q          # offline
set -a; . live.env; set +a
.venv/bin/python -m pytest -q -m mysql_live               # MySQL 8.4 dùng một lần
```
