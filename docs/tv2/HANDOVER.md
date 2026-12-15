# TV2 Handover — Authentication, Session, CSRF & Database Security

Nhánh: `tv2` · Commit tích hợp: `ee3c605` · Ngày: 2026-12-15

## 1. Trách nhiệm đã hoàn thành

| Mã | Nội dung | Trạng thái |
| --- | --- | --- |
| WB-02 | Phiên đăng nhập phía máy chủ: cookie `HttpOnly`/`SameSite`/`Secure` theo cấu hình, xoay phiên khi đăng nhập, hủy khi đăng xuất, kiểm tra hết hạn idle + tuyệt đối | Đạt |
| WA-02 | CSRF token cho mọi biểu mẫu thay đổi dữ liệu (Flask-WTF), kiểm tra phía máy chủ | Đạt |
| WA-04 | Chống brute-force: đếm `failed_logins`, khóa `locked_until` 15 phút sau 5 lần sai, phản hồi 401 chung chung | Đạt |
| DB-01 | Mật khẩu mạnh riêng từng tài khoản MySQL, provisioning an toàn, runtime connector bắt buộc dùng tài khoản app không phải admin | Đạt |
| DB-07 | Không leo thang đặc quyền: `lanviet_app` không có quyền GRANT/quản trị tài khoản; rà quyền hiệu lực gồm role kế thừa | Đạt |

## 2. Tệp đã thay đổi (chính)

- `flask_app/security/auth.py` — đăng nhập/đăng ký/đăng xuất, khóa brute-force; đồng hồ chuẩn hóa sau khi khóa dòng `users` (CR-25).
- `flask_app/security/session.py` (mới) — phiên phía máy chủ, xác thực có khóa dòng + kiểm tra hết hạn sau khóa + `last_seen` đơn điệu (CR-23).
- `flask_app/security/csrf.py` (mới) — cấu hình Flask-WTF.
- `flask_app/security/throttle.py` (mới) — ngưỡng khóa / thời gian khóa.
- `flask_app/security/db_config.py` (mới) — đọc & kiểm tra cấu hình DB, ưu tiên env > secret file.
- `flask_app/db.py` — `_default_connector` gọi `mysql_credentials("app")`, `assert_not_admin_account`, `assert_distinct_credentials`; `quote_ident` (CR-27).
- `flask_app/config.py`, `flask_app/__init__.py`, templates `base/login/register.html`.
- `db/provision_accounts.py` (mới) — provisioning hai pha an toàn, từ chối ghi đè trừ khi `--rotate` (CR-26).
- `db/bootstrap_mysql84.sh` (mới), `db/init/03_privileges.sql`, `db/verify_privileges.py`.
- `docs/tv2/` — tài liệu bảo mật, bootstrap và handover.
- Tests: `tests/conftest.py` cùng các `tests/test_*.py` (WB-02, WA-02, WA-04, DB-01/07, CR-18, CR-23..30).

## 3. Cài đặt (tóm tắt)

Xem chi tiết tại `docs/tv2/bootstrap-mysql84.md`. Trình tự:

1. `python3 -m venv .venv && .venv/bin/pip install -r requirements.txt`
2. Sinh thông tin admin bootstrap an toàn (ngoài repo), khởi động MySQL 8.4 cô lập (Docker).
3. Nạp `db/init/01_schema.sql`, `02_seed.sql`.
4. `.venv/bin/python db/provision_accounts.py` để tạo tài khoản app/readonly/migrator an toàn.
5. Nạp credential app-only vào môi trường Flask (secret file hoặc env), đặt `FLASK_SECRET_KEY`.
6. `.venv/bin/python -m flask --app flask_app run`

## 4. Kiểm chứng

```bash
# Offline (không kết nối MySQL)
FLASK_SECRET_KEY=x .venv/bin/python -m pytest -q

# Live MySQL 8.4 (chỉ trên instance dùng một lần do test sở hữu)
set -a; . /path/to/live.env; set +a
.venv/bin/python -m pytest -q -m mysql_live
```

Kết quả đã ghi nhận:

| Loại | Kết quả |
| --- | --- |
| Offline / mặc định | 218 passed, 19 deselected |
| Live MySQL 8.4.13 | 19 passed |
| HTTP smoke (đăng nhập sai/đúng, trang tài khoản, đăng xuất) | 401 / 302 → `/tai-khoan` / 200 / 302 |

## 5. Quy trình demo 5 tiêu chí

1. **WB-02** Đăng nhập → quan sát cookie `HttpOnly`, `SameSite`; đăng xuất → phiên bị hủy; chờ/chỉnh thời hạn để thấy hết hạn.
2. **WA-02** Gửi biểu mẫu không có/sai CSRF token → bị từ chối 400; token mới → thành công.
3. **WA-04** Đăng nhập sai 5 lần → tài khoản bị khóa 15 phút, thông báo chung; thử mật khẩu đúng khi đang khóa → vẫn 401.
4. **DB-01** Chạy `verify_privileges.py` → thấy `lanviet_app` dùng mật khẩu mạnh riêng, không phải admin; thử cấu hình yếu/placeholder → app từ chối khởi động.
5. **DB-07** `SHOW GRANTS` cho `lanviet_app` → không có `GRANT OPTION`/quyền quản trị tài khoản; đăng nhập app không thể cấp quyền cho tài khoản khác.

## 6. Phụ thuộc TV1/TV3/TV4/TV5

- **TV1**: HTTPS end-to-end thực tế (cookie `Secure` mới phát huy đầy đủ). TV2 chỉ kiểm tra cấu hình cookie, chưa tuyên bố xác minh HTTPS thật.
- **TV3**: Ma trận đặc quyền nghiệp vụ MySQL và kiểm soát truy cập đơn hàng (đã merge trong `tv2`).
- **TV4**: Cấu hình triển khai/secret production.
- **TV5**: CSRF cho giỏ hàng/đặt hàng dùng chung cơ chế `csrf.py`.

## 7. Hạn chế đã biết

- Live tests MySQL chỉ chạy khi opt-in (`TV2_ALLOW_MYSQL_LIVE=1`) trên instance dùng một lần đã xác minh ownership; mặc định pytest không kết nối MySQL.
- Chưa có bằng chứng HTTPS end-to-end (phụ thuộc TV1).
- Không đưa credential/bí mật vào tài liệu hay gói bàn giao.
