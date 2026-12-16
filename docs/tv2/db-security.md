# Bảo mật CSDL (DB-01, DB-07)

## Tài khoản MySQL của dự án

| Tài khoản | Mục đích | Dùng cho Flask |
| --- | --- | --- |
| `lanviet_migrator` | Tạo/khởi tạo schema | Không |
| `lanviet_app` | Chạy ứng dụng | **Có** (duy nhất) |
| `lanviet_readonly` | Đọc danh mục | Không |
| Tài khoản quản trị (root hoặc tương đương) | Provisioning, kiểm tra quyền | Không bao giờ |

Mật khẩu được sinh bằng `secrets` (`db/provision_accounts.py`), tối thiểu 24 ký tự ngẫu nhiên, khác nhau giữa các tài khoản. Không có mật khẩu mặc định trong mã nguồn, SQL, compose hay tài liệu.

## Cấu hình

- Ứng dụng đọc `MYSQL_APP_USER` / `MYSQL_APP_PASSWORD` (không có fallback).
- Có thể nạp thêm từ file secret cục bộ 0600 qua `TV2_MYSQL_SECRET_FILE`.
- Thiếu mật khẩu khi mở kết nối thật => `RuntimeError` rõ ràng (fail closed), không thử kết nối với mật khẩu rỗng.
- Offline test dùng `DB_CONNECTOR` SQLite nên không cần credential MySQL.

## Provisioning

```bash
export MYSQL_ADMIN_USER=... MYSQL_ADMIN_PASSWORD=...   # hoặc file secret
python3 db/provision_accounts.py --host 127.0.0.1 --port 3306 --out /tmp/tv2-mysql.env
set -a; . /tmp/tv2-mysql.env; set +a
```

- Tạo/cập nhật tài khoản với mật khẩu ngẫu nhiên, `REVOKE ALL` trước khi cấp lại quyền nghiệp vụ.
- Ghi file secret 0600; không bao giờ in mật khẩu.
- Chạy lại khi file đã tồn tại: dừng. `--rotate` là thao tác đổi mật khẩu tường minh; không tự khôi phục mật khẩu cũ.
- `db/init/03_privileges.sql` không tạo tài khoản và không chứa mật khẩu.

## Credential đã từng bị commit

Các mật khẩu demo trước đây (dạng `Demo<Account>!ChangeMe<year>`) phải coi là **đã lộ** vì còn trong lịch sử Git. Xóa khỏi file hiện tại không xóa khỏi Git history và không viết lại lịch sử. Bất kỳ tài khoản nào từng dùng các mật khẩu này phải đổi mật khẩu (rotation) trước khi dùng lại; chỉ xoay vòng tài khoản demo của dự án hoặc tài khoản được ủy quyền.

## Chính sách mật khẩu server

Kiểm tra `validate_password` của server trước khi dựa vào nó; nếu chưa cài, chính sách của dự án (sinh mật khẩu + validate phía script) vẫn áp dụng độc lập. Không tuyên bố server đã cưỡng chế khi chưa có bằng chứng.

## Chống leo thang đặc quyền (DB-07)

- Tài khoản ứng dụng không có quyền toàn cục (`ON *.*`), không `GRANT OPTION`, không `CREATE USER`/`CREATE ROLE`/`SYSTEM_USER`/`ROLE_ADMIN`/`SUPER`.
- Ma trận quyền nghiệp vụ thuộc TV3 (DB-03) và không thay đổi ngữ nghĩa ở TV2.
- Live test kiểm tra `SHOW GRANTS`, `CURRENT_USER()`, `CURRENT_ROLE()` và phép thử phủ định (tạo/xóa/sửa tài khoản khác, tự cấp quyền, tạo/kích hoạt role, sửa bảng hệ thống `mysql.user`).
- Tài khoản quản trị chỉ dùng cho provisioning/kiểm tra, tách khỏi credential runtime.
