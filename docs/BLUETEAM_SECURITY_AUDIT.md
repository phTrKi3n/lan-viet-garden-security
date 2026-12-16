# Báo cáo rà soát & tăng cường phòng thủ Blue Team (`main`)

Tài liệu này ghi nhận quá trình tích hợp 5 nhánh thành viên (`tv1`–`tv5`) lên `main` và kết quả rà soát tĩnh theo phương pháp phòng thủ (Blue Team), không sử dụng công cụ tấn công chủ động.

## 1. Phạm vi tích hợp 5 nhánh trên `main`
- Nền gốc trước tích hợp: `origin/main` (`303e4c5`, đã gồm PR #1 `tv2` và PR #2 `tv5`; bản gốc React/Express/SQLite được giữ tại tag `v0-web-lan-viet-original`).
- Các nhánh đã hợp nhất tuần tự vào `main`: `origin/tv2` (`b484e5c`), `origin/tv1` (`342fd99`), `origin/tv4` (`9bce2ed`), `origin/tv3` (`1da11df`).
- Kết quả cấu trúc: 100% mã nguồn ứng dụng là **Python Flask + Jinja2 HTML + MySQL 8.4.13.1** (0 tệp `.js`/`.jsx` còn lại trong repo), giữ nguyên `README-NHOM.md` và cập nhật `README.md` cho phiên bản tích hợp.

## 2. Xung đột và lỗi cấu hình liên nhánh đã xử lý
| Hạng mục | Tệp / Vị trí | Nguyên nhân khi ghép nhánh | Khắc phục tối thiểu |
| --- | --- | --- | --- |
| Bootstrap MySQL 8.4 | `db/bootstrap_mysql84.sh` L35-41 | `tv2` dùng `MYSQL_ROOT_PASSWORD_FILE`, còn `tv5` thêm `--security-opt=no-new-privileges`, `--cap-drop=ALL`, `--user=mysql`, `--max-execution-time=2000` | Giữ đồng thời cả cơ chế secret file 0600 của `tv2` lẫn hardening container + `verify_tv5` của `tv5`; chuẩn hóa LF (`\n`) cho `.sh` |
| Mẫu biến môi trường | `.env.flask.example` L1-48 | `tv4` còn mẫu `FLASK_SECRET_KEY=replace-with-32-byte-random-hex` và `MYSQL_READONLY_PASSWORD` công khai | Giữ placeholder `<bắt buộc ...>` của `tv2` kết hợp biến TLS của `tv1` và biến `LOG_DIR`/`BACKUP_DIR`/`BACKUP_ENCRYPTION_KEY`/`MYSQL_CONTAINER` của `tv4` |
| Giỏ & Factory Flask | `flask_app/__init__.py` L16-25 | Xung đột import hook giữa `init_deploy_file_protection` (`tv4`) và `init_session`/`init_csrf`/`init_throttle` (`tv2`) | Giữ đầy đủ cả 4 nhóm hook phòng thủ theo đúng thứ tự đăng ký |
| Tải `.env` khi test | `flask_app/config.py` L64-66 | `Config.from_env()` gọi lại `load_dotenv()`, nạp đè biến từ tệp `.env` cục bộ sau khi test đã xóa env | Giữ `load_dotenv()` ở đầu module `flask_app/config.py` L10 và `run.py`, bỏ `load_dotenv()` bên trong `Config.from_env()` |

## 3. Các lỗ hổng phát hiện & bản vá Blue Team đã triển khai

### BT-01 (Cao): Mật khẩu mặc định & thiếu kiểm tra TLS trong script quản trị TV4
- **Vị trí**: `scripts/tv4/common.py` L24-26, L37-72.
- **Thuộc tính mong muốn vs thực tế**: Script hỗ trợ vận hành không được chứa mật khẩu mặc định và phải đi qua TLS khi `MYSQL_REQUIRE_TLS=1` / `MYSQL_SSL_CA` được bật. Thực tế trước đó gán mặc định `"DemoRoot!..."` / `"DemoApp!..."` và gọi `pymysql.connect` / `_default_connector` không truyền cấu hình TLS.
- **Khắc phục**: Đưa mặc định về chuỗi rỗng `""`, fail-closed `RuntimeError` trong `root_connect()` khi thiếu `MYSQL_ROOT_PASSWORD`, truyền `**tls_connect_kwargs()` cho `root_connect()` và truyền `MYSQL_SSL_CA` / `MYSQL_REQUIRE_TLS` vào `app_connect()`.

### BT-02 (Trung bình): Cửa sổ cấp quyền mở trước khi ghi mật khẩu MySQL vào tệp tạm
- **Vị trí**: `scripts/tv4/backup_restore.py` L41-44 (`_WITH_OPTION_FILE`).
- **Thuộc tính mong muốn vs thực tế**: Tệp option tạm chứa `MYSQL_ROOT_PASSWORD` bên trong container phải được siết `0600` trước khi ghi nội dung để loại bỏ race condition quyền mặc định.
- **Khắc phục**: Chèn `chmod 600 "$f";` ngay sau `f=$(mktemp)` và trước lệnh `printf`.

### BT-03 (Trung bình): Phòng thủ chuyển hướng mở (`safe_redirect`) trước biến thể `///evil.com` & ký tự điều khiển
- **Vị trí**: `flask_app/security/auth.py` L51-63 (`safe_redirect`).
- **Thuộc tính mong muốn vs thực tế**: Chỉ cho phép đường dẫn nội bộ cùng origin; chặn `//`, `///`, `\`, khoảng trắng/ký tự điều khiển (`\r`, `\n`, `\t`), và `scheme`/`netloc` khác rỗng. Thực tế khi kiểm thử, `urllib.parse.urlsplit("///evil.com")` chuẩn hóa thành `path="/evil.com"`, nên chỉ kiểm tra `parsed.path.startswith("//")` chưa chặn `///evil.com` nếu không kiểm tra `target.startswith("//")` trước đó.
- **Khắc phục**: Từ chối nếu có khoảng trắng hoặc ký tự điều khiển (`ord < 32` hoặc `127`), từ chối `\\`, từ chối `not target.startswith("/") or target.startswith("//")`, và kiểm tra `urlsplit(target)` không có `scheme`/`netloc`.

### BT-04 (Trung bình): Bảo vệ chống lặp yêu cầu đặt hàng (Idempotency) & giới hạn tần suất `/dat-hang`
- **Vị trí**: `flask_app/config.py` L43-44, `flask_app/security/throttle.py` L148-153, `flask_app/security/auth.py` L207-213, `flask_app/routes/cart.py` L21-31 & L90-123, `flask_app/templates/cart.html` L40-42.
- **Thuộc tính mong muốn vs thực tế**:
  1. `POST /dat-hang` cần giới hạn tần suất theo IP (tái dùng `SlidingWindowLimiter` của `TV2`, mặc định `30` lượt / `900s`) để hạn chế spam đơn hàng khóa kho (`429` + `Retry-After` + `Cache-Control: no-store` + audit `order_rate_limited`).
  2. Biểu mẫu đặt hàng trên giao diện cần token một lần (`idempotency_key` gắn với `session["checkout_token"]`) để chặn double-submit hoặc replay cùng form (`409` + audit `order_replay_blocked`), so sánh hằng số thời gian qua `hmac.compare_digest`.
  3. Đọc `session["cart"]` qua `_safe_cart()` để tránh lỗi `500` nếu giá trị trong cookie không phải `dict[str, int]` hợp lệ.
- **Khắc phục**: Bổ sung `ORDER_IP_MAX_REQUESTS`/`ORDER_IP_WINDOW_SECONDS`, đăng ký `order_ip_limiter`, tích hợp kiểm tra idempotency khi `idempotency_key` được gửi trong form (tương thích ngược với các bài test gọi POST trực tiếp chỉ gửi `phone`/`address`/`note`), và chuẩn hóa `_safe_cart()`.

### BT-05 (Thấp): Header cô lập tài nguyên chéo nguồn & HSTS khi bật HTTPS
- **Vị trí**: `flask_app/__init__.py` L105-107 (`apply_security_headers`).
- **Thuộc tính mong muốn vs thực tế**: Gắn `Cross-Origin-Resource-Policy: same-origin` cho mọi phản hồi và chỉ bật `Strict-Transport-Security: max-age=31536000; includeSubDomains` khi `SESSION_COOKIE_SECURE` (`FORCE_HTTPS=1`) đang bật để tránh ép HTTPS lên môi trường HTTP cục bộ.
- **Khắc phục**: Thêm hai header trên trong `apply_security_headers`.

## 4. Phạm vi đã kiểm chứng & giới hạn môi trường
- **Bộ kiểm thử phòng thủ mới**: `tests/test_blueteam_hardening.py` (7 test case kiểm chứng BT-01 đến BT-05).
- **Khác biệt hệ điều hành Windows NTFS vs Linux/Container**:
  - `flask_app/security/db_config.py` thực thi kiểm tra POSIX mode (`0600`) đối với `load_secret_file()` và từ chối symlink. Trên Windows NTFS (môi trường phát triển hiện tại), `os.chmod(..., 0o600)` không xóa bit POSIX group/other (`st_mode` giữ `0o100666`) và tạo symlink không có quyền đặc biệt báo `WinError 1314`, dẫn tới 6 test liên quan trong `tests/test_cr26_provisioning.py`, `tests/test_cr27_connector_enforcement.py`, `tests/test_db01_db07_security.py` không thể đạt trên Windows nhưng được **giữ nguyên kiểm tra nghiêm ngặt** để đảm bảo an toàn trên Linux/WSL/Docker.
- **Kiểm thử MySQL 8.4 trực tiếp (`mysql_live`)**: Máy chủ Docker/MySQL 8.4 chưa được khởi chạy trong phiên rà soát này nên 26 bài test `@pytest.mark.mysql_live` được tách khỏi lệnh chạy ngoại tuyến (`-m "not mysql_live"`).
