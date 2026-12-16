# Báo cáo phần triển khai của Thành viên 1 (TV1)

**Đề tài**: Website bán hoa lan **Lan Việt Garden** (Python Flask + Jinja2 + MySQL 8.4).
**Phạm vi TV1 trong nhánh này**: 3 tiêu chí bảo mật **WB-01** (gia cố cấu hình máy chủ Web), **DB-05** (quản lý cấu hình MySQL), **DB-10** (dữ liệu không mã hóa).
Việc điều phối của trưởng nhóm (merge `tv2`–`tv5` vào `main`, báo cáo Word tổng) **không** nằm trong thay đổi này; xem mục 6.

---

## 1. Cơ sở lý thuyết đối chiếu

Các trích dẫn dưới đây lấy theo tài liệu quy tắc của nhóm [`quy-tac-trien-khai-web-an-toan.md`](../../quy-tac-trien-khai-web-an-toan.md) (tổng hợp từ giáo trình môn học; số mục giáo trình ghi trong ngoặc).

1. **Cứng hóa máy chủ Web (`WB-01`)**: §3.1 *Máy chủ web* xếp "nội dung ngầm định (trang gỡ rối…)" vào nhóm lỗ hổng cấu hình và yêu cầu **gỡ nội dung gỡ rối khỏi production**, chạy ứng dụng với quyền hạn chế. §4.4 (*Quản lý ngoại lệ*) yêu cầu **không lộ chi tiết lỗi**. §6 *Checklist triển khai cuối cùng* yêu cầu "tắt thông báo lỗi chi tiết" và "kiểm tra đầu vào ở server (**kích thước**/định dạng/nội dung)". Với Flask, chế độ debug chính là "trang gỡ rối": nó hiện traceback và cho phép chạy mã Python từ trình duyệt. Còn giới hạn kích thước request là ngưỡng tài nguyên chống DoS tầng ứng dụng (§5.4, dạng 4 *Tấn công qua lớp ứng dụng*).
2. **Quản lý cấu hình MySQL (`DB-05`)**: §5.3 xếp **"cài đặt & cấu hình" là loại lỗ hổng có rủi ro cao nhất**, nguyên tắc chung là *thu nhỏ bề mặt tấn công CSDL*. §5.5 liệt kê *Bật tính năng không dùng* và *Cấu hình DBMS sai*, đòi hỏi hardening và rà soát cấu hình. §5.4 *Phòng chống DoS* yêu cầu tắt dịch vụ không dùng, không cho người ngoài kết nối trực tiếp, và **đặt ngưỡng tài nguyên** (giới hạn kết nối đồng thời, timeout). §4.3 nêu *bảo mật theo tô pô triển khai* và *hạ tầng mạng*.
3. **Mã hóa dữ liệu (`DB-10`)**: §5.6.5 *Mã hóa trong CSDL* (mục 6.4) phân biệt các mức mã hóa:
   - **Trên đường truyền** (6.4.4): SSL/TLS với chứng chỉ số tin cậy.
   - **Toàn bộ dữ liệu – TDE** (6.4.3): mã hóa từng khối khi ghi xuống đĩa.
   - **Thiết bị lưu trữ** (6.4.5): mã hóa ổ đĩa ở mức OS.

   Quy tắc kèm theo là "bật TDE để bảo vệ file dữ liệu và bản sao lưu bị lấy cắp" và "TDE, mã hóa ổ đĩa **không thay thế** phân quyền". §5.6.7 nêu mô hình bảo mật MySQL có thành phần *Encryption (SSL/TLS…)*. §6 yêu cầu "TLS giữa app server và DB" và "mã hóa dữ liệu nhạy cảm (cột/TDE) + mã hóa đường truyền".

---

## 2. Thiết kế và triển khai (TV1)

### 2.1. Gia cố máy chủ Web Flask (`WB-01`)
- **Từ chối chạy ở chế độ debug** (`flask_app/security/web_hardening.py`):
  - `assert_safe_server_config(app)` dừng khởi động bằng `InsecureServerConfigError` khi `DEBUG`, `app.debug` hoặc biến môi trường `FLASK_DEBUG` ∈ {1, true, yes, on}. Hàm cũng từ chối khi `MAX_CONTENT_LENGTH` không phải số nguyên dương.
  - Chỉ bỏ qua khi `TESTING=True` (môi trường pytest).
  - `run.py` gọi cứng `app.run(debug=False)`.
- **Giới hạn kích thước request** (`flask_app/config.py`):
  - `MAX_CONTENT_LENGTH = 16 KB`, `MAX_FORM_MEMORY_SIZE = 16 KB`, `MAX_FORM_PARTS = 32` (riêng cho multipart).
  - Mức 16 KB được chọn theo luồng demo: form lớn nhất là thanh toán ở trường hợp xấu nhất. Test `test_wb01_09` kiểm tra form này vẫn nằm dưới giới hạn.
  - Request vượt giới hạn bị Werkzeug chặn trước khi đọc body, kể cả khi header `Content-Length` khai báo rất lớn.
- **Trả lỗi 413 không lộ chi tiết**:
  - `errorhandler(RequestEntityTooLarge)` trả JSON `{"error": ...}` cho `/api/*`, và trang lỗi chung (template `404.html`, mã 413) cho các route còn lại.
  - Phản hồi kèm `Connection: close` để không giữ kết nối với client đang gửi dữ liệu thừa.
- **Ẩn phiên bản máy chủ**: Werkzeug mặc định gửi `Server: Werkzeug/x.y Python/x.y`. `QuietRequestHandler.version_string()` thay bằng `Server: LanViet`.

### 2.2. Cấu hình MySQL tập trung (`DB-05`)
- **Một file cấu hình duy nhất** `db/conf/lanviet-mysqld.cnf` gồm:
  - Thu nhỏ bề mặt tấn công: `mysqlx = OFF` (tắt X Protocol, cổng 33060), `skip_name_resolve = ON`, `local_infile = OFF`.
  - Ngưỡng tài nguyên: `max_connections = 60`, `max_connect_errors = 10`, `max_allowed_packet = 16M`, `wait_timeout = 600`.
  - Các khóa TLS và mã hóa lưu trữ của DB-10 (mục 2.3).
- **Cài file đúng quyền trước khi mysqld đọc** (`db/conf/install-config.sh`, là `entrypoint` của service `mysql`):
  - Nguồn được mount chỉ đọc (`./db/conf:/lanviet/conf:ro`).
  - Script cài `.cnf` vào `/etc/mysql/conf.d/` với mode `0444 root:root`. Khóa riêng TLS có mode `0400` và chỉ `mysql` đọc được.
  - Sau đó script hạ quyền bằng `gosu mysql` rồi mới gọi `docker-entrypoint.sh` gốc của image.
  - Lý do: xem phát hiện F1 ở mục 3.
- **Mạng**: cổng chỉ publish trên loopback `127.0.0.1:3306`; không mở 33060.
- **Kiểm tra lại sau khởi động lại**: `scripts/tv1/verify_tv1.py --restart` chạy `docker restart`, đợi `healthy`, rồi lặp lại toàn bộ kiểm tra DB-05.
  - Mỗi giá trị được đối chiếu với `performance_schema.variables_info.VARIABLE_PATH`. Như vậy bằng chứng không chỉ là "giá trị đúng" mà còn cho thấy giá trị **đến từ file cấu hình của dự án**.

### 2.3. Mã hóa đường truyền và dữ liệu lưu trữ (`DB-10`)
- **PKI riêng của dự án** (`scripts/tv1/gen_mysql_tls.py`):
  - CA RSA-3072 (hạn 730 ngày) và chứng chỉ máy chủ (hạn 397 ngày).
  - SAN của chứng chỉ máy chủ: `localhost`, `mysql`, `lanviet-mysql-84`, `127.0.0.1`, `::1`.
  - Khóa CA nằm ở `certs/ca/`, không bao giờ mount vào container.
  - Toàn bộ `certs/`, `*.pem`, `*.key` nằm trong `.gitignore`.
- **Phía máy chủ**:
  - `require_secure_transport = ON`, `tls_version = TLSv1.2,TLSv1.3`.
  - `scripts/tv1/harden_mysql.py` đặt `REQUIRE SSL` cho `lanviet_migrator`, `lanviet_app`, `lanviet_readonly`.
- **Phía ứng dụng** (`flask_app/security/db_tls.py`):
  - `tls_connect_kwargs()` trả về `ssl_ca` + `ssl_verify_cert=True` + `ssl_verify_identity=True`, nghĩa là xác minh cả CA lẫn tên máy chủ.
  - Khi `MYSQL_REQUIRE_TLS=1` mà thiếu `MYSQL_SSL_CA`, hàm dừng với lỗi cấu hình (fail closed), không lùi về kết nối dạng rõ.
  - Hàm được dùng ở mọi nơi gọi `pymysql.connect`: `flask_app/db.py`, `db/provision_accounts.py`, `db/verify_privileges.py`, `tests/conftest.py`. Test AST `test_db10_04` giữ ràng buộc này.
- **Dữ liệu lưu trữ — InnoDB TDE**:
  - Thành phần `component_keyring_file` được nạp qua manifest `mysqld.my`. File khóa nằm ở **volume riêng** `lanviet_mysql_keyring`, tách khỏi volume dữ liệu.
  - Mã hóa bật theo mặc định: `default_table_encryption`, `table_encryption_privilege_check`, `innodb_redo_log_encrypt`, `innodb_undo_log_encrypt`, `binlog_encryption`.
  - `harden_mysql.py` mã hóa lại schema, mọi bảng đã có và tablespace hệ thống `mysql`.
  - Theo §5.6.5, TDE không chống người đã có quyền truy cập CSDL. Phần đó vẫn do ma trận quyền tối thiểu của TV2/TV3 đảm nhiệm.

---

## 3. Phát hiện kỹ thuật trong quá trình triển khai

| # | Hiện tượng | Nguyên nhân | Cách xử lý |
| --- | --- | --- | --- |
| F1 | Mount trực tiếp `.cnf` từ Windows vào container thì cấu hình **không có tác dụng**, chỉ có một dòng cảnh báo trong log | Bind mount từ NTFS hiện quyền `0777`; MySQL **bỏ qua file world-writable** ("World-writable config file … is ignored"). Dùng `configs:` + `mode` của Compose cũng không đổi được | Mount nguồn chỉ đọc vào `/lanviet/conf`, rồi `install -m 0444` sang `/etc/mysql/conf.d/`. Kiểm tra DB-05.4 dò cảnh báo này trong log |
| F2 | Thiếu CA mà `provision_accounts.py` vẫn kết nối được dù máy chủ bắt TLS | PyMySQL tự thương lượng TLS khi máy chủ hỗ trợ nhưng **không xác minh chứng chỉ**, tương đương `ssl-mode=PREFERRED`, vẫn có thể bị MITM | Ứng dụng luôn xác minh CA + tên máy chủ; thiếu CA thì fail closed. Phép thử "kết nối dạng rõ" phải đặt `ssl_disabled=True` mới thật sự là plaintext |
| F3 | MySQL không khởi động: "Failed to read keyring file" | `docker-entrypoint.sh` chạy `mysqld --verbose --help` bằng **root** trước khi hạ quyền. Lần chạy này nạp keyring và tạo file khóa thuộc `root` | Hạ quyền (`gosu mysql`) trước khi gọi entrypoint gốc; xóa file keyring rỗng còn sót lại |
| F4 | Khi chạy cùng cấu hình của TV5 (`cap_drop: ALL`), container khởi động lại liên tục | Thiếu `CAP_FOWNER` nên root không `chmod` được file thuộc `mysql`. `install -o mysql` của GNU `chown` trước rồi mới `chmod`, nên cũng lỗi | Cài file bằng root với mode đúng, rồi `chown`; `chmod` thư mục keyring bằng `gosu mysql`. Đã thử với override của TV5: healthy, `CapEff=0`, `NoNewPrivs=1` |
| F5 | Header `Server` vẫn lộ phiên bản Werkzeug/Python dù đã đặt trong `after_request` | Werkzeug ghi header này trong `send_response()`, sau tầng WSGI | Ghi đè `version_string()` trong `QuietRequestHandler` |
| F6 | Form urlencoded 40 trường không bị `MAX_FORM_PARTS` chặn | Trong Werkzeug 3.1, `MAX_FORM_PARTS` chỉ áp cho multipart | Urlencoded được giới hạn bằng `MAX_CONTENT_LENGTH`/`MAX_FORM_MEMORY_SIZE`; test multipart dùng đúng định dạng |

---

## 4. Hướng dẫn chạy lại

Yêu cầu: Docker Desktop, Python 3.11 venv đã cài `requirements.txt`, file `.env` tạo từ `.env.flask.example`. File này đã có `MYSQL_SSL_CA=certs/mysql/ca.pem` và `MYSQL_REQUIRE_TLS=1`.

```powershell
# 1. Sinh CA + chứng chỉ máy chủ (một lần; không commit)
.\.venv\Scripts\python.exe scripts\tv1\gen_mysql_tls.py
# 2. Khởi động MySQL 8.4 (cần MYSQL_ROOT_PASSWORD trong môi trường hoặc env file)
docker compose up -d
# 3. Cấp tài khoản dự án (TV2) — chạy qua TLS có xác minh
.\.venv\Scripts\python.exe db\provision_accounts.py --host 127.0.0.1 --port 3306 --database lan_viet_garden --out <đường dẫn ngoài repo>
# 4. Áp REQUIRE SSL + mã hóa bảng/tablespace (TV1); --check chỉ kiểm tra
.\.venv\Scripts\python.exe scripts\tv1\harden_mysql.py
# 5. Kiểm chứng toàn bộ WB-01 / DB-05 / DB-10, có khởi động lại container
.\.venv\Scripts\python.exe scripts\tv1\verify_tv1.py --restart
```

Ghi chú:
- Nếu thiếu chứng chỉ, `install-config.sh` dừng container và in gợi ý chạy bước 1.
- Trên Windows, trình nạp secret file của TV2 đòi quyền POSIX `0600`. Vì vậy với các script Python, truyền thông tin đăng nhập bằng biến môi trường thay cho `TV2_MYSQL_SECRET_FILE`.
- Đặt `PYTHONUTF8=1` nếu console không hiển thị được tiếng Việt.

Kiểm thử tự động:
- `pytest tests/test_tv1_wb01_hardening.py tests/test_tv1_db05_db10.py`: chạy offline.
- `pytest -m mysql_live`: cần các biến opt-in `TV2_ALLOW_MYSQL_LIVE` của TV2.

---

## 5. Kết quả kiểm thử và bằng chứng

Kết quả đầy đủ nằm trong [`evidence/`](./evidence/):
- `verify_tv1.txt`: kiểm chứng live trên MySQL 8.4.13, cổng 3306.
- `harden_mysql_check.txt`
- `pytest_tv1_offline.txt`
- `pytest_mysql_live.txt`

| Mã tiêu chí | Phạm vi kiểm tra | Kết quả thực tế đã chạy | Trạng thái |
| --- | --- | --- | --- |
| **WB-01** | Bật debug thì từ chối khởi động. Flask chạy thật: `/san-pham` 200 với `Server: LanViet`; body 20 KB và multipart 40 phần nhận 413 không có traceback; đăng nhập demo 302 → `/tai-khoan` 200 | WB-01.1–01.2 **ĐẠT**; 13 ca `test_tv1_wb01_hardening.py` **PASSED** | **Đạt** |
| **DB-05** | 15 biến hiệu lực đến từ `/etc/mysql/conf.d/lanviet-mysqld.cnf`, `local_infile=OFF` từ `command` sẵn có của compose; X Protocol `DISABLED`, cổng 33060 đóng; chỉ `127.0.0.1:3306`; `.cnf` `444 root:root`, khóa `400 mysql`; `lanviet_app` kết nối được; **lặp lại sau `docker restart`** | DB-05.1–05.6 và 05.1R–05.5R **ĐẠT** | **Đạt** |
| **DB-10** (đường truyền) | Phiên app TLSv1.3 `TLS_AES_256_GCM_SHA384` có xác minh CA và tên máy chủ; client tắt TLS bị từ chối (admin 3159, app 1045); CA lạ bị client từ chối (`certificate verify failed`); 3 tài khoản dự án `REQUIRE SSL` | DB-10.1–10.4 **ĐẠT** | **Đạt** |
| **DB-10** (lưu trữ) | Keyring `Active`. 7 bảng + tablespace `mysql` có `ENCRYPTION='Y'`; redo/undo/binlog mã hóa. Đối chứng file `.ibd` thô: chuỗi đánh dấu thấy 1 lần trong bảng không mã hóa, 0 lần trong bảng mã hóa; `@demo.local` xuất hiện 0 lần trong `users.ibd` | DB-10.5–10.6 **ĐẠT**; DB-10.7: ổ C:/E: máy demo `BitLockerProtection=0` | **Đạt bằng biện pháp thay thế** |

Tổng hợp:
- `verify_tv1.py --restart`: **19/19 ĐẠT** (`TV1_ALL_CHECKS_PASSED`).
- Test offline TV1: **23 passed**.
- Bộ `mysql_live` của cả nhóm (TV1, TV2, TV3) chạy qua TLS: **23 passed**.
- Toàn bộ bộ test offline của repo: không có lỗi mới. 5 test của TV2 vẫn lỗi trên Windows như trên `main` vì kiểm quyền POSIX/symlink (`test_cr26_*`, `test_cr27_secret_file_*`, `test_db01_09`).

---

## 6. Hạn chế và ghi chú tích hợp cho trưởng nhóm

1. **Mã hóa ổ đĩa**: máy demo chạy Windows Home, không có BitLocker. Docker Desktop lưu volume trong ổ ảo WSL2 trên ổ C:. InnoDB TDE vì vậy là lớp mã hóa dữ liệu lưu trữ thực tế của bản demo. Khi triển khai thật, nên đặt cả volume dữ liệu lẫn volume keyring trên ổ LUKS/BitLocker. Keyring dạng file nằm cạnh dữ liệu trên cùng máy chủ, nên chỉ chống được việc lấy cắp riêng file dữ liệu hoặc bản sao lưu; không chống được người chiếm quyền máy chủ.
2. **Chưa làm HTTPS end-to-end cho trình duyệt**: phần này thuộc việc tích hợp, xem `docs/tv2/HANDOVER.md` §6.
3. **Script của TV4/TV5**: các lệnh `pymysql.connect` riêng vẫn kết nối được nhờ TLS tự thương lượng (F2), nhưng **không xác minh chứng chỉ**. Khi tích hợp nên thêm `**tls_connect_kwargs()` từ `flask_app.security.db_tls`.
4. **`db/bootstrap_mysql84.sh` (TV2)**: script tự `docker run` một container riêng, không dùng cấu hình TV1. Luồng bootstrap độc lập đó vẫn chạy được nhưng không có TLS bắt buộc và TDE.
5. **Xung đột khi merge**:
   - Đã thử `git merge-tree`: nhánh `tv1` merge sạch với `main` và `tv5`.
   - Với `tv4`, chỉ còn các xung đột vốn có giữa `tv4` và `main` (`.env.flask.example`, `flask_app/__init__.py`). Lý do là `tv4` dựa trên `tv3`, không phải `main`.
   - `README-NHOM.md` chưa được sửa để tránh đụng thay đổi của TV4. Khi merge cần thêm bước `scripts/tv1/gen_mysql_tls.py` trước `docker compose up -d`.
