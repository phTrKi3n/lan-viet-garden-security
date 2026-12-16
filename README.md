# Lan Việt Garden – Website bán hoa lan (Python Flask + MySQL 8.4)

Đồ án môn **An toàn ứng dụng Web và Cơ sở dữ liệu** (Nhóm 5 thành viên · Nhánh `tv3`).

## 1. Công nghệ triển khai & Nguồn gốc
- **Ngôn ngữ & Framework Web**: **Python 3 (Flask + Jinja2 HTML templates)** — đúng yêu cầu ngôn ngữ demo của môn học (`{C, C++, Java, C#, PHP, Python}`).
- **Hệ quản trị CSDL**: **MySQL 8.4** (kết nối qua `PyMySQL`, không dùng `LOCAL INFILE`, không dùng SQLite cho ứng dụng).
- **Repo gốc tham chiếu**: [`https://github.com/panno1vn/web_lan_viet`](https://github.com/panno1vn/web_lan_viet) (bản gốc React/Vite + Express + SQLite được giữ nguyên trên nhánh `main` và tag `v0-web-lan-viet-original` để đối chiếu nghiệp vụ, giao diện và quy tắc trong `quy-tac-trien-khai-web-an-toan.md`).

## 2. Cấu trúc nhánh của nhóm (5 thành viên)
| Nhánh | Vai trò | Phạm vi chính |
| --- | --- | --- |
| `main` | Nền gốc đối chiếu | Clone nguyên bản `https://github.com/panno1vn/web_lan_viet` (React/Express/SQLite, tag `v0-web-lan-viet-original`) |
| `tv1` | Trưởng nhóm | `WB-01`, `DB-05`, `DB-10` (tự chuyển đổi phần việc sang Python/MySQL, cấu hình web/MySQL, TLS, mã hóa ổ dữ liệu) |
| `tv2` | Xác thực & Phiên | `WB-02`, `WA-02`, `WA-04`, `DB-01`, `DB-07` (tự chuyển đổi đăng ký/đăng nhập sang Python/MySQL, CSRF, brute-force, tài khoản MySQL) |
| `tv3` | Nghiệp vụ & Phân quyền | **Nhánh thuần Python Flask + MySQL 8.4**: hoàn thiện danh mục, tìm kiếm, xem đơn và `WB-04`, `WA-01`, `WA-03`, `DB-02`, `DB-03` |
| `tv4` | Tệp triển khai & Schema | `WB-05`, `DB-04`, `DB-09` (tự chuyển đổi thư mục tĩnh, `LOCAL INFILE=0`, bản vá MySQL 8.4, backup/restore) |
| `tv5` | Giỏ hàng & Đặt hàng | `WB-03`, `DB-06`, `DB-08` (tự chuyển đổi giỏ hàng/đặt hàng sang Python/MySQL, dùng chung DAL tham số hóa với TV3) |

## 3. Cấu trúc thư mục trên nhánh `tv3`
```text
run.py                        # Điểm khởi chạy Flask (debug=False)
requirements.txt              # Thư viện Python (Flask, PyMySQL, cryptography, pytest...)
docker-compose.yml            # Container MySQL 8.4 (--local-infile=0, gắn cổng 127.0.0.1:3306)
.env.flask.example            # Mẫu biến môi trường (KHÔNG commit .env thật)
db/
  init/01_schema.sql          # Schema InnoDB utf8mb4 + trigger append-only audit_log & order_items
  init/02_seed.sql            # 8 sản phẩm hoa lan, 2 tài khoản tách biệt, 3 đơn hàng mẫu
  init/03_privileges.sql      # Phân tách lanviet_migrator / lanviet_app / lanviet_readonly (DB-03)
  verify_privileges.py        # Script kiểm chứng trực tiếp SHOW GRANTS & ALLOWED/DENIED trên MySQL 8.4
flask_app/
  __init__.py, config.py      # App factory, autoescape=True, security headers (CSP, nosniff, DENY)
  db.py                       # Lớp DAL dùng chung 100% truy vấn tham số hóa %s + escape_like()
  repositories/               # catalog_repo.py, order_repo.py (kèm hợp đồng create_order_atomic cho TV5)
  routes/                     # catalog.py (/, /san-pham, /san-pham/<slug>), orders.py (/tai-khoan, /tai-khoan/don-hang/<id>)
  security/                   # validate.py, auth.py (@login_required), audit.py
  templates/, static/         # HTML Jinja2 (0 |safe) + CSS giao diện Lan Việt Garden
tests/                        # Bộ kiểm thử tự động WB-04, WA-01, WA-03, DB-02, DB-03
docs/                         # Checklist TV3, ma trận đặc quyền MySQL, báo cáo & nhật ký bằng chứng
```

## 4. Tóm tắt phần bảo mật đã hoàn thiện trên `tv3`
- **`WB-04` (Kiểm soát truy cập đơn hàng)**: Bắt buộc đăng nhập (`@login_required`), kiểm tra `id` theo whitelist `^[1-9][0-9]{0,9}$`, truy vấn `WHERE id = %s AND user_id = %s`, gắn `Cache-Control: no-store` và ghi `order_access_denied` vào `audit_log` khi truy cập đơn của tài khoản khác.
- **`WA-01` (Chống XSS)**: Bật `autoescape=True` toàn cục trên Jinja2, tuyệt đối không dùng `|safe`, lọc mã màu SVG qua `safe_hex` (`^#[0-9a-fA-F]{6}$`), bật header `Content-Security-Policy` (`script-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`.
- **`WA-03` & `DB-02` (Chống SQL Injection)**: 100% truy vấn tham số hóa `%s` qua `flask_app/db.py`, escape ký tự đại diện `\` / `%` / `_` trong `LIKE`, kiểm tra tĩnh AST không nối chuỗi SQL; định nghĩa sẵn `create_order_atomic()` để TV5 tái sử dụng.
- **`DB-03` (Chống đặc quyền quá mức MySQL 8.4)**: Tách riêng tài khoản khởi tạo schema (`lanviet_migrator`), tài khoản ứng dụng (`lanviet_app` — chỉ có quyền tối thiểu theo từng bảng/cột) và tài khoản chỉ đọc (`lanviet_readonly`).

## 5. Hướng dẫn khởi chạy & kiểm thử
1. Tạo file `.env` từ `.env.flask.example` (không commit `.env`):
   ```powershell
   Copy-Item .env.flask.example .env
   ```
2. Bật Docker Desktop và khởi chạy MySQL 8.4:
   ```powershell
   docker compose up -d
   ```
3. Tạo môi trường ảo Python và cài thư viện:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
4. Chạy ứng dụng Flask:
   ```powershell
   .\.venv\Scripts\python.exe run.py
   ```
5. Kiểm chứng ma trận phân quyền MySQL 8.4 & bộ kiểm thử tự động:
   ```powershell
   .\.venv\Scripts\python.exe db\verify_privileges.py
   .\.venv\Scripts\python.exe -m pytest -v
   ```

## 6. Tài khoản mẫu phục vụ kiểm chứng (chỉ dùng cho môi trường demo cục bộ)
- Tài khoản 1 (sở hữu đơn hàng `#1`, `#2`): `an.nguyen@demo.local` / `LanViet@An2026!`
- Tài khoản 2 (sở hữu đơn hàng `#3`): `binh.tran@demo.local` / `LanViet@Binh2026!`
