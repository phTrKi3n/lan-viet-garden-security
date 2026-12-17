# Lan Việt Garden – Website bán hoa lan (Python Flask + MySQL 8.4)

Đồ án môn **An toàn ứng dụng Web và Cơ sở dữ liệu** (Nhóm 5 thành viên · Nhánh `main` tích hợp đầy đủ `TV1`–`TV5`).

## 1. Công nghệ triển khai & Nguồn gốc
- **Ngôn ngữ & Framework Web**: **Python 3 (Flask + Jinja2 HTML templates)** — đúng yêu cầu ngôn ngữ demo của môn học (`{C, C++, Java, C#, PHP, Python}`).
- **Hệ quản trị CSDL**: **MySQL 8.4.13.1** (pin image + digest SHA-256, kết nối qua `PyMySQL` với TLS bắt buộc, `--local-infile=0`, không dùng SQLite).
- **Repo gốc tham chiếu**: [`https://github.com/panno1vn/web_lan_viet`](https://github.com/panno1vn/web_lan_viet) (bản gốc React/Vite + Express + SQLite được lưu tại tag `v0-web-lan-viet-original` để đối chiếu nghiệp vụ và giao diện; nhánh `main` tích hợp thuần Python Flask + MySQL 8.4).

## 2. Tổng hợp các phần việc đã tích hợp trên `main`
| Thành viên | Nhánh nguồn | Phạm vi bảo mật tích hợp |
| --- | --- | --- |
| `TV1` | `tv1` | `WB-01`, `DB-05`, `DB-10` (chống leak/DoS form, cấu hình MySQL, TLS `VERIFY_IDENTITY`, mã hóa keyring) |
| `TV2` | `tv2` | `WB-02`, `WA-02`, `WA-04`, `DB-01`, `DB-07` (xác thực/phiên, CSRF, brute-force throttle, cấp phát & luân chuyển tài khoản MySQL) |
| `TV3` | `tv3` | `WB-04`, `WA-01`, `WA-03`, `DB-02`, `DB-03` (IDOR đơn hàng, XSS/CSP/autoescape, SQLi tham số hóa, phân quyền MySQL 3 cấp) |
| `TV4` | `tv4` | `WB-05`, `DB-04`, `DB-09` (tệp triển khai ngoài webroot, `--local-infile=0`, pin bản vá MySQL `8.4.13.1`, backup Fernet) |
| `TV5` | `tv5` | `WB-03`, `DB-06`, `DB-08` (giỏ hàng & đặt hàng an toàn, giao dịch `create_order_atomic`, container không đặc quyền & `audit_log` append-only) |

Xem thêm hướng dẫn nhóm và nhật ký bootstrap trong [`README-NHOM.md`](README-NHOM.md) và [`docs/BLUETEAM_SECURITY_AUDIT.md`](docs/BLUETEAM_SECURITY_AUDIT.md).

## 3. Cấu trúc thư mục trên nhánh `main`
```text
run.py                        # Điểm khởi chạy WSGI Waitress (mặc định) / Flask an toàn (debug=False)
requirements.txt              # Thư viện Python (Flask, Flask-WTF, Waitress, PyMySQL, cryptography, pytest...)
docker-compose.yml            # Container MySQL 8.4.13.1 (--local-infile=0, gắn cổng 127.0.0.1:3306, TLS + keyring)
.env.flask.example            # Mẫu biến môi trường (KHÔNG commit .env thật)
db/
  init/01_schema.sql          # Schema InnoDB utf8mb4 + trigger append-only audit_log & order_items
  init/02_seed.sql            # 8 sản phẩm hoa lan, 2 tài khoản demo, 3 đơn hàng mẫu
  init/03_privileges.sql      # Gỡ GRANT/CREATE USER tĩnh; cấp quyền động qua provision_accounts.py
  provision_accounts.py       # Cấp tài khoản lanviet_migrator / lanviet_app / lanviet_readonly bằng secrets (0600)
  verify_privileges.py        # Kiểm chứng SHOW GRANTS & ALLOWED/DENIED trên MySQL 8.4
  bootstrap_mysql84.sh        # Bootstrap tái lập MySQL 8.4 cô lập + Flask
flask_app/
  __init__.py, config.py      # App factory, autoescape=True, security headers (CSP, CORP, nosniff, DENY, conditional HSTS)
  db.py                       # Lớp DAL dùng chung 100% truy vấn tham số hóa %s + escape_like() + TLS
  repositories/               # catalog_repo.py, order_repo.py (create_order_atomic)
  routes/                     # catalog.py, orders.py, cart.py (idempotency + rate-limit)
  security/                   # auth.py, csrf.py, db_config.py, db_tls.py, deploy_files.py, session.py, throttle.py, validate.py, web_hardening.py
  templates/, static/         # HTML Jinja2 (0 |safe) + CSS giao diện Lan Việt Garden
scripts/                      # Script kiểm chứng & vận hành cho TV1, TV4, TV5
tests/                        # Bộ kiểm thử tự động offline & live MySQL 8.4
docs/                         # Báo cáo TV1..TV5 & kiểm toán phòng thủ Blue Team
```

## 4. Hướng dẫn khởi chạy & kiểm thử
1. Tạo môi trường ảo Python và cài thư viện:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
2. Cấu hình `.env` từ `.env.flask.example`, sinh TLS (`python scripts/tv1/gen_mysql_tls.py`) và khởi chạy MySQL 8.4 qua `docker compose up -d` (hoặc chạy `./db/bootstrap_mysql84.sh` trên Linux/WSL).
3. Chạy kiểm thử offline:
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -v -m "not mysql_live"
   ```
4. Chạy ứng dụng Flask:
   ```powershell
   .\.venv\Scripts\python.exe run.py
   ```
5. Nếu triển khai công khai qua **Cloudflare Tunnel** (`cloudflared`, miễn phí), giữ nguyên `FLASK_HOST=127.0.0.1` và bật thêm `TRUST_CLOUDFLARE_TUNNEL=1` (để nhận `CF-Connecting-IP`/`X-Forwarded-Proto` hợp lệ chỉ từ loopback và bật `Secure` cookie + HSTS):
   ```powershell
   $env:TRUST_CLOUDFLARE_TUNNEL="1"
   .\.venv\Scripts\python.exe run.py
   # Ở cửa sổ khác:
   cloudflared tunnel --url http://127.0.0.1:5000 --no-autoupdate
   ```

## 5. Tài khoản mẫu phục vụ kiểm chứng (chỉ dùng cho môi trường demo cục bộ)
- Tài khoản 1 (sở hữu đơn hàng `#1`, `#2`): `an.nguyen@demo.local` / `LanViet@An2026!`
- Tài khoản 2 (sở hữu đơn hàng `#3`): `binh.tran@demo.local` / `LanViet@Binh2026!`
