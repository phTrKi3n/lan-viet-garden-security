# Lan Việt Garden · Đồ án An toàn ứng dụng Web và CSDL (Nhóm 5 thành viên)

## 1. Nguồn gốc & Kiến trúc chuyển đổi
- **Repo gốc tham chiếu**: `https://github.com/panno1vn/web_lan_viet` (tag `v0-web-lan-viet-original` trên nhánh `main`).
- **Lý do chuyển đổi công nghệ**: Theo slide mở đầu (`[0] CHUONG 0_MO DAU - 2026 - GG.pdf`, trang 26–28) và `Trinh bay bao cao cuoi mon.pdf` (trang 3), ngôn ngữ demo bắt buộc thuộc `{C, C++, Java, C#, PHP, Python}` và CSDL thuộc `{SQL Server, Oracle, MySQL}`. Vì repo gốc dùng React/Vite + Express + SQLite, nhóm chuyển bản demo sang **Python (Flask + Jinja2)** và **MySQL 8.4**, giữ nguyên giao diện, dữ liệu hoa lan và quy tắc bảo mật từ `quy-tac-trien-khai-web-an-toan.md`.

## 2. Cấu trúc nhánh (5 thành viên)
| Nhánh | Vai trò | Phạm vi chính | Sở hữu tệp |
| --- | --- | --- | --- |
| `main` | Nền gốc | Clone nguyên bản `https://github.com/panno1vn/web_lan_viet` (React/Express/SQLite, tag `v0-web-lan-viet-original`) | Nguyên bản `web_lan_viet` |
| `tv1` | Trưởng nhóm | `WB-01`, `DB-05`, `DB-10` (tự chuyển đổi phần việc sang Python/MySQL, cấu hình web/MySQL, TLS, mã hóa ổ dữ liệu) | `docs/tasks/TV1_CHECKLIST.md`, cấu hình deploy/TLS |
| `tv2` | Xác thực & Phiên | `WB-02`, `WA-02`, `WA-04`, `DB-01`, `DB-07` (tự chuyển đổi đăng ký/đăng nhập sang Python/MySQL, CSRF, brute-force, tài khoản MySQL) | `docs/tasks/TV2_CHECKLIST.md`, mở rộng `flask_app/security/auth.py` |
| `tv3` | Nghiệp vụ & Phân quyền | Đã hoàn thiện khung Python Flask + MySQL 8.4 và đầy đủ phần TV3: `WB-04`, `WA-01`, `WA-03`, `DB-02`, `DB-03` | `flask_app/`, `db/`, `tests/`, `docs/tv3/`, `docs/tasks/TV3_CHECKLIST.md` |
| `tv4` | Tệp triển khai & Schema | `WB-05`, `DB-04`, `DB-09` (tự chuyển đổi thư mục tĩnh, `LOCAL INFILE=0`, bản vá MySQL 8.4, backup/restore) | `docs/tasks/TV4_CHECKLIST.md`, script backup/restore |
| `tv5` | Giỏ hàng & Đặt hàng | `WB-03`, `DB-06`, `DB-08` (tự chuyển đổi giỏ hàng/đặt hàng sang Python/MySQL, giao dịch đặt hàng, quyền tiến trình & giới hạn tài nguyên MySQL) | `docs/tasks/TV5_CHECKLIST.md`, route giỏ hàng/đặt hàng dùng chung DAL TV3 |

## 3. Khởi chạy môi trường demo cục bộ
1. Tạo file `.env` từ `.env.flask.example` (không commit `.env`), rồi **thay `FLASK_SECRET_KEY`** bằng khóa ngẫu nhiên (từ nhánh `tv4`, ứng dụng từ chối khởi động nếu còn giá trị mẫu — WB-05) và điền `BACKUP_ENCRYPTION_KEY` nếu cần sao lưu:
   ```powershell
   Copy-Item .env.flask.example .env
   python -c "import secrets; print(secrets.token_hex(32))"
   ```
2. Bật Docker Desktop và khởi chạy MySQL 8.4. Việc cấp tài khoản `lanviet_app` (và migrator/readonly) do `db/provision_accounts.py` thực hiện với mật khẩu sinh ngẫu nhiên — `db/init/03_privileges.sql` chỉ là tài liệu ma trận quyền, KHÔNG tạo tài khoản. Quy trình đầy đủ: xem `docs/tv2/bootstrap-mysql84.md` (hoặc chạy `./db/bootstrap_mysql84.sh`):
   ```powershell
   docker compose up -d
   ```
3. Kích hoạt môi trường Python và cài thư viện:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
4. Chạy ứng dụng Flask:
   ```powershell
   .\.venv\Scripts\python.exe run.py
   ```
5. Chạy bộ kiểm thử tự động:
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -v
   ```
6. (TV4) Chạy toàn bộ kiểm tra WB-05 / DB-04 / DB-09 / sao lưu–phục hồi và ghi bằng chứng vào `docs/tv4/evidence/` (cần MySQL đang chạy; script tự bật và tự tắt Flask):
   ```powershell
   .\.venv\Scripts\python.exe scripts\tv4\run_all_checks.py
   ```
   Sao lưu thủ công: `scripts\tv4\backup_restore.py backup` · kiểm tra bản vá MySQL: `scripts\tv4\check_mysql_version.py --online`. Báo cáo: `docs/tv4/BAO_CAO_PHAN_TV4.docx`.

## 4. Tài khoản mẫu phục vụ kiểm chứng (chỉ dùng cho môi trường demo cục bộ)
- Tài khoản 1 (sở hữu đơn hàng `#1`, `#2`): `an.nguyen@demo.local` / `LanViet@An2026!`
- Tài khoản 2 (sở hữu đơn hàng `#3`): `binh.tran@demo.local` / `LanViet@Binh2026!`
