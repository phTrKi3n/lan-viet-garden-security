# Checklist công việc TV2 · Nhánh `tv2`

Phạm vi theo `Ke_Hoach_Phan_Cong_Lan_Viet_Garden_5_Thanh_Vien.docx`:
- Chuyển toàn bộ luồng đăng ký, đăng nhập sang Python Flask (mở rộng `flask_app/security/auth.py`).
- Đổi mật khẩu (`/doi-mat-khau`): **hoãn** — legacy feature chưa có route trong `flask_app/security/auth.py` (chỉ có `/dang-nhap`, `/dang-ky`, `/dang-xuat`), không thuộc phạm vi nghiệm thu WB-02/WA-02/WA-04/DB-01/DB-07.
- Phối hợp TV3 (bảo vệ tài khoản/đơn hàng) và TV5 (CSRF cho giỏ hàng/đặt hàng).

Tích hợp: nhánh `tv2` đã merge TV3 (`f3852225`) và áp `final.patch`; offline **218 passed / 19 deselected**, live MySQL **8.4.13** **19 passed**. Chi tiết: `docs/tv2/HANDOVER.md`.

| Mã | Nội dung cần triển khai | Bằng chứng nghiệm thu | Trạng thái | Ghi chú / Liên kết |
| --- | --- | --- | --- | --- |
| WB-02 | Bảo vệ phiên đăng nhập: cookie `HttpOnly`/`SameSite`, thời hạn phiên, đổi phiên khi đăng nhập, vô hiệu hóa khi đăng xuất | **Đạt** — offline WB02-01..15 + live WB02-13 (concurrency MySQL 8.4) PASS | `flask_app/security/session.py`; `tests/test_wb02_session.py` |
| WA-02 | Phòng chống CSRF trên biểu mẫu thay đổi dữ liệu bằng CSRF token của framework & kiểm tra phía máy chủ | **Đạt** — WA02-01..12 + CR-18 CSRF expiry isolation PASS | `flask_app/security/csrf.py` (Flask-WTF); `tests/test_wa02_csrf.py`, `tests/test_csrf_expiry_optin.py` |
| WA-04 | Chống đoán mật khẩu (brute-force): giới hạn lần đăng nhập sai (`failed_logins`/`locked_until`) và thông báo lỗi chung | **Đạt** — WA04-01..42 + live WA04-LIVE-01..04 (barrier, MySQL 8.4) PASS; CR-24/CR-25 closed | `flask_app/security/auth.py`, `throttle.py`; `tests/test_wa04_bruteforce.py`, `tests/test_cr25_auth_clock.py` |
| DB-01 | Chống mật khẩu yếu/ngầm định MySQL: mật khẩu mạnh riêng cho từng tài khoản, dọn tài khoản mặc định không dùng, giữ bí mật ngoài repo | **Đạt** — `db/provision_accounts.py` + `db/bootstrap_mysql84.sh`; runtime connector enforce (`flask_app/db.py`); live DB-01 coverage MySQL 8.4 PASS | `docs/tv2/bootstrap-mysql84.md`, `docs/tv2/db-security.md`; `tests/test_db01_db07_security.py`, `tests/test_cr26_provisioning.py`, `tests/test_cr27_connector_enforcement.py` |
| DB-07 | Chống leo thang đặc quyền MySQL: chỉ giao quyền quản trị tài khoản/GRANT cho admin; rà quyền hiệu lực gồm quyền kế thừa của `lanviet_app` | **Đạt** — rà quyền hiệu lực/role (`SHOW GRANTS`, `role_edges`, `default_roles`) + negative permission tests trên target test-owned; MySQL 8.4 PASS | `db/init/03_privileges.sql`, `db/verify_privileges.py`; `tests/test_cr29_role_privilege_review.py`, `docs/tv2/db-security.md` |
