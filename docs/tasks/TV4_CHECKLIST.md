# Checklist công việc TV4 · Nhánh `tv4`

Phạm vi theo `Ke_Hoach_Phan_Cong_Lan_Viet_Garden_5_Thanh_Vien.docx`:
- Bảo vệ tệp triển khai, thư mục tĩnh, cấu hình, log và sao lưu.
- Chuẩn bị/hoàn thiện schema MySQL 8.4 (`db/init/01_schema.sql`), dữ liệu mẫu (`db/init/02_seed.sql`) và quy trình sao lưu/phục hồi.

Báo cáo: `docs/tv4/BAO_CAO_PHAN_TV4.docx` · Bằng chứng: `docs/tv4/evidence/` · Chạy lại toàn bộ: `python scripts/tv4/run_all_checks.py`

| Mã | Nội dung cần triển khai | Bằng chứng nghiệm thu | Trạng thái | Ghi chú / Liên kết |
| --- | --- | --- | --- | --- |
| WB-05 | Bảo vệ tệp triển khai: chỉ phục vụ tệp tĩnh từ `flask_app/static/`, lưu cấu hình/log/backup ngoài thư mục công khai | Danh sách thư mục phục vụ & phép kiểm xác nhận chỉ tệp công khai được trả về | Đã triển khai, chờ TV4 tự chạy lại và xác nhận trước khi ghi "Đạt" | `flask_app/security/deploy_files.py`; `scripts/tv4/wb05_inventory_probe.py` (27 phép dò HTTP); `tests/test_wb05_deploy_files.py`; `evidence/wb05_*.txt` |
| DB-04 | Tắt tính năng DBMS không dùng: tắt `LOCAL INFILE` ở cả máy chủ MySQL (`--local-infile=0`) và PyMySQL (`local_infile=False`) | Giá trị hiệu lực `SHOW VARIABLES LIKE 'local_infile'` & kết quả nạp dữ liệu mẫu | Đã triển khai, chờ TV4 tự chạy lại và xác nhận trước khi ghi "Đạt" | `scripts/tv4/verify_db04_local_infile.py` (ma trận 2×2, lỗi 3948); `tests/test_db04_local_infile.py`; `evidence/db04_local_infile.txt`, `01_mysql_entrypoint.txt` |
| DB-09 | CSDL được vá: chạy MySQL 8.4 LTS còn hỗ trợ, khóa phiên bản cụ thể, kiểm bản cập nhật Oracle Security Alerts & diễn tập phục hồi | Phiên bản MySQL đang chạy, đối chiếu bản vá & kết quả phục hồi dữ liệu mẫu | Đã triển khai, chờ TV4 tự chạy lại và xác nhận trước khi ghi "Đạt" | `mysql:8.4.13.1@sha256:2eefa371…`; `scripts/tv4/check_mysql_version.py` + `mysql_version_policy.json`; `scripts/tv4/backup_restore.py`; `evidence/db09_*.txt`, `backup_*.txt` · rà lại trước 19/01/2027 |
