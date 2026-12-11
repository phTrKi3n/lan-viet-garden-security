# Checklist công việc TV4 · Nhánh `tv4`

Phạm vi theo `Ke_Hoach_Phan_Cong_Lan_Viet_Garden_5_Thanh_Vien.docx`:
- Bảo vệ tệp triển khai, thư mục tĩnh, cấu hình, log và sao lưu.
- Chuẩn bị/hoàn thiện schema MySQL 8.4 (`db/init/01_schema.sql`), dữ liệu mẫu (`db/init/02_seed.sql`) và quy trình sao lưu/phục hồi.

| Mã | Nội dung cần triển khai | Bằng chứng nghiệm thu | Trạng thái | Ghi chú / Liên kết |
| --- | --- | --- | --- | --- |
| WB-05 | Bảo vệ tệp triển khai: chỉ phục vụ tệp tĩnh từ `flask_app/static/`, lưu cấu hình/log/backup ngoài thư mục công khai | Danh sách thư mục phục vụ & phép kiểm xác nhận chỉ tệp công khai được trả về | Chưa làm | |
| DB-04 | Tắt tính năng DBMS không dùng: tắt `LOCAL INFILE` ở cả máy chủ MySQL (`--local-infile=0`) và PyMySQL (`local_infile=False`) | Giá trị hiệu lực `SHOW VARIABLES LIKE 'local_infile'` & kết quả nạp dữ liệu mẫu | Chưa làm | Nền tảng đã đặt ở `docker-compose.yml` & `flask_app/db.py` |
| DB-09 | CSDL được vá: chạy MySQL 8.4 LTS còn hỗ trợ, khóa phiên bản cụ thể, kiểm bản cập nhật Oracle Security Alerts & diễn tập phục hồi | Phiên bản MySQL đang chạy, đối chiếu bản vá & kết quả phục hồi dữ liệu mẫu | Chưa làm | |
