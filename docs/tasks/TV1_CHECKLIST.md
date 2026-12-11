# Checklist công việc TV1 (Trưởng nhóm) · Nhánh `tv1`

Phạm vi theo `Ke_Hoach_Phan_Cong_Lan_Viet_Garden_5_Thanh_Vien.docx`:
- Chốt môi trường demo và khung giao diện Python Flask + MySQL 8.4.
- Điều phối tích hợp các nhánh `tv2`–`tv5` vào `main` và tổng hợp báo cáo Word cuối môn.

| Mã | Nội dung cần triển khai | Bằng chứng nghiệm thu | Trạng thái | Ghi chú / Liên kết |
| --- | --- | --- | --- | --- |
| WB-01 | Gia cố cấu hình máy chủ Web: tắt `DEBUG`, giới hạn kích thước request (`MAX_CONTENT_LENGTH`) theo luồng demo | Cấu hình hiệu lực & phép kiểm xác nhận từ chối yêu cầu vượt kích thước | Chưa làm | Xem `flask_app/config.py` |
| DB-05 | Quản lý cấu hình MySQL: giới hạn kết nối mạng demo, cấu hình tập trung, kiểm tra lại sau khởi động lại | Giá trị cấu hình hiệu lực & kết nối hợp lệ từ ứng dụng | Chưa làm | Xem `docker-compose.yml` |
| DB-10 | Dữ liệu không mã hóa: bắt buộc TLS & xác minh chứng chỉ máy chủ; đặt thư mục dữ liệu MySQL trên ổ mã hóa | Kết quả xác nhận TLS & trạng thái mã hóa ổ dữ liệu | Chưa làm | |
