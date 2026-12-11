# Checklist công việc TV2 · Nhánh `tv2`

Phạm vi theo `Ke_Hoach_Phan_Cong_Lan_Viet_Garden_5_Thanh_Vien.docx`:
- Chuyển toàn bộ luồng đăng ký, đăng nhập, đổi mật khẩu sang Python Flask (mở rộng `flask_app/security/auth.py`).
- Phối hợp TV3 (bảo vệ tài khoản/đơn hàng) và TV5 (CSRF cho giỏ hàng/đặt hàng).

| Mã | Nội dung cần triển khai | Bằng chứng nghiệm thu | Trạng thái | Ghi chú / Liên kết |
| --- | --- | --- | --- | --- |
| WB-02 | Bảo vệ phiên đăng nhập: cookie `HttpOnly`/`SameSite`, thời hạn phiên, đổi phiên khi đăng nhập, vô hiệu hóa khi đăng xuất | Thuộc tính cookie & kết quả kiểm tra hết hạn/đăng xuất | Chưa làm | Nền tảng ở `flask_app/config.py`, `flask_app/security/auth.py` |
| WA-02 | Phòng chống CSRF trên biểu mẫu thay đổi dữ liệu bằng CSRF token của framework & kiểm tra phía máy chủ | Token hợp lệ được chấp nhận; thiếu/sai token bị từ chối | Chưa làm | |
| WA-04 | Chống đoán mật khẩu (brute-force): giới hạn lần đăng nhập sai (`failed_logins`/`locked_until`) và thông báo lỗi chung | Cấu hình & test tự động ngưỡng khóa, thời gian thử lại | Chưa làm | |
| DB-01 | Chống mật khẩu yếu/ngầm định MySQL: mật khẩu mạnh riêng cho từng tài khoản, dọn tài khoản mặc định không dùng, giữ bí mật ngoài repo | Kết quả rà tài khoản đã che thông tin nhạy cảm | Chưa làm | |
| DB-07 | Chống leo thang đặc quyền MySQL: chỉ giao quyền quản trị tài khoản/GRANT cho admin; rà quyền hiệu lực gồm quyền kế thừa của `lanviet_app` | Kết quả rà quyền hiệu lực `SHOW GRANTS` & đối chiếu với TV3 | Chưa làm | |
