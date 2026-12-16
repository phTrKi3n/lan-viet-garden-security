# TV2 Viva Q&A

**Q: Vì sao phiên phải lưu phía máy chủ thay vì chỉ cookie ký?**
A: Cookie ký không thể thu hồi tức thời và không mang trạng thái `last_seen`/hết hạn tuyệt đối. Bảng `sessions` cho phép thu hồi khi đăng xuất, xoay phiên khi đăng nhập và kiểm tra hết hạn chuẩn xác trên máy chủ.

**Q: Làm sao chống điều kiện tranh chấp khi kiểm tra hết hạn phiên?**
A: `_validate_session_row` khóa dòng phiên (`SELECT ... FOR UPDATE`), đọc đầy đủ trạng thái, lấy thời gian *sau* khi có khóa, kiểm tra idle + tuyệt đối, cập nhật `last_seen` đơn điệu (không lùi) rồi commit trước khi công bố session cho request. Nhờ vậy hai request đồng thời không thể làm mới phiên đã hết hạn.

**Q: Tại sao đồng hồ trong xác thực phải lấy sau khi khóa dòng users?**
A: Nếu lấy trước khi chờ khóa, thời gian có thể cũ đi trong khi chờ, khiến khóa tài khoản được tính sai (mở khóa sớm/muộn). Lấy sau khóa đảm bảo quyết định lockout dựa trên thời điểm thực thi.

**Q: Brute-force được giới hạn thế nào?**
A: Đếm `failed_logins`; khi đạt 5 lần đặt `locked_until = now + 15 phút`. Mọi phản hồi lỗi đều 401 chung chung để không lộ tài khoản tồn tại. Cập nhật bộ đếm, khóa và xoay phiên nằm trong một transaction.

**Q: CSRF token hết hạn nhưng cookie còn hạn thì sao?**
A: Token bị từ chối, nhưng phiên vẫn hợp lệ; test `test_csrf_expiry_optin.py` chứng minh điều này và rằng không có thay đổi nghiệp vụ nào xảy ra; token mới phát hành lại hoạt động bình thường.

**Q: DB-01 khác gì việc chỉ đặt mật khẩu dài?**
A: DB-01 yêu cầu mật khẩu mạnh được sinh ngẫu nhiên, riêng cho từng tài khoản, lưu ngoài repo, và runtime bắt buộc dùng tài khoản app không phải admin. Độ dài đơn thuần không chứng minh entropy cao.

**Q: Làm sao đảm bảo `lanviet_app` không leo thang đặc quyền?**
A: Tài khoản app không được cấp `GRANT OPTION` hay quyền quản trị tài khoản; kiểm tra bằng `SHOW GRANTS`, cùng rà role (`role_edges`, `default_roles`) để bắt quyền thừa hưởng ẩn.

**Q: Test live có làm hỏng dữ liệu nhóm không?**
A: Không. Live tests chỉ chạy khi opt-in và sau khi xác minh target là instance dùng một lần do test sở hữu (không phải cổng 3306), có reset trạng thái trước/sau và cleanup tài nguyên test-owned.
