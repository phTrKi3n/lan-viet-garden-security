# TV2 Viva Q&A (15 câu, dựa trên code thật)

Nhánh `tv2`. Đường dẫn dưới đây là vị trí thực trong mã nguồn.

**Q1. Phiên đăng nhập được lưu ở đâu?**
A: Bảng `sessions` phía máy chủ; cookie chỉ mang định danh phiên. Logic ở `flask_app/security/session.py` (`_validate_session_row`), route ở `flask_app/security/auth.py` (`/dang-nhap`, `/dang-ky`, `/dang-xuat`).

**Q2. Cookie phiên được cấu hình thế nào?**
A: `flask_app/config.py:25` đặt `SESSION_COOKIE_SAMESITE = "Strict"`; `HttpOnly` bật mặc định của Flask, `Secure` bật theo cấu hình khi chạy HTTPS.

**Q3. Làm sao chống điều kiện tranh chấp khi kiểm tra hết hạn phiên?**
A: `_validate_session_row` khóa dòng phiên (`SELECT ... FOR UPDATE`), đọc đầy đủ trạng thái, lấy thời gian *sau* khi có khóa, kiểm tra hạn idle + tuyệt đối, cập nhật `last_seen` đơn điệu rồi commit trước khi công bố session cho request.

**Q4. Tại sao đồng hồ trong xác thực phải lấy sau khi khóa dòng `users`?**
A: `_authenticate` trong `flask_app/security/auth.py` lấy `now = _now_ms()` *sau* `SELECT ... FOR UPDATE` trên `users`; nếu lấy trước, thời gian có thể cũ đi trong khi chờ khóa, khiến quyết định lockout sai.

**Q5. Brute-force được giới hạn thế nào?**
A: Đếm `failed_logins`; đủ 5 lần sai đặt `locked_until = now + 15 phút` (`flask_app/security/throttle.py`). Mọi lỗi trả 401 chung chung để không lộ tài khoản tồn tại.

**Q6. Việc cập nhật bộ đếm và khóa có nguyên tử không?**
A: Có. Cập nhật `users`, tạo/xoay `sessions` và ghi audit nằm trong cùng một transaction; test đồng thời (`tests/test_wa04_bruteforce.py` WA04-LIVE-01..04, `tests/test_wb02_session.py` WB02-13) dùng barrier và kết nối riêng mỗi worker.

**Q7. CSRF được bảo vệ ra sao?**
A: `flask_app/security/csrf.py` dùng Flask-WTF; mọi biểu mẫu POST có `csrf_token`, được kiểm tra phía máy chủ. `tests/test_wa02_csrf.py` và `tests/test_csrf_expiry_optin.py` (CR-18) kiểm chứng token hết hạn bị từ chối trong khi cookie/phiên vẫn hợp lệ.

**Q8. Có thể chỉ dựa vào độ dài mật khẩu để kết luận an toàn?**
A: Không. `flask_app/security/db_config.py::validate_password` kiểm tra độ dài tối thiểu, placeholder đã công khai và đủ nhóm ký tự; mật khẩu thật do `db/provision_accounts.py::generate_password` sinh bằng `secrets`. Độ dài không chứng minh entropy.

**Q9. Runtime Flask có bắt buộc dùng tài khoản không phải admin không?**
A: Có. `_default_connector` trong `flask_app/db.py` gọi `mysql_credentials("app")`, `assert_not_admin_account` và `assert_distinct_credentials` trước khi mở kết nối; credential xấu không tới `pymysql.connect` (`tests/test_cr27_connector_enforcement.py`).

**Q10. DB-01 xử lý mật khẩu/tài khoản MySQL thế nào?**
A: `db/provision_accounts.py` sinh mật khẩu mạnh riêng từng tài khoản, ghi secret 0600 nguyên tử, hai pha (file tạm trước DDL), từ chối ghi đè nếu không `--rotate`; khi rotate chỉ đổi tài khoản được chọn và giữ credential ngoài phạm vi.

**Q11. DB-07 chứng minh không leo thang đặc quyền ra sao?**
A: `tests/test_cr29_role_privilege_review.py` rà `SHOW GRANTS`, `mysql.role_edges`, `mysql.default_roles`, `mandatory_roles` (kể cả kế thừa lồng), `mysql.global_grants` và `USER_ATTRIBUTES`; thử âm trên tài nguyên test-owned xác nhận app bị từ chối GRANT/ALTER/DROP.

**Q12. Vì sao `CURRENT_ROLE() = NONE` không đủ kết luận không có role?**
A: Mandatory roles tự kích hoạt cho mọi tài khoản mà không cần cấp trực tiếp; ngoài ra role có thể bị kế thừa lồng. Test đọc `@@GLOBAL.mandatory_roles` và bao đóng role thật của từng tài khoản.

**Q13. Test live có làm hỏng dữ liệu nhóm không?**
A: Không. Mặc định pytest không kết nối MySQL; live test cần opt-in (`TV2_ALLOW_MYSQL_LIVE=1`) và chỉ chạy trên instance có ownership marker khớp lần chạy (`tests/conftest.py::verify_disposable_ownership`), không bao giờ dùng cổng 3306, reset trước/sau và dọn tài nguyên test-owned.

**Q14. Khi reset dữ liệu live, điều gì đảm bảo instance là dùng một lần?**
A: Marker `mysql.tv2_disposable_ownership` được cài trên instance cho lần chạy; thiếu bảng, marker khác hoặc thiếu `TV2_RUN_MARK` đều `pytest.fail` trước khi mutation; thao tác admin phá hoại còn cần thêm `TV2_ALLOW_MYSQL_DESTRUCTIVE=1` + `TV2_MYSQL_TARGET_CONFIRMED=1`.

**Q15. MySQL 8.4 được xác minh thật hay chỉ giả định?**
A: Thật. Live suite chạy trên MySQL **8.4.13** cô lập (Docker `mysql:8.4.13`, volume riêng, cổng 13310) và ghi nhận 19 passed; bootstrap mới (`db/bootstrap_mysql84.sh`) dùng `MYSQL_ROOT_PASSWORD_FILE` để mật khẩu root không đi qua argv.
