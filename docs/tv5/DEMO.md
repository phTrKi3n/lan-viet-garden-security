# TV5 · Giỏ hàng, đặt hàng và giới hạn MySQL

Áp dụng cho ứng dụng Flask trong `run.py`. Nhánh `tv5` tích hợp nền Flask/MySQL từ `main` tại `b0cab08`. Xem [hướng dẫn khởi tạo của TV2](../tv2/bootstrap-mysql84.md) để cấp tài khoản và cấu hình bí mật.

## WB-03 · Demo trên trình duyệt

1. Chạy `python run.py` với cấu hình Flask và MySQL của nhóm. Đăng nhập bằng tài khoản mẫu trong [README-NHOM](../../README-NHOM.md).
2. Mở `/san-pham/ho-diep-trang-ngoc`, thêm 2 chậu. Với dữ liệu ban đầu, giỏ hiển thị 2.500.000 đồng. Thử sửa số lượng, xóa và thêm lại.
3. Nhập điện thoại và địa chỉ, chọn **Đặt hàng**. Kiểm tra chi tiết đơn và lịch sử cá nhân. Đơn thành công mới xóa giỏ. Tồn kho mẫu còn 10 chậu sau khi mua 2 chậu.
4. Kiểm tra các trường hợp lỗi bằng `python -m pytest -q tests/test_tv5_cart.py tests/test_wa03_db02_sqli.py`. Dùng dữ liệu thử tách biệt cho mỗi lần chạy.

Giỏ trong cookie Flask có chữ ký chỉ lưu mã và số lượng, tối đa 20 mã, mỗi mã 1–20 chậu. Đăng xuất hoặc đổi phiên sẽ xóa giỏ. Các thao tác ghi dùng POST và CSRF của TV2. Biểu mẫu từ chối trường lạ, trường lặp và giá do trình duyệt gửi. Điện thoại theo mẫu của nhóm, địa chỉ 10–200 ký tự, ghi chú tối đa 300 ký tự.

Khi chốt đơn, máy chủ lấy chủ đơn từ phiên đăng nhập, khóa dòng sản phẩm theo thứ tự mã bằng `FOR UPDATE`, đọc lại giá hiện hành và tồn kho. Hàm `create_order_atomic` kiểm tra tổng trong miền INT của schema, ghi đơn, trừ kho có điều kiện và ghi chi tiết trong cùng giao dịch. Thiếu hàng trả 409. Giá có thể thay đổi giữa lúc xem và chốt. Việc xóa giỏ sau thành công không bảo đảm chống gửi đồng thời cùng một yêu cầu hai lần.

## DB-06 · Phiên bản và quyền tiến trình

Ngày 16/12/2026, bản thử MySQL Community Server Linux x86_64 báo `VERSION() = 8.4.13`, gói 8.4.13.1. Trong lúc khởi tạo, `/proc/<pid>/status` cho thấy tên mysqld, UID và GID hiệu lực 1000, CapEff 0000000000000000, NoNewPrivs 1. Đây là tiến trình thử riêng, chưa đo trong container triển khai.

[Oracle CPU tháng 1/2026](https://www.oracle.com/security-alerts/cpujan2026.html) liệt kê CVE-2025-9230 ở thành phần đóng gói OpenSSL của MySQL Server, nhánh 8.4.0–8.4.7. [OpenSSL](https://openssl-library.org/news/vulnerabilities/#CVE-2025-9230) mô tả lỗi đọc và ghi ngoài giới hạn bộ nhớ. Bản thử nằm ngoài khoảng này. Đối chiếu đó chỉ áp dụng cho mục đã nêu, không chứng minh mọi lỗi bộ nhớ của mysqld đã được vá. Kiểm tra lại phiên bản và bản tin Oracle khi đổi image.

Compose và bootstrap yêu cầu mysqld chạy dưới tài khoản mysql, bật no-new-privileges và chỉ giữ CHOWN, DAC_OVERRIDE, SETUID, SETGID cho giai đoạn entrypoint. Sau khi hạ quyền, bootstrap yêu cầu CapEff bằng 0. Dùng `docker compose exec mysql sh -c 'id mysql && grep -E "^(Name|Uid|Gid|CapEff|NoNewPrivs):" /proc/1/status'` và `SELECT VERSION()` để lưu lại bằng chứng trên bản triển khai. Trạng thái tại container đích **Đã giảm thiểu, chưa đủ bằng chứng**.

## DB-08 · Kiểm tra giới hạn

Mặc định cho demo là 10 kết nối đồng thời của lanviet_app và 2.000 ms cho SELECT chỉ đọc đủ điều kiện. Đây là ngưỡng thử nghiệm, cần điều chỉnh theo tải thực tế. Biến thời gian là mặc định theo phiên, không giới hạn mọi câu lệnh ghi hay thời gian đợi khóa. Xem [biến hệ thống MySQL 8.4](https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html#sysvar_max_execution_time) và [giới hạn tài khoản](https://dev.mysql.com/doc/refman/8.4/en/user-resources.html).

Với CSDL đã cấp tài khoản, quản trị viên có thể áp dụng giới hạn mà không đổi mật khẩu. Áp dụng cấu hình Compose mới khi tạo lại container, giữ nguyên volume. Kết nối lại bằng tài khoản ứng dụng để kiểm tra giá trị phiên.

```sql
ALTER USER 'lanviet_app'@'%' WITH MAX_USER_CONNECTIONS 10;
SELECT User, Host, max_user_connections FROM mysql.user WHERE User='lanviet_app';
SELECT VERSION(), @@GLOBAL.max_execution_time, @@SESSION.max_execution_time;
```

Chạy `bash db/bootstrap_mysql84.sh` từ thư mục repo với Docker và môi trường Python đã cài requirements. Script tạo container tạm riêng, xác minh cấu hình và chạy `db.verify_tv5` trước khi mở Flask. Trong container thử, chỉ cho phép 2 kết nối, giữ 2 phiên rồi kiểm tra phiên thứ 3 bị từ chối (1203 hoặc 1226). Một phiên hạ thời gian xuống 20 ms cho một SELECT thử có độ trễ 200 ms. Mong đợi lỗi 3024. Script đóng các kết nối và khôi phục ngưỡng 10 trong finally. Không chạy phép hạ ngưỡng trên CSDL dùng chung.

## Kết quả đã quan sát

| Phép thử | Kết quả |
| --- | --- |
| Flask test client và SQLite của nhóm | Kiểm tra đăng nhập, CSRF, thêm/sửa/xóa, giới hạn, thay đổi giá và tồn kho, lọc trường, escape ghi chú và hoàn tác sau khi ghi dòng đầu. |
| SQL MySQL 8.4.13 trong chế độ khởi tạo cô lập | Global và session đều 2.000 ms. Tài khoản thử lanviet_app có giới hạn 10. |
| Giao dịch mẫu bằng SQL trên MySQL | Mua 2 chậu, tổng 2.500.000, kho từ 12 còn 10. Sau ROLLBACK kho 12, số đơn và chi tiết mới đều 0. |
| Hạ ngưỡng trên bản thử | Đọc lại 2 kết nối và 20 ms. Truy vấn đọc bị ngắt với lỗi 3024. |
| Kết nối đồng thời qua mạng | Chưa xác minh trực tiếp. Môi trường thử chặn socket và Docker. |

Phép đo SQL sử dụng bảng và dữ liệu mẫu, không nạp trigger có DELIMITER trong init-file. Câu SELECT vượt thời gian đặt cuối file thử làm lần khởi tạo đó dừng đúng tại lỗi 3024. Phép thử SQL này độc lập với kiểm thử Flask. Bộ kiểm thử offline không thay thế kiểm thử MySQL qua kết nối thật.
