# Checklist công việc TV5 · Nhánh `tv5`

Phạm vi theo `Ke_Hoach_Phan_Cong_Lan_Viet_Garden_5_Thanh_Vien.docx`:
- Xây dựng giỏ hàng và đặt hàng an toàn bằng Python Flask, tính giá phía máy chủ, cập nhật đơn và tồn kho trong một giao dịch.
- **Thống nhất với TV3 (`WA-03`, `DB-02`)**: Mọi truy vấn trong giỏ hàng/đặt hàng **bắt buộc dùng chung lớp truy vấn tham số hóa** `flask_app/db.py` (`query_one`, `query_all`, `execute`, `transaction`) và các hàm hợp đồng ở `flask_app/repositories/catalog_repo.py` / `order_repo.py` (không nối chuỗi SQL).

| Mã | Nội dung cần triển khai | Bằng chứng nghiệm thu | Trạng thái | Ghi chú / Liên kết |
| --- | --- | --- | --- | --- |
| WB-03 | Kiểm tra đầu vào phía máy chủ cho giỏ hàng & đặt hàng: giới hạn số lượng (`1..20`), xác thực mã sản phẩm tồn tại & đủ tồn kho, tính tổng tiền phía máy chủ | Kiểm tra tự động với số lượng hợp lệ, vượt giới hạn & mã sản phẩm không tồn tại | Đã kiểm thử Flask | Tái sử dụng `flask_app/security/validate.py` & `transaction()` |
| DB-06 | Phòng chống lỗi tràn bộ đệm: đối chiếu bản MySQL 8.4 đang chạy với công bố vá liên quan & giới hạn quyền tiến trình hệ điều hành của `mysqld` | Phiên bản, căn cứ bản vá & quyền tiến trình MySQL (nếu chỉ đủ quyền tiến trình thì ghi *Đã giảm thiểu, chưa đủ bằng chứng*) | Đã giảm thiểu, chưa đủ bằng chứng | |
| DB-08 | Phòng chống từ chối dịch vụ (DoS vào CSDL): giới hạn kết nối đồng thời (`MAX_USER_CONNECTIONS`) của `lanviet_app` & thời gian xử lý truy vấn đọc (`MAX_EXECUTION_TIME`) | Cấu hình hiệu lực & kết quả kiểm tra với ngưỡng thấp trên bản demo | Đã kiểm tra timeout, chờ thử kết nối đồng thời | |

[Quy trình demo, kết quả kiểm thử và căn cứ bản vá](../tv5/DEMO.md)
