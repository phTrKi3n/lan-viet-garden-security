# Checklist công việc TV1 (Trưởng nhóm) · Nhánh `tv1`

Phạm vi theo `Ke_Hoach_Phan_Cong_Lan_Viet_Garden_5_Thanh_Vien.docx`:
- Chốt môi trường demo và khung giao diện Python Flask + MySQL 8.4.
- Điều phối tích hợp các nhánh `tv2`–`tv5` vào `main` và tổng hợp báo cáo Word cuối môn.

Nhánh `tv1` lấy nền `main` (`b0cab08`, TV2 + TV3). Báo cáo: [`docs/tv1/BAO_CAO_PHAN_TV1.md`](../tv1/BAO_CAO_PHAN_TV1.md) · Bằng chứng: [`docs/tv1/evidence/`](../tv1/evidence/) · Chạy lại: `python scripts/tv1/verify_tv1.py --restart`

| Mã | Nội dung cần triển khai | Bằng chứng nghiệm thu | Trạng thái | Ghi chú / Liên kết |
| --- | --- | --- | --- | --- |
| WB-01 | Gia cố cấu hình máy chủ Web: tắt `DEBUG`, giới hạn kích thước request (`MAX_CONTENT_LENGTH`) theo luồng demo | Cấu hình hiệu lực & phép kiểm xác nhận từ chối yêu cầu vượt kích thước | **Đạt** — Flask chạy thật: `FLASK_DEBUG=1` bị từ chối khởi động; body > 16 KB và multipart > 32 phần trả 413 không lộ chi tiết; đăng nhập demo vẫn chạy; header `Server` không lộ phiên bản (WB-01.1–01.2) + 11 test `tests/test_tv1_wb01_hardening.py` | `flask_app/config.py`, `flask_app/security/web_hardening.py`, `run.py`; `evidence/verify_tv1.txt` |
| DB-05 | Quản lý cấu hình MySQL: giới hạn kết nối mạng demo, cấu hình tập trung, kiểm tra lại sau khởi động lại | Giá trị cấu hình hiệu lực & kết nối hợp lệ từ ứng dụng | **Đạt** — 15 biến hiệu lực có `VARIABLE_PATH=/etc/mysql/conf.d/lanviet-mysqld.cnf` (`local_infile=OFF` giữ từ `command` sẵn có của compose); X Protocol tắt, cổng 33060 đóng; chỉ publish `127.0.0.1:3306`; `lanviet_app` kết nối được; lặp lại toàn bộ sau `docker restart` (DB-05.1–05.6, 05.1R–05.5R) | `db/conf/lanviet-mysqld.cnf`, `db/conf/install-config.sh`, `docker-compose.yml`; `tests/test_tv1_db05_db10.py` |
| DB-10 | Dữ liệu không mã hóa: bắt buộc TLS & xác minh chứng chỉ máy chủ; đặt thư mục dữ liệu MySQL trên ổ mã hóa | Kết quả xác nhận TLS & trạng thái mã hóa ổ dữ liệu | **Đạt** (đường truyền) — `require_secure_transport=ON`, TLS 1.2/1.3, tài khoản dự án `REQUIRE SSL`, ứng dụng xác minh CA + tên máy chủ, client tắt TLS hoặc dùng CA lạ đều bị từ chối. **Đạt bằng biện pháp thay thế** (lưu trữ) — ổ C:/E: của máy demo không có BitLocker (Windows Home), nên dữ liệu mã hóa bằng InnoDB TDE + keyring ở volume riêng; đối chứng file `.ibd` không còn dữ liệu dạng rõ (DB-10.1–10.7) | `scripts/tv1/gen_mysql_tls.py`, `scripts/tv1/harden_mysql.py`, `flask_app/security/db_tls.py`; triển khai thật nên đặt volume trên ổ LUKS/BitLocker |

Ngoài phạm vi thay đổi này (việc điều phối của TV1, làm khi tích hợp): merge `tv2`–`tv5` vào `main`, tổng hợp báo cáo Word, HTTPS end-to-end cho trình duyệt (TV2 nêu trong `docs/tv2/HANDOVER.md` §6).
