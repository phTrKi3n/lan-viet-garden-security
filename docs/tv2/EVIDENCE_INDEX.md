# TV2 Evidence Index

Nhánh `tv2`, commit `ee3c605`.

| Tiêu chí | Test / bằng chứng | Tệp |
| --- | --- | --- |
| WB-02 phiên | WB02-01..15 + WB02-13 live concurrency | `tests/test_wb02_session.py` |
| WA-02 CSRF | WA02-01..12 | `tests/test_wa02_csrf.py` |
| WA-02 hết hạn token | CR-18 isolation | `tests/test_csrf_expiry_optin.py` |
| WA-04 brute-force | WA04-01..42 + WA04-LIVE-01..04 | `tests/test_wa04_bruteforce.py` |
| CR-23 xác thực phiên | test hết hạn giữa lookup và validation | `tests/test_cr23_session_validation.py` |
| CR-25 đồng hồ xác thực | live: chờ khóa dòng khi lockout hết hạn | `tests/test_cr25_auth_clock.py` |
| DB-01/DB-07 | offline + live coverage | `tests/test_db01_db07_security.py` |
| CR-26 provisioning | từ chối ghi đè, rotate, lỗi an toàn | `tests/test_cr26_provisioning.py` |
| CR-27 connector enforce | spy: credential xấu không tới pymysql.connect | `tests/test_cr27_connector_enforcement.py` |
| CR-28 bootstrap 8.4 | trình tự bootstrap lặp lại được | `tests/test_cr28_bootstrap.py`, `docs/tv2/bootstrap-mysql84.md` |
| CR-29 rà quyền/role | SHOW GRANTS, role_edges, default_roles, negative perms | `tests/test_cr29_role_privilege_review.py` |
| CR-30 ownership | mock/spy: không mutation khi safety check thất bại | `tests/test_cr30_ownership.py` |
| CR-31 tích hợp | patch áp trên merge TV2+TV3 tạm; cây nguồn khớp; 218 passed | quy trình trong `HANDOVER.md` |

## Kết quả chạy

- Offline/mặc định: **218 passed, 19 deselected**
- Live MySQL **8.4.13**: **19 passed**
- HTTP smoke: 401 → 302 `/tai-khoan` → 200 → 302
