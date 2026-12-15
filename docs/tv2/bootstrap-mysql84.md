# Bootstrap MySQL 8.4 từ môi trường trống (CR-28)

Tái lập được bằng một lệnh, có cả luồng Docker và MySQL native. Không có mật khẩu mặc định.

## Luồng Docker/Podman (khuyến nghị, đã kiểm chứng)

```bash
PYTHON=/path/to/venv/bin/python TV2_BOOTSTRAP_PORT=13308 ./db/bootstrap_mysql84.sh
# -> BOOTSTRAP_OK run_dir=/tmp/tv2-bootstrap.XXXX
```

Script `db/bootstrap_mysql84.sh` thực hiện đúng thứ tự:

1. Sinh credential quản trị bootstrap bằng `secrets` (ghi file 0600, không in ra).
2. Khởi động `mysql:8.4` cô lập, bind `127.0.0.1:<port>`, tên container duy nhất.
3. Nạp `db/init/01_schema.sql` rồi `db/init/02_seed.sql` (qua option-file 0600, không qua argv).
4. `db/provision_accounts.py` cấp `lanviet_migrator/app/readonly` với mật khẩu ngẫu nhiên.
5. `db/verify_privileges.py` kiểm chứng quyền hiệu lực thực tế.
6. Nạp credential ứng dụng (`TV2_MYSQL_SECRET_FILE`), chạy Flask, kiểm tra luồng đăng nhập demo.

Credential quản trị KHÔNG đi vào môi trường runtime Flask.

## Luồng MySQL native

```bash
# 1. Server MySQL 8.4 cô lập đã chạy, có tài khoản quản trị.
export MYSQL_ADMIN_USER=root MYSQL_ADMIN_PASSWORD=...   # do người vận hành cung cấp
# 2. Schema + seed
mysql -u"$MYSQL_ADMIN_USER" -p < db/init/01_schema.sql
mysql -u"$MYSQL_ADMIN_USER" -p < db/init/02_seed.sql
# 3. Cấp tài khoản dự án (mật khẩu sinh ngẫu nhiên, ghi file 0600)
python3 db/provision_accounts.py --host 127.0.0.1 --port 3306 \
    --database lan_viet_garden --out /run/secrets/tv2-mysql.env
# 4. Kiểm chứng quyền
set -a; . /run/secrets/tv2-mysql.env; set +a
python3 db/verify_privileges.py
# 5. Chạy ứng dụng
export TV2_MYSQL_SECRET_FILE=/run/secrets/tv2-mysql.env
python3 -m flask --app flask_app:create_app run
```

## Docker Compose

`docker-compose.yml` chỉ khởi động server + nạp schema/seed. `provision_accounts.py` **không**
tự chạy từ `docker-entrypoint-initdb.d` (file SQL tĩnh không thay thế được biến môi trường).
Sau khi container lên, chạy bước 3–5 ở trên với `MYSQL_PORT=3306`.

## Xoay mật khẩu (rotation)

```bash
python3 db/provision_accounts.py --host 127.0.0.1 --port 3306 \
    --database lan_viet_garden --out /run/secrets/tv2-mysql.env --rotate
```

`--rotate` là tường minh: mặc định script từ chối khi tài khoản hoặc file secret đã tồn tại.
Nếu cấp quyền thất bại giữa chừng, secret đã được ghi trước DDL nên có thể phục hồi bằng chính
lệnh `--rotate` (không mất credential).

## Thứ tự khởi tạo

`01_schema.sql` -> `02_seed.sql` -> `provision_accounts.py` -> `verify_privileges.py` -> Flask.
