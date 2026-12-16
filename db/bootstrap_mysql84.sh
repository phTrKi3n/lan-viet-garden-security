#!/usr/bin/env bash
# Bootstrap MySQL 8.4 cô lập từ môi trường trống (CR-28) - một chuỗi lệnh tái lập được.
#
# Thứ tự bắt buộc:
#   1. Sinh credential quản trị tạm thời (không in ra, không qua tham số dòng lệnh).
#   2. Khởi động server MySQL 8.4 cô lập (Docker/Podman) trên cổng nội bộ chưa dùng.
#   3. Nạp schema + seed.
#   4. Cấp tài khoản dự án (provision_accounts.py) với credential sinh bằng secrets.
#   5. Kiểm chứng quyền hiệu lực (verify_privileges.py).
#   6. Nạp credential ứng dụng, chạy Flask, kiểm tra luồng đăng nhập demo.
#
# Không có mật khẩu mặc định; mọi mật khẩu sinh ngẫu nhiên và nằm trong file 0600.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN_DIR="${TV2_BOOTSTRAP_DIR:-$(mktemp -d /tmp/tv2-bootstrap.XXXXXX)}"
PORT="${TV2_BOOTSTRAP_PORT:-13307}"
DATABASE="${MYSQL_DATABASE:-lan_viet_garden}"
CONTAINER="lanviet-bootstrap-$$"
ENGINE="${TV2_BOOTSTRAP_ENGINE:-docker}"
# Dùng đúng interpreter của venv dự án (có pymysql/flask) khi được chỉ định.
PY="${PYTHON:-python3}"
mkdir -p "$RUN_DIR" && chmod 700 "$RUN_DIR"

echo "== 1. Sinh credential quản trị bootstrap (không in ra) =="
"$PY" -c 'import secrets; print(secrets.token_urlsafe(32))' > "$RUN_DIR/root.pw"
chmod 600 "$RUN_DIR/root.pw"

cleanup() { "$ENGINE" rm -f "$CONTAINER" >/dev/null 2>&1 || true; }
trap cleanup EXIT

echo "== 2. Khởi động MySQL 8.4 cô lập (127.0.0.1:$PORT) =="
# Mật khẩu root KHÔNG bao giờ đi qua argv/`docker inspect`: file 0600 được mount read-only,
# image đọc qua MYSQL_ROOT_PASSWORD_FILE (CR-28).
"$ENGINE" run -d --name "$CONTAINER" \
  --security-opt=no-new-privileges --cap-drop=ALL \
  --cap-add=CHOWN --cap-add=DAC_OVERRIDE --cap-add=SETUID --cap-add=SETGID \
  -e MYSQL_ROOT_PASSWORD_FILE=/run/secrets/mysql-root.pw \
  -v "$RUN_DIR/root.pw:/run/secrets/mysql-root.pw:ro" \
  -p "127.0.0.1:$PORT:3306" mysql:8.4 --user=mysql --local-infile=0 --max-execution-time=2000 >/dev/null
# mysqladmin ping trả thành công cả khi server đang init (root bị từ chối): chờ truy vấn thật,
# dùng option-file 0600 trong container để mật khẩu không xuất hiện trên argv.
printf '[client]\nuser=root\npassword=%s\n' "$(cat "$RUN_DIR/root.pw")" > "$RUN_DIR/client.cnf"
chmod 600 "$RUN_DIR/client.cnf"
"$ENGINE" cp "$RUN_DIR/client.cnf" "$CONTAINER:/tmp/client.cnf"
"$ENGINE" exec "$CONTAINER" chmod 600 /tmp/client.cnf
for _ in $(seq 1 120); do
  "$ENGINE" exec "$CONTAINER" mysql --defaults-extra-file=/tmp/client.cnf -e "SELECT 1" >/dev/null 2>&1 && break
  sleep 1
done

echo "== 3. Nạp schema + seed =="
# Mật khẩu chỉ nằm trong option file 0600 đưa vào container, không qua argv của mysql client.
"$ENGINE" cp "$REPO_ROOT/db/init/01_schema.sql" "$CONTAINER:/tmp/01.sql"
"$ENGINE" cp "$REPO_ROOT/db/init/02_seed.sql" "$CONTAINER:/tmp/02.sql"
"$ENGINE" exec "$CONTAINER" sh -c "mysql --defaults-extra-file=/tmp/client.cnf < /tmp/01.sql"
"$ENGINE" exec "$CONTAINER" sh -c "mysql --defaults-extra-file=/tmp/client.cnf < /tmp/02.sql"

echo "== 4. Cấp tài khoản dự án =="
MYSQL_ADMIN_USER=root MYSQL_ADMIN_PASSWORD="$(cat "$RUN_DIR/root.pw")" \
  "$PY" "$REPO_ROOT/db/provision_accounts.py" \
  --host 127.0.0.1 --port "$PORT" --database "$DATABASE" --out "$RUN_DIR/mysql.env"

echo "== 5. Kiểm chứng quyền hiệu lực =="
set -a; . "$RUN_DIR/mysql.env"; set +a
MYSQL_HOST=127.0.0.1 MYSQL_PORT="$PORT" MYSQL_DATABASE="$DATABASE" \
  MYSQL_ADMIN_USER=root MYSQL_ADMIN_PASSWORD="$(cat "$RUN_DIR/root.pw")" \
  "$PY" "$REPO_ROOT/db/verify_privileges.py"

# TV5: kiểm tra trên container tạm trước khi ứng dụng mở kết nối.
"$ENGINE" exec "$CONTAINER" sh -ec '
  grep -E "^(Name|Uid|Gid|CapEff|NoNewPrivs):" /proc/1/status
  test "$(awk "/^Uid:/{print \$3}" /proc/1/status)" = "$(id -u mysql)"
  grep -Eq "^CapEff:[[:space:]]+0+$" /proc/1/status
  grep -Eq "^NoNewPrivs:[[:space:]]+1$" /proc/1/status
'
TV5_DISPOSABLE=1 MYSQL_HOST=127.0.0.1 MYSQL_PORT="$PORT" MYSQL_DATABASE="$DATABASE" \
  MYSQL_ADMIN_USER=root MYSQL_ADMIN_PASSWORD="$(cat "$RUN_DIR/root.pw")" \
  PYTHONPATH="$REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}" "$PY" -m db.verify_tv5

echo "== 6. Nạp credential ứng dụng và khởi động Flask =="
# Credential quản trị KHÔNG đi vào môi trường runtime Flask.
export TV2_MYSQL_SECRET_FILE="$RUN_DIR/mysql.env"
export FLASK_SECRET_KEY="$("$PY" -c 'import secrets; print(secrets.token_hex(32))')"
export MYSQL_HOST=127.0.0.1 MYSQL_PORT="$PORT" MYSQL_DATABASE="$DATABASE"
"$PY" -m flask --app flask_app:create_app run --host 127.0.0.1 --port 5000 &
FLASK_PID=$!
sleep 2
# 7. Kiểm tra luồng đăng nhập demo: form render + đăng nhập sai bị từ chối chung chung.
curl -fsS -c "$RUN_DIR/cookies" http://127.0.0.1:5000/dang-nhap > "$RUN_DIR/login.html"
TOKEN="$(grep -o 'name="csrf_token" value="[^"]*"' "$RUN_DIR/login.html" | sed 's/.*value="//;s/"$//')"
CODE="$(curl -s -o /dev/null -w '%{http_code}' -b "$RUN_DIR/cookies" \
  --data-urlencode "email=an.nguyen@demo.local" --data-urlencode "password=sai-mat-khau" \
  --data-urlencode "csrf_token=$TOKEN" http://127.0.0.1:5000/dang-nhap)"
kill "$FLASK_PID" 2>/dev/null || true
test "$CODE" = "401" || { echo "Luồng đăng nhập demo thất bại: HTTP $CODE"; exit 1; }

echo "BOOTSTRAP_OK run_dir=$RUN_DIR"
