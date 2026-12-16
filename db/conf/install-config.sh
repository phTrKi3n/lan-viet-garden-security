#!/bin/sh
# TV1 · DB-05 / DB-10: cài cấu hình MySQL tập trung + chứng chỉ TLS + cấu hình keyring với quyền
# đúng, rồi chuyển cho entrypoint gốc của image mysql (image vẫn hạ quyền xuống user mysql).
#
# Lý do không bind-mount thẳng: Docker Desktop (Windows) hiển thị file mount là 0777; mysqld bỏ qua
# option file world-writable và khóa riêng TLS sẽ đọc được bởi mọi user trong container.
set -eu

SRC_CONF=/lanviet/conf
SRC_TLS=/lanviet/tls

for f in "$SRC_CONF/lanviet-mysqld.cnf" "$SRC_CONF/mysqld.my" "$SRC_CONF/component_keyring_file.cnf"; do
  [ -f "$f" ] || { echo "[tv1] Thiếu $f" >&2; exit 1; }
done
for f in ca.pem server-cert.pem server-key.pem; do
  if [ ! -f "$SRC_TLS/$f" ]; then
    echo "[tv1] Thiếu $SRC_TLS/$f. Chạy: python scripts/tv1/gen_mysql_tls.py" >&2
    exit 1
  fi
done

# DB-05: option file chỉ root ghi được -> mysqld chấp nhận và không user nào sửa được lúc chạy.
install -m 0444 -o root -g root "$SRC_CONF/lanviet-mysqld.cnf" /etc/mysql/conf.d/lanviet-mysqld.cnf

# DB-10 (lưu trữ): manifest nạp component_keyring_file + cấu hình đường dẫn keyring.
install -m 0444 -o root -g root "$SRC_CONF/mysqld.my" /usr/sbin/mysqld.my
install -m 0444 -o root -g root "$SRC_CONF/component_keyring_file.cnf" \
  /usr/lib64/mysql/plugin/component_keyring_file.cnf
# Volume keyring riêng: chỉ user mysql đọc/ghi. File keyring rỗng (chưa có khóa nào) do lần chạy
# trước tạo dưới quyền root thì bỏ đi để mysqld tự tạo lại dưới user mysql.
KEYRING=/var/lib/mysql-keyring/component_keyring_file
if [ -f "$KEYRING" ] && [ ! -s "$KEYRING" ]; then rm -f "$KEYRING"; fi
chown -R mysql:mysql /var/lib/mysql-keyring
# chmod bằng chính chủ sở hữu: khi compose chỉ giữ CHOWN/DAC_OVERRIDE/SETUID/SETGID (DB-06 của TV5),
# root không có CAP_FOWNER nên không đổi quyền được thư mục thuộc mysql.
gosu mysql chmod 0750 /var/lib/mysql-keyring

# DB-10 (đường truyền): chứng chỉ công khai 0444, khóa riêng 0400 thuộc user mysql.
install -d -m 0750 -o root -g mysql /etc/mysql/tls
install -m 0444 -o root -g root "$SRC_TLS/ca.pem" /etc/mysql/tls/ca.pem
install -m 0444 -o root -g root "$SRC_TLS/server-cert.pem" /etc/mysql/tls/server-cert.pem
# Đặt mode khi file còn thuộc root rồi mới chown (GNU install -o chown TRƯỚC chmod -> thiếu CAP_FOWNER sẽ lỗi).
install -m 0400 -o root -g root "$SRC_TLS/server-key.pem" /etc/mysql/tls/server-key.pem
chown mysql:mysql /etc/mysql/tls/server-key.pem

# Hạ quyền xuống mysql NGAY TẠI ĐÂY: entrypoint gốc chạy `mysqld --verbose --help` bằng root trước khi
# tự hạ quyền, lần chạy đó nạp component keyring và tạo file khóa thuộc root -> mysqld (user mysql)
# không đọc được. Chạy toàn bộ entrypoint dưới mysql để file khóa luôn thuộc mysql.
exec gosu mysql docker-entrypoint.sh "$@"
