"""DB-08: chỉ gọi từ bootstrap trên MySQL demo cô lập, trước khi mở web."""
import os
from contextlib import ExitStack, closing

import pymysql

from db.verify_privileges import HOST, connect
from flask_app.security.db_config import mysql_credentials


def verify():
    if HOST != "127.0.0.1" or os.environ.get("TV5_DISPOSABLE") != "1":
        raise RuntimeError("Chỉ chạy trên container demo tạm thời của bootstrap.")
    app = mysql_credentials("app")
    if app[0] != "lanviet_app":
        raise RuntimeError("Sai tài khoản ứng dụng.")
    with closing(connect(*mysql_credentials("admin"))) as admin, admin.cursor() as cur:
        cur.execute("SELECT VERSION() AS version, @@global.max_execution_time AS ms, "
                    "max_user_connections AS connections FROM mysql.user "
                    "WHERE User='lanviet_app' AND Host='%'")
        row = cur.fetchone()
        if not row or not row["version"].startswith("8.4.") or (row["ms"], row["connections"]) != (2000, 10):
            raise RuntimeError("Sai phiên bản hoặc cấu hình DB-08.")
        print("DB-08", row)
        cur.execute("ALTER USER 'lanviet_app'@'%' WITH MAX_USER_CONNECTIONS 2")
        try:
            with ExitStack() as stack:
                first = stack.enter_context(closing(connect(*app)))
                stack.enter_context(closing(connect(*app)))
                try:
                    with closing(connect(*app)):
                        raise RuntimeError("Kết nối thứ ba phải bị từ chối.")
                except pymysql.MySQLError as exc:
                    if exc.args[0] not in (1203, 1226):
                        raise
                    print("DB-08 connection 3 rejected", exc.args[0])
                with first.cursor() as probe:
                    probe.execute("SELECT @@session.max_execution_time AS ms")
                    if probe.fetchone()["ms"] != 2000:
                        raise RuntimeError("Phiên ứng dụng không kế thừa ngưỡng 2000 ms.")
                    probe.execute("SET SESSION max_execution_time=20")
                    try:
                        probe.execute("SELECT 1 FROM products WHERE SLEEP(0.2)=0 LIMIT 1")
                    except pymysql.MySQLError as exc:
                        if exc.args[0] != 3024:
                            raise
                        print("DB-08 query timeout", exc.args[0])
                    else:
                        raise RuntimeError("Truy vấn đọc vượt 20 ms chưa bị ngắt.")
        finally:
            cur.execute("ALTER USER 'lanviet_app'@'%' WITH MAX_USER_CONNECTIONS 10")


if __name__ == "__main__":
    verify()
