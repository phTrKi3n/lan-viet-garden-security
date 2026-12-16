"""Kiểm chứng trực tiếp ma trận phân quyền tối thiểu trên MySQL 8.4 (DB-03)."""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

import pymysql
from dotenv import load_dotenv

ACCOUNT_RE = re.compile(r"^[a-zA-Z0-9_]{1,32}$")

load_dotenv()

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from flask_app.security.db_config import (  # noqa: E402
    DatabaseConfigError,
    assert_distinct_credentials,
    mysql_credentials,
)
from flask_app.security.db_tls import tls_connect_kwargs  # noqa: E402  (DB-10/TV1)

HOST = os.environ.get("MYSQL_HOST", "127.0.0.1")
PORT = int(os.environ.get("MYSQL_PORT", "3306"))
DATABASE = os.environ.get("MYSQL_DATABASE", "lan_viet_garden")

FORBIDDEN_PRIVS = (
    "ALL PRIVILEGES",
    "SUPER",
    "GRANT OPTION",
    "CREATE USER",
    "FILE",
    "DROP",
    "ALTER",
    "CREATE ",
    "SHUTDOWN",
    "PROCESS",
)


def connect(user: str, password: str) -> pymysql.Connection:
    return pymysql.connect(
        host=HOST,
        port=PORT,
        user=user,
        password=password,
        database=DATABASE,
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
        local_infile=False,
        **tls_connect_kwargs(),  # DB-10 (TV1): máy chủ bắt buộc TLS
    )


def verify_live_privileges() -> list[str]:
    """Chạy kiểm chứng SHOW GRANTS và phép thử CRUD được phép / bị từ chối trên MySQL 8.4."""
    report: list[str] = []
    # DB-01: không có mật khẩu mặc định; chỉ đọc credential khi thực sự kết nối live
    # (import module không được ném lỗi cấu hình).
    ADMIN_USER, ADMIN_PASSWORD = mysql_credentials("admin")
    APP_USER, APP_PASSWORD = mysql_credentials("app")
    READONLY_USER, READONLY_PASSWORD = mysql_credentials("readonly")
    assert_distinct_credentials()

    with connect(ADMIN_USER, ADMIN_PASSWORD) as root_conn:
        with root_conn.cursor() as cur:
            cur.execute("SELECT VERSION() AS ver, @@local_infile AS local_infile")
            info = cur.fetchone()
            report.append(f"MySQL version={info['ver']} local_infile={info['local_infile']}")

            for account in (APP_USER, READONLY_USER, os.environ.get("MYSQL_MIGRATOR_USER", "lanviet_migrator")):
                if not ACCOUNT_RE.match(account):
                    raise ValueError(f"Invalid MySQL account name: {account}")
                cur.execute(f"SHOW GRANTS FOR '{account}'@'%'")
                grants = [list(row.values())[0] for row in cur.fetchall()]
                report.append(f"GRANTS[{account}]: " + " | ".join(grants))
                if account == APP_USER:
                    joined = "\n".join(grants).upper()
                    for forbidden in FORBIDDEN_PRIVS:
                        assert forbidden not in joined, f"Forbidden privilege {forbidden} found on {account}"

    # Phép kiểm thực tế dưới tài khoản ứng dụng lanviet_app
    with connect(APP_USER, APP_PASSWORD) as app_conn:
        with app_conn.cursor() as cur:
            # 1. Thao tác được phép: đọc products và orders
            cur.execute("SELECT COUNT(*) AS n FROM products")
            prod_count = cur.fetchone()["n"]
            assert prod_count >= 8, f"Expected >= 8 products, got {prod_count}"
            report.append(f"ALLOWED SELECT products: count={prod_count}")

            cur.execute("SELECT id, user_id FROM orders WHERE user_id = %s", (1,))
            orders_u1 = cur.fetchall()
            assert len(orders_u1) >= 1
            report.append(f"ALLOWED SELECT orders(user_id=1): rows={len(orders_u1)}")

            # Thao tác được phép theo cột: UPDATE(stock) trên products (giữ nguyên số lượng) & INSERT audit_log
            cur.execute("UPDATE products SET stock = stock WHERE id = %s", (1,))
            report.append("ALLOWED UPDATE products.stock (column-level no-op)")

            cur.execute(
                "INSERT INTO audit_log (event, user_id, ip, user_agent, details, created_at) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                ("privilege_verify", None, "127.0.0.1", "verify_privileges.py", '{"ok": true}', 1775999999000),
            )
            report.append("ALLOWED INSERT audit_log (append-only)")

            # 2. Các thao tác PHẢI bị từ chối (Error 1142 / trigger 1644)
            denied_cases = [
                ("DROP TABLE products", "DROP TABLE products"),
                ("ALTER TABLE products ADD COLUMN x INT", "ALTER TABLE products"),
                ("DELETE FROM products WHERE id = 1", "DELETE FROM products"),
                ("UPDATE products SET price = 1 WHERE id = 1", "UPDATE products.price"),
                ("UPDATE users SET role = 'admin' WHERE id = 1", "UPDATE users.role"),
                ("DELETE FROM audit_log WHERE id = 1", "DELETE FROM audit_log"),
                ("UPDATE audit_log SET event = 'tamper' WHERE id = 1", "UPDATE audit_log"),
                ("CREATE USER 'rogue'@'%' IDENTIFIED BY 'Tv2RogueProbe#2026x'", "CREATE USER"),
            ]
            for sql, label in denied_cases:
                try:
                    cur.execute(sql)
                except pymysql.MySQLError as exc:
                    report.append(f"DENIED {label}: code={exc.args[0]} msg={exc.args[1]}")
                else:
                    raise AssertionError(f"Expected denial for: {label}")

    # Phép kiểm dưới tài khoản chỉ đọc lanviet_readonly
    with connect(READONLY_USER, READONLY_PASSWORD) as ro_conn:
        with ro_conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM products")
            assert cur.fetchone()["n"] >= 8
            try:
                cur.execute("SELECT * FROM users")
            except pymysql.MySQLError as exc:
                report.append(f"DENIED readonly SELECT users: code={exc.args[0]}")
            else:
                raise AssertionError("Expected readonly user to be denied SELECT on users")

    return report


if __name__ == "__main__":
    try:
        lines = verify_live_privileges()
    except Exception as exc:
        print(f"VERIFY_FAILED: {exc}", file=sys.stderr)
        sys.exit(1)
    for line in lines:
        print(line)
    print("ALL_LIVE_MYSQL_PRIVILEGE_CHECKS_PASSED")
