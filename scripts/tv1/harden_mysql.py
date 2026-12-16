#!/usr/bin/env python3
"""TV1 · DB-10: áp dụng (hoặc chỉ kiểm tra với --check) yêu cầu TLS theo tài khoản + mã hóa dữ liệu lưu trữ.

Chạy SAU ``db/provision_accounts.py`` (tài khoản dự án đã tồn tại), bằng tài khoản quản trị lấy từ
MYSQL_ADMIN_USER / MYSQL_ADMIN_PASSWORD (không nhận mật khẩu qua tham số dòng lệnh), kết nối qua TLS
có xác minh máy chủ (MYSQL_SSL_CA bắt buộc).

1. Tài khoản lanviet_migrator / lanviet_app / lanviet_readonly: ``REQUIRE SSL`` (lớp bảo vệ thứ hai, kể cả
   khi ai đó tắt require_secure_transport trên máy chủ).
2. Component keyring phải ở trạng thái Active (khóa TDE nằm trong volume riêng).
3. Schema dự án mặc định mã hóa; mọi bảng InnoDB của schema và tablespace hệ thống ``mysql``
   (chứa hash mật khẩu tài khoản) được mã hóa.

Ví dụ:
    python scripts/tv1/harden_mysql.py          # áp dụng
    python scripts/tv1/harden_mysql.py --check  # chỉ kiểm tra, mã thoát 1 nếu chưa đạt
"""
from __future__ import annotations

import argparse
import sys
from contextlib import closing

from tv1_common import DATABASE, PROJECT_ACCOUNTS, connect, quote_ident, utf8_console


def _keyring_active(cur) -> bool:
    cur.execute(
        "SELECT STATUS_VALUE FROM performance_schema.keyring_component_status WHERE STATUS_KEY = 'Component_status'"
    )
    row = cur.fetchone()
    return bool(row) and row["STATUS_VALUE"] == "Active"


def _existing_accounts(cur) -> dict[str, str]:
    cur.execute(
        "SELECT User, ssl_type FROM mysql.user WHERE Host = '%%' AND User IN (%s, %s, %s)",
        PROJECT_ACCOUNTS,
    )
    return {row["User"]: row["ssl_type"] for row in cur.fetchall()}


def _unencrypted_tables(cur, database: str) -> list[str]:
    cur.execute(
        "SELECT NAME FROM information_schema.INNODB_TABLESPACES "
        "WHERE NAME LIKE %s AND ENCRYPTION <> 'Y' ORDER BY NAME",
        (f"{database}/%",),
    )
    return [row["NAME"].split("/", 1)[1] for row in cur.fetchall()]


def _tablespace_encrypted(cur, name: str) -> bool:
    cur.execute("SELECT ENCRYPTION FROM information_schema.INNODB_TABLESPACES WHERE NAME = %s", (name,))
    row = cur.fetchone()
    return bool(row) and row["ENCRYPTION"] == "Y"


def _schema_default_encrypted(cur, database: str) -> bool:
    cur.execute("SELECT DEFAULT_ENCRYPTION FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = %s", (database,))
    row = cur.fetchone()
    return bool(row) and row["DEFAULT_ENCRYPTION"] == "YES"


def run(check_only: bool) -> list[str]:
    """Trả danh sách vấn đề còn lại (rỗng = đạt)."""
    problems: list[str] = []
    db = quote_ident(DATABASE)
    with closing(connect("admin", database=None)) as conn, conn.cursor() as cur:
        if not _keyring_active(cur):
            # Không có keyring thì mọi ALTER ... ENCRYPTION đều thất bại: dừng sớm, báo rõ.
            return ["component_keyring_file chưa Active (xem db/conf/mysqld.my, component_keyring_file.cnf)"]
        print("[OK] keyring component Active")

        accounts = _existing_accounts(cur)
        for user in PROJECT_ACCOUNTS:
            if user not in accounts:
                print(f"[--] {user}: chưa được cấp (bỏ qua)")
                continue
            if accounts[user] == "ANY":
                print(f"[OK] {user}: REQUIRE SSL")
            elif check_only:
                problems.append(f"{user} chưa REQUIRE SSL (ssl_type={accounts[user]!r})")
            else:
                # Tên tài khoản là hằng số nội bộ (PROJECT_ACCOUNTS), không lấy từ input.
                cur.execute(f"ALTER USER '{user}'@'%' REQUIRE SSL")
                print(f"[SET] {user}: REQUIRE SSL")

        if _schema_default_encrypted(cur, DATABASE):
            print(f"[OK] schema {DATABASE}: DEFAULT ENCRYPTION='Y'")
        elif check_only:
            problems.append(f"schema {DATABASE} chưa DEFAULT ENCRYPTION='Y'")
        else:
            cur.execute(f"ALTER SCHEMA {db} DEFAULT ENCRYPTION = 'Y'")
            print(f"[SET] schema {DATABASE}: DEFAULT ENCRYPTION='Y'")

        for table in _unencrypted_tables(cur, DATABASE):
            if check_only:
                problems.append(f"bảng {DATABASE}.{table} chưa mã hóa")
            else:
                cur.execute(f"ALTER TABLE {db}.{quote_ident(table)} ENCRYPTION = 'Y'")
                print(f"[SET] bảng {DATABASE}.{table}: ENCRYPTION='Y'")
        if not _unencrypted_tables(cur, DATABASE):
            print(f"[OK] mọi bảng InnoDB của {DATABASE}: ENCRYPTION='Y'")

        if _tablespace_encrypted(cur, "mysql"):
            print("[OK] tablespace hệ thống mysql: ENCRYPTION='Y'")
        elif check_only:
            problems.append("tablespace mysql (hash mật khẩu tài khoản) chưa mã hóa")
        else:
            cur.execute("ALTER TABLESPACE mysql ENCRYPTION = 'Y'")
            print("[SET] tablespace hệ thống mysql: ENCRYPTION='Y'")
    return problems


def main(argv: list[str] | None = None) -> int:
    utf8_console()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="Chỉ kiểm tra, không thay đổi")
    args = parser.parse_args(argv)
    problems = run(args.check)
    if problems:
        for item in problems:
            print(f"[FAIL] {item}")
        return 1
    print("TV1_DB10_HARDENING_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
