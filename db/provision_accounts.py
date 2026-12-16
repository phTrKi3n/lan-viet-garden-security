#!/usr/bin/env python3
"""Provisioning tài khoản MySQL của dự án với mật khẩu sinh ngẫu nhiên an toàn (DB-01, CR-26).

- Tạo tài khoản mới (migrator, app, readonly) hoặc đổi mật khẩu tường minh bằng --rotate.
- Mặc định KHÔNG sửa tài khoản đã tồn tại: kiểm tra target server trước mọi thay đổi và từ chối.
- Mật khẩu sinh bằng secrets; không có mật khẩu mặc định, không tạo tài khoản không mật khẩu.
- Ghi file secret cục bộ 0600 (ghi nguyên tử, không theo symlink).
- Credential quản trị đọc từ env/file, KHÔNG nhận qua tham số dòng lệnh.

Ví dụ:
    MYSQL_ADMIN_PASSWORD=... python3 db/provision_accounts.py \\
        --host 127.0.0.1 --port 13306 --database lan_viet_garden --out /tmp/tv2-mysql.env
"""
from __future__ import annotations

import argparse
import os
import secrets
import string
import sys
from pathlib import Path

import pymysql

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from flask_app.security.db_config import (  # noqa: E402
    ACCOUNT_ENV,
    DatabaseConfigError,
    load_secret_file,
    validate_password,
)

# Chỉ ký tự an toàn khi nạp file secret bằng shell/SQL (không có &, !, $, `, ", ', khoảng trắng).
_SPECIALS = "-_.~"
_ALPHABET = string.ascii_letters + string.digits + _SPECIALS

# DB-10 (TV1): mọi kết nối quản trị đi qua TLS có xác minh CA + tên máy chủ.
from flask_app.security.db_tls import tls_connect_kwargs  # noqa: E402  (DB-10/TV1)


class ProvisioningError(RuntimeError):
    """Lỗi provisioning đã khử bí mật (không chứa mật khẩu)."""


def generate_password(length: int = 32) -> str:
    """Mật khẩu ngẫu nhiên mật mã học, đảm bảo có đủ 4 nhóm ký tự."""
    while True:
        value = "".join(secrets.choice(_ALPHABET) for _ in range(length - 4))
        value += secrets.choice(string.ascii_lowercase)
        value += secrets.choice(string.ascii_uppercase)
        value += secrets.choice(string.digits)
        value += secrets.choice(_SPECIALS)
        if validate_password(value, "app"):
            return value


def quote_identifier(name: str) -> str:
    """Kiểm tra và quote an toàn định danh CSDL (không nội suy chuỗi thô)."""
    from flask_app.db import quote_ident

    try:
        return quote_ident(name)
    except ValueError:
        raise ProvisioningError(f"Định danh CSDL không hợp lệ: {name!r}") from None


def _write_secret_file(path: Path, values: dict[str, str]) -> None:
    """Ghi file secret nguyên tử: tạo file tạm 0600 rồi rename, không theo symlink."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ProvisioningError(f"File secret {path} là symlink; từ chối ghi.")
    tmp = path.with_name(f".{path.name}.tmp-{secrets.token_hex(8)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            for key, value in values.items():
                # Trích dẫn đơn: an toàn để `source` trong shell và vẫn giữ nguyên giá trị.
                fh.write(f"{key}='{value}'\n")
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    path.chmod(0o600)


def _account_exists(cur, user: str, host: str = "%") -> bool:
    cur.execute("SELECT 1 FROM mysql.user WHERE User = %s AND Host = %s", (user, host))
    return cur.fetchone() is not None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default=os.environ.get("MYSQL_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("MYSQL_PORT", "3306")))
    parser.add_argument("--database", default=os.environ.get("MYSQL_DATABASE", "lan_viet_garden"))
    parser.add_argument("--out", default=os.environ.get("TV2_MYSQL_SECRET_FILE", "/tmp/tv2-mysql.env"))
    parser.add_argument(
        "--rotate",
        action="store_true",
        help="Đổi mật khẩu tường minh cho tài khoản dự án đã tồn tại (chỉ tài khoản của dự án).",
    )
    parser.add_argument(
        "--accounts",
        default="migrator,app,readonly",
        help="Danh sách tài khoản cần cấp: migrator,app,readonly,admin.",
    )
    args = parser.parse_args(argv)

    out_path = Path(args.out)
    if out_path.exists() and not args.rotate:
        print(f"File secret đã tồn tại: {out_path}. Dùng --rotate để đổi mật khẩu.", file=sys.stderr)
        return 2

    admin_user = os.environ.get("MYSQL_ADMIN_USER")
    admin_password = os.environ.get("MYSQL_ADMIN_PASSWORD")
    if not admin_user or not admin_password:
        print("Thiếu MYSQL_ADMIN_USER/MYSQL_ADMIN_PASSWORD trong môi trường.", file=sys.stderr)
        return 2

    accounts = [a.strip() for a in args.accounts.split(",") if a.strip()]
    for account in accounts:
        if account not in ACCOUNT_ENV:
            print(f"Tài khoản không hợp lệ: {account}", file=sys.stderr)
            return 2
    try:
        quote_identifier(args.database)  # chỉ kiểm tra; quote lại tại nơi dựng câu lệnh
    except ProvisioningError as exc:
        print(f"THAM SỐ KHÔNG HỢP LỆ: {exc}", file=sys.stderr)
        return 2

    conn = pymysql.connect(
        host=args.host,
        port=args.port,
        user=admin_user,
        password=admin_password,
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
        local_infile=False,
        **tls_connect_kwargs(),  # DB-10 (TV1): máy chủ bắt buộc TLS
    )
    try:
        with conn.cursor() as cur:
            # 1. Kiểm tra target trước mọi thay đổi: chỉ tài khoản của dự án được phép chạm.
            existing = {}
            for account in accounts:
                user = f"lanviet_{account}"
                existing[account] = _account_exists(cur, user)
            if not args.rotate:
                clashes = [f"lanviet_{a}" for a, present in existing.items() if present]
                if clashes:
                    print(
                        "Tài khoản đã tồn tại: " + ", ".join(clashes) + ". Dùng --rotate để đổi mật khẩu.",
                        file=sys.stderr,
                    )
                    return 2

            # 2. Sinh mật khẩu và ghi file PENDING (0600) TRƯỚC thay đổi DDL không thể rollback.
            #    File chính thức chỉ được chuyển sang sau khi mọi tài khoản cấp quyền xong,
            #    để credential cũ không bị mất khi provisioning dở dang (CR-26).
            pending_path = out_path.with_name(f".{out_path.name}.pending-{secrets.token_hex(8)}")
            # CR-26: khi --rotate, giữ nguyên credential của tài khoản KHÔNG thuộc phạm vi
            # rotation trong file secret (chỉ tài khoản được cấp lại mới có mật khẩu mới).
            values: dict[str, str] = {}
            if args.rotate and out_path.exists():
                values.update(load_secret_file(out_path))
            for account in accounts:
                user_key, password_key = ACCOUNT_ENV[account]
                values[user_key] = f"lanviet_{account}"
                values[password_key] = generate_password()
            _write_secret_file(pending_path, values)

            # 3. Thay đổi tài khoản. Lỗi giữa chừng để lại state có thể phục hồi bằng --rotate.
            for account in accounts:
                user = values[ACCOUNT_ENV[account][0]]
                password = values[ACCOUNT_ENV[account][1]]
                try:
                    if existing[account]:
                        # Host '%' phải escape thành '%%' khi có placeholder tham số khác.
                        cur.execute(f"ALTER USER '{user}'@'%%' IDENTIFIED BY %(pw)s", {"pw": password})
                    else:
                        cur.execute(f"CREATE USER '{user}'@'%%' IDENTIFIED BY %(pw)s", {"pw": password})
                    if account == "app":
                        cur.execute("ALTER USER 'lanviet_app'@'%' WITH MAX_USER_CONNECTIONS 10")
                    _grant_account(cur, account, args.database, user)
                except pymysql.err.MySQLError as exc:
                    # Khử bí mật: chỉ số lỗi + định danh tài khoản, không có mật khẩu.
                    raise ProvisioningError(
                        f"Cấp quyền thất bại cho {user} (lỗi {exc.args[0]}). "
                        f"Credential mới đang ở file tạm {pending_path.name}; "
                        f"chạy lại với --rotate để phục hồi (không mất credential cũ)."
                    ) from None
        # 4. Chỉ chuyển file secret chính thức khi TẤT CẢ tài khoản đã cấp xong.
        os.replace(pending_path, out_path)
        out_path.chmod(0o600)
    finally:
        conn.close()

    print(f"Đã cấp {len(accounts)} tài khoản và ghi secret vào {out_path} (quyền 600). Không in mật khẩu.")
    return 0


def _grant_account(cur, account: str, database: str, user: str) -> None:
    """Cấp quyền theo ma trận TV3; thu hồi trước để kết quả tất định khi --rotate."""
    db = quote_identifier(database)
    cur.execute(f"REVOKE ALL PRIVILEGES, GRANT OPTION FROM '{user}'@'%'")
    if account == "migrator":
        cur.execute(
            f"GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, DROP, REFERENCES "
            f"ON {db}.* TO '{user}'@'%'"
        )
    elif account == "app":
        for stmt in _APP_GRANTS(database, user):
            cur.execute(stmt)
    elif account == "readonly":
        cur.execute(f"GRANT SELECT ON {db}.products TO '{user}'@'%'")
    elif account == "admin":
        cur.execute(f"GRANT ALL PRIVILEGES ON {db}.* TO '{user}'@'%' WITH GRANT OPTION")


def _APP_GRANTS(database: str, user: str) -> list[str]:
    """Ma trận quyền nghiệp vụ của lanviet_app (giữ nguyên ngữ nghĩa TV3 DB-03)."""
    database = quote_identifier(database)
    return [
        f"GRANT SELECT, UPDATE (stock) ON {database}.products TO '{user}'@'%'",
        f"GRANT SELECT, INSERT, UPDATE (password_hash, failed_logins, locked_until) "
        f"ON {database}.users TO '{user}'@'%'",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON {database}.sessions TO '{user}'@'%'",
        f"GRANT SELECT, INSERT ON {database}.orders TO '{user}'@'%'",
        f"GRANT SELECT, INSERT ON {database}.order_items TO '{user}'@'%'",
        f"GRANT INSERT ON {database}.contact_messages TO '{user}'@'%'",
        f"GRANT INSERT ON {database}.audit_log TO '{user}'@'%'",
    ]


if __name__ == "__main__":
    try:
        sys.exit(main())
    except DatabaseConfigError as exc:
        print(f"CẤU HÌNH KHÔNG HỢP LỆ: {exc}", file=sys.stderr)
        sys.exit(1)
    except ProvisioningError as exc:
        print(f"PROVISIONING THẤT BẠI: {exc}", file=sys.stderr)
        sys.exit(1)
