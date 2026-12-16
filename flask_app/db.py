"""Lớp truy cập dữ liệu (DAL) dùng chung cho MySQL 8.4 với truy vấn tham số hóa 100%."""
from __future__ import annotations

import re
from contextlib import contextmanager
from typing import Any, Iterator, Sequence

import pymysql
from flask import current_app, g


def _default_connector(app_config: dict[str, Any]):
    """Kết nối MySQL thật, qua DUY NHẤT một đường cấu hình đã kiểm tra (CR-27/DB-01).

    - Credential lấy từ db_config (env hoặc secret file, env thắng file) và được kiểm tra
      trước khi mở kết nối: thiếu, rỗng, yếu, placeholder, hoặc là tài khoản quản trị -> từ chối.
    - Lỗi trả về đã khử bí mật; không có fallback mật khẩu mặc định.
    """
    from flask_app.security.db_config import (
        DatabaseConfigError,
        assert_distinct_credentials,
        assert_not_admin_account,
        mysql_credentials,
    )
    from flask_app.security.db_tls import tls_kwargs_from_app_config

    try:
        user, password = mysql_credentials("app", source=_connector_source(app_config))
        assert_not_admin_account(user)
        assert_distinct_credentials(source=_connector_source(app_config))
        tls = tls_kwargs_from_app_config(app_config)  # DB-10 (TV1): TLS + xác minh máy chủ
    except DatabaseConfigError as exc:
        # Khử bí mật: thông điệp của DatabaseConfigError không chứa giá trị credential.
        raise RuntimeError(f"Cấu hình MySQL không hợp lệ cho ứng dụng: {exc}") from None
    return pymysql.connect(
        host=app_config["MYSQL_HOST"],
        port=app_config["MYSQL_PORT"],
        user=user,
        password=password,
        database=app_config["MYSQL_DATABASE"],
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
        local_infile=False,  # DB-04: vô hiệu hóa LOCAL INFILE ở client kết nối
        connect_timeout=app_config.get("MYSQL_CONNECT_TIMEOUT", 5),
        read_timeout=app_config.get("MYSQL_READ_TIMEOUT", 10),
        write_timeout=app_config.get("MYSQL_WRITE_TIMEOUT", 10),
        **tls,
    )


def _connector_source(app_config: dict[str, Any]) -> dict[str, str]:
    """Gộp nguồn cấu hình theo thứ tự ưu tiên rõ ràng: env/secret-file < app config tường minh.

    Test được phép override tường minh qua app_config (MYSQL_USER/MYSQL_PASSWORD), nhưng
    không thể vượt qua phần kiểm tra: giá trị yếu/placeholder/admin vẫn bị từ chối.
    """
    from flask_app.security.db_config import _source

    merged = dict(_source())
    user = app_config.get("MYSQL_USER")
    password = app_config.get("MYSQL_PASSWORD")
    if user:
        merged["MYSQL_APP_USER"] = user
    if password:
        merged["MYSQL_APP_PASSWORD"] = password
    return merged


def get_db():
    """Lấy kết nối MySQL gắn với request hiện tại."""
    if "db_conn" not in g:
        connector = current_app.config.get("DB_CONNECTOR") or _default_connector
        g.db_conn = connector(current_app.config)
    return g.db_conn


def close_db(_exc: BaseException | None = None) -> None:
    """Đóng kết nối khi kết thúc request."""
    conn = g.pop("db_conn", None)
    if conn is not None:
        conn.close()


_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")


def quote_ident(name: str) -> str:
    """Quote an toàn định danh MySQL (database/bảng) sau khi kiểm tra whitelist ký tự."""
    if not isinstance(name, str) or not _IDENTIFIER_RE.match(name):
        raise ValueError("Định danh MySQL không hợp lệ")
    return f"`{name}`"


def escape_like(term: str) -> str:
    """Escape ký tự đại diện LIKE (\\, %, _) trước khi gắn vào mẫu %term%."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def query_all(sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
    """Thực thi câu SELECT trả về danh sách bản ghi với tham số tách riêng."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(sql, tuple(params))
        return list(cur.fetchall())


def query_one(sql: str, params: Sequence[Any] = ()) -> dict[str, Any] | None:
    """Thực thi câu SELECT trả về một bản ghi (hoặc None) với tham số tách riêng."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(sql, tuple(params))
        return cur.fetchone()


def execute(sql: str, params: Sequence[Any] = ()) -> tuple[int, int]:
    """Thực thi câu INSERT/UPDATE/DELETE có tham số hóa, trả về (rowcount, lastrowid)."""
    conn = get_db()
    with conn.cursor() as cur:
        rowcount = cur.execute(sql, tuple(params))
        lastrowid = int(getattr(cur, "lastrowid", 0) or 0)
        return int(rowcount), lastrowid


@contextmanager
def transaction() -> Iterator[Any]:
    """Ngữ cảnh giao dịch nguyên tử: commit khi thành công, rollback khi có ngoại lệ."""
    conn = get_db()
    prev_autocommit = getattr(conn, "autocommit_mode", True)
    if hasattr(conn, "autocommit"):
        conn.autocommit(False)
    try:
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        if hasattr(conn, "autocommit"):
            conn.autocommit(prev_autocommit)
