"""Lớp truy cập dữ liệu (DAL) dùng chung cho MySQL 8.4 với truy vấn tham số hóa 100%."""
from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Iterator, Sequence

import pymysql
from flask import current_app, g


def _default_connector(app_config: dict[str, Any]):
    return pymysql.connect(
        host=app_config["MYSQL_HOST"],
        port=app_config["MYSQL_PORT"],
        user=app_config["MYSQL_USER"],
        password=app_config["MYSQL_PASSWORD"],
        database=app_config["MYSQL_DATABASE"],
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
        local_infile=False,  # DB-04: vô hiệu hóa LOCAL INFILE ở client kết nối
        connect_timeout=app_config.get("MYSQL_CONNECT_TIMEOUT", 5),
        read_timeout=app_config.get("MYSQL_READ_TIMEOUT", 10),
        write_timeout=app_config.get("MYSQL_WRITE_TIMEOUT", 10),
    )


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
