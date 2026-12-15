"""Fixture kiểm thử dùng chung cho Flask + DAL (adapter SQLite ngoại tuyến và kiểm thử MySQL 8.4 trực tiếp)."""
from __future__ import annotations

import os
import re
import sqlite3
from pathlib import Path
from typing import Any

import pymysql
import pytest
from werkzeug.security import generate_password_hash

from flask_app import create_app

REPO_ROOT = Path(__file__).resolve().parent.parent

_PLACEHOLDER_RE = re.compile(r"%s")


class _SQLiteDictCursor:
    """Adapter giả lập PyMySQL DictCursor trên SQLite để chạy test offline mà không sửa SQL MySQL."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._cur: sqlite3.Cursor | None = None
        self.lastrowid = 0

    def __enter__(self) -> "_SQLiteDictCursor":
        return self

    def __exit__(self, *_args: object) -> None:
        if self._cur is not None:
            self._cur.close()

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        adapted = sql.replace("ESCAPE '\\\\'", "ESCAPE '\\'")
        adapted = _PLACEHOLDER_RE.sub("?", adapted)
        self._cur = self._conn.execute(adapted, params)
        self.lastrowid = self._cur.lastrowid or 0
        return self._cur.rowcount

    def fetchall(self) -> list[dict[str, Any]]:
        assert self._cur is not None
        return [dict(row) for row in self._cur.fetchall()]

    def fetchone(self) -> dict[str, Any] | None:
        assert self._cur is not None
        row = self._cur.fetchone()
        return dict(row) if row is not None else None


class _SQLiteMySQLAdapter:
    """Adapter kết nối tương thích giao diện PyMySQL Connection cho kiểm thử Flask."""

    def __init__(self, db_path: Path) -> None:
        self._conn = sqlite3.connect(db_path, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self.autocommit_mode = True

    def autocommit(self, enabled: bool) -> None:
        self.autocommit_mode = enabled
        if not enabled:
            self._conn.execute("BEGIN")

    def cursor(self) -> _SQLiteDictCursor:
        return _SQLiteDictCursor(self._conn)

    def commit(self) -> None:
        if not self.autocommit_mode:
            self._conn.execute("COMMIT")

    def rollback(self) -> None:
        if not self.autocommit_mode:
            self._conn.execute("ROLLBACK")

    def close(self) -> None:
        self._conn.close()


def _init_sqlite_test_db(db_path: Path) -> None:
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        PRAGMA foreign_keys = ON;
        CREATE TABLE users (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          email TEXT NOT NULL UNIQUE,
          full_name TEXT NOT NULL,
          password_hash TEXT NOT NULL,
          role TEXT NOT NULL DEFAULT 'customer',
          failed_logins INTEGER NOT NULL DEFAULT 0,
          locked_until INTEGER,
          created_at INTEGER NOT NULL
        );
        CREATE TABLE sessions (
          id_hash TEXT PRIMARY KEY,
          user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
          csrf_token TEXT NOT NULL,
          captcha_answer TEXT,
          created_at INTEGER NOT NULL,
          last_seen INTEGER NOT NULL
        );
        CREATE TABLE products (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          slug TEXT NOT NULL UNIQUE,
          name TEXT NOT NULL,
          species TEXT NOT NULL,
          description TEXT NOT NULL,
          care TEXT NOT NULL,
          price INTEGER NOT NULL CHECK (price > 0),
          stock INTEGER NOT NULL CHECK (stock >= 0),
          color TEXT NOT NULL,
          accent TEXT NOT NULL,
          featured INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE orders (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL REFERENCES users(id),
          total INTEGER NOT NULL CHECK (total > 0),
          status TEXT NOT NULL DEFAULT 'pending',
          phone TEXT NOT NULL,
          address TEXT NOT NULL,
          note TEXT NOT NULL DEFAULT '',
          created_at INTEGER NOT NULL
        );
        CREATE TABLE order_items (
          order_id INTEGER NOT NULL REFERENCES orders(id),
          product_id INTEGER NOT NULL REFERENCES products(id),
          quantity INTEGER NOT NULL CHECK (quantity BETWEEN 1 AND 20),
          unit_price INTEGER NOT NULL CHECK (unit_price > 0),
          PRIMARY KEY (order_id, product_id)
        );
        CREATE TABLE audit_log (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          event TEXT NOT NULL,
          user_id INTEGER,
          ip TEXT,
          user_agent TEXT,
          details TEXT,
          created_at INTEGER NOT NULL
        );
        """
    )

    products = [
        (1, "ho-diep-trang-ngoc", "Hồ điệp Trắng Ngọc", "Hồ điệp", "Chậu hồ điệp 3 cành hoa trắng tinh khôi.", "Tưới 1 lần/tuần.", 1250000, 12, "#f7f3f8", "#e8c547", 1),
        (2, "ho-diep-tim-hoang-gia", "Hồ điệp Tím Hoàng Gia", "Hồ điệp", "Sắc tím đậm sang trọng.", "Giữ nhiệt độ 20–28°C.", 1450000, 8, "#8e3c9e", "#f2d16b", 1),
        (3, "dendro-hong-phan", "Dendro Hồng Phấn", "Dendrobium", "Chùm hoa hồng phấn dễ chăm.", "Ưa sáng.", 420000, 25, "#e48fb4", "#fff1a8", 1),
        (4, "cattleya-do-ruou", "Cattleya Đỏ Rượu", "Cattleya", "Hoa to, hương thơm nhẹ.", "Để khô ráo giữa các lần tưới.", 890000, 6, "#9b1d3a", "#f4c430", 1),
        (5, "lan-100-phan-tram", "Lan 100% Tự Nhiên_VIP", "Vanda", "Mẫu chứa ký tự % và _ để kiểm thử ESCAPE LIKE.", "Phun ẩm mỗi ngày.", 760000, 10, "#5a6fd6", "#ffffff", 0),
    ]
    conn.executemany(
        "INSERT INTO products (id, slug, name, species, description, care, price, stock, color, accent, featured) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        products,
    )

    hash_an = generate_password_hash("LanViet@An2026!", method="pbkdf2:sha256")
    hash_binh = generate_password_hash("LanViet@Binh2026!", method="pbkdf2:sha256")
    conn.executemany(
        "INSERT INTO users (id, email, full_name, password_hash, role, failed_logins, locked_until, created_at) "
        "VALUES (?, ?, ?, ?, 'customer', 0, NULL, 1775865600000)",
        [
            (1, "an.nguyen@demo.local", "Nguyễn Văn An", hash_an),
            (2, "binh.tran@demo.local", "Trần Thị Bình", hash_binh),
            (3, "xss.tester@demo.local", "<script>alert('stored-name')</script>", hash_an),
        ],
    )

    conn.executemany(
        "INSERT INTO orders (id, user_id, total, status, phone, address, note, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (1, 1, 1670000, "pending", "0901234567", "12 Nguyễn Trãi, Quận 1", "Giao buổi sáng", 1775870000000),
            (2, 1, 890000, "done", "0901234567", "12 Nguyễn Trãi, Quận 1", "Gói quà", 1775950000000),
            (3, 2, 1450000, "shipping", "0912345678", "88 Trần Phú, Đà Lạt", "Đơn bí mật của Bình", 1775990000000),
            (4, 3, 1250000, "pending", "0988888888", "Số 1 <img src=x onerror=alert(1)>", "<script>alert('stored-note')</script>", 1775995000000),
        ],
    )

    conn.executemany(
        "INSERT INTO order_items (order_id, product_id, quantity, unit_price) VALUES (?, ?, ?, ?)",
        [
            (1, 1, 1, 1250000),
            (1, 3, 1, 420000),
            (2, 4, 1, 890000),
            (3, 2, 1, 1450000),
            (4, 1, 1, 1250000),
        ],
    )
    conn.commit()
    conn.close()


@pytest.fixture()
def test_db_path(tmp_path: Path) -> Path:
    db_file = tmp_path / "test_shop.db"
    _init_sqlite_test_db(db_file)
    return db_file


@pytest.fixture()
def app(test_db_path: Path):
    def _connector(_cfg):
        return _SQLiteMySQLAdapter(test_db_path)

    flask_app = create_app(
        {
            "TESTING": True,
            "DEBUG": False,
            "SECRET_KEY": "test-secret-key-for-tv3-suite",
            "DB_CONNECTOR": _connector,
        }
    )
    return flask_app


@pytest.fixture()
def client(app):
    return app.test_client()


def login_as(client, email: str, password: str):
    return client.post(
        "/dang-nhap",
        data={"email": email, "password": password},
        follow_redirects=False,
    )


def mysql_is_reachable() -> bool:
    try:
        conn = pymysql.connect(
            host=os.environ.get("MYSQL_HOST", "127.0.0.1"),
            port=int(os.environ.get("MYSQL_PORT", "3306")),
            user="root",
            password=os.environ.get("MYSQL_ROOT_PASSWORD", "DemoRoot!ChangeMe2026"),
            database=os.environ.get("MYSQL_DATABASE", "lan_viet_garden"),
            connect_timeout=2,
            local_infile=False,
        )
        conn.close()
        return True
    except Exception:
        return False
