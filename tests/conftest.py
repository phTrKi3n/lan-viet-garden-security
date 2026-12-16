"""Fixture kiểm thử dùng chung cho Flask + DAL (adapter SQLite ngoại tuyến và kiểm thử MySQL 8.4 trực tiếp)."""
from __future__ import annotations

import os
import re
import sqlite3
from pathlib import Path
from typing import Any

import pymysql
import pytest
from pymysql.err import IntegrityError as PyMySQLIntegrityError
from werkzeug.security import generate_password_hash

from flask_app import create_app
from flask_app.security.db_tls import tls_connect_kwargs

REPO_ROOT = Path(__file__).resolve().parent.parent

_PLACEHOLDER_RE = re.compile(r"%s")
_FOR_UPDATE_RE = re.compile(r"\s+FOR\s+UPDATE\b", re.IGNORECASE)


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
        # SQLite không hỗ trợ SELECT ... FOR UPDATE: chỉ bỏ khóa ở ADAPTER TEST,
        # production code vẫn giữ nguyên FOR UPDATE cho MySQL (xem E.5).
        adapted = _FOR_UPDATE_RE.sub("", adapted)
        adapted = _PLACEHOLDER_RE.sub("?", adapted)
        try:
            self._cur = self._conn.execute(adapted, params)
        except sqlite3.IntegrityError as exc:
            # Quy đổi lỗi SQLite sang mã lỗi MySQL để production code chỉ cần bắt
            # pymysql.err.IntegrityError theo mã (1062 = ER_DUP_ENTRY, 1452 = FK).
            message = str(exc)
            upper = message.upper()
            code = 1062 if "UNIQUE" in upper else (1452 if "FOREIGN KEY" in upper else 1)
            raise PyMySQLIntegrityError(code, message) from exc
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
        CREATE TABLE contact_messages (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT NOT NULL,
          email TEXT NOT NULL,
          message TEXT NOT NULL,
          created_at INTEGER NOT NULL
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
    """Đăng nhập thật qua form: GET lấy CSRF token, POST kèm token + cookie của cùng browser."""
    page = client.get("/dang-nhap")
    assert page.status_code == 200, "trang đăng nhập phải render được để lấy CSRF token"
    return client.post(
        "/dang-nhap",
        data={"email": email, "password": password, "csrf_token": extract_csrf(page)},
        follow_redirects=False,
    )


def extract_csrf(response) -> str:
    """Parse hidden csrf_token từ HTML form (không tắt CSRF trong test)."""
    html = response.get_data(as_text=True)
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match, "không tìm thấy csrf_token trong form"
    return match.group(1)


def mysql_is_reachable() -> bool:
    """Kiểm tra target MySQL live có sẵn sàng cho test hay không.

    Yêu cầu ĐỒNG THỜI: opt-in tường minh ``TV2_ALLOW_MYSQL_LIVE=1`` và đầy đủ cấu hình kết nối
    (MYSQL_HOST, MYSQL_PORT, MYSQL_DATABASE, MYSQL_APP_USER, MYSQL_APP_PASSWORD).
    Marker ``mysql_live`` một mình KHÔNG mở kết nối (xem pytest.ini). Thiếu bất kỳ mục nào -> fail closed.
    """
    settings = live_mysql_settings()
    if settings is None:
        return False
    try:
        conn = pymysql.connect(
            host=settings["host"],
            port=settings["port"],
            user=settings["user"],
            password=settings["password"],
            database=settings["database"],
            charset="utf8mb4",
            cursorclass=pymysql.cursors.DictCursor,
            autocommit=True,
            local_infile=False,
            connect_timeout=2,
            **tls_connect_kwargs(),  # DB-10 (TV1): MySQL demo bắt buộc TLS
        )
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT DATABASE() AS db, CURRENT_USER() AS account")
                info = cur.fetchone()
        finally:
            conn.close()
    except Exception:
        return False
    # Xác minh đúng server/database/port và tài khoản hiệu lực thay vì tin cấu hình.
    # @@port là cổng server lắng nghe (3306 trong container), không phải cổng ánh xạ ra ngoài;
    # cổng đích được kiểm chứng bằng chính kết nối TCP tới settings["port"] ở trên.
    account = str(info["account"])
    return info["db"] == settings["database"] and account.split("@", 1)[0] == settings["user"]


LIVE_MYSQL_REQUIRED_ENV = ("MYSQL_HOST", "MYSQL_PORT", "MYSQL_DATABASE", "MYSQL_APP_USER", "MYSQL_APP_PASSWORD")


def live_mysql_settings() -> dict[str, Any] | None:
    """Trả cấu hình live đã validate hoặc None (fail closed). Không bao giờ chứa giá trị mặc định."""
    if os.environ.get("TV2_ALLOW_MYSQL_LIVE") != "1":
        return None
    if any(not os.environ.get(name) for name in LIVE_MYSQL_REQUIRED_ENV):
        return None
    try:
        port = int(os.environ["MYSQL_PORT"])
    except ValueError:
        return None
    return {
        "host": os.environ["MYSQL_HOST"],
        "port": port,
        "database": os.environ["MYSQL_DATABASE"],
        "user": os.environ["MYSQL_APP_USER"],
        "password": os.environ["MYSQL_APP_PASSWORD"],
    }


def require_live_mysql() -> dict[str, Any]:
    """Skip có lý do rõ ràng nếu chưa opt-in/cấu hình, raise nếu opt-in nhưng target không tới được."""
    settings = live_mysql_settings()
    if settings is None:
        pytest.skip("Chưa opt-in TV2_ALLOW_MYSQL_LIVE=1 hoặc thiếu MYSQL_* (không tự kết nối MySQL)")
    if not mysql_is_reachable():
        pytest.fail(
            "TV2_ALLOW_MYSQL_LIVE=1 nhưng không kết nối/không xác minh được target MySQL "
            f"{settings['host']}:{settings['port']}/{settings['database']} với tài khoản {settings['user']}"
        )
    return settings


def require_admin_mysql() -> dict[str, Any]:
    """Cấu hình tài khoản QUẢN TRỊ riêng cho phép thử quyền; không dùng cho request Flask thường."""
    require_live_mysql()
    user = os.environ.get("MYSQL_ADMIN_USER")
    password = os.environ.get("MYSQL_ADMIN_PASSWORD")
    if not user or not password:
        pytest.skip("Thiếu MYSQL_ADMIN_USER/MYSQL_ADMIN_PASSWORD cho phép thử quyền quản trị")
    return {"user": user, "password": password}


def require_live_destructive() -> dict[str, Any]:
    """Phép thử tạo/xóa tài khoản test cần thêm xác nhận target dùng một lần."""
    admin = require_admin_mysql()
    if os.environ.get("TV2_ALLOW_MYSQL_DESTRUCTIVE") != "1" or os.environ.get("TV2_MYSQL_TARGET_CONFIRMED") != "1":
        pytest.skip("Thiếu TV2_ALLOW_MYSQL_DESTRUCTIVE=1 + TV2_MYSQL_TARGET_CONFIRMED=1 cho target dùng một lần")
    return admin


# Đánh dấu tài nguyên của riêng lần chạy này; DB dùng một lần vẫn có thể chứa dữ liệu nhóm khác.
def _run_mark() -> str | None:
    """Đọc tại thời điểm dùng (không cache lúc import) để test có thể đặt/biến đổi marker."""
    return os.environ.get("TV2_RUN_MARK")


def _admin_connect(settings: dict[str, Any], admin: dict[str, Any]) -> Any:
    from flask_app.db import quote_ident

    return pymysql.connect(
        host=settings["host"], port=settings["port"], user=admin["user"], password=admin["password"],
        autocommit=True, local_infile=False, cursorclass=pymysql.cursors.DictCursor,
        **tls_connect_kwargs(),  # DB-10 (TV1)
    )


def verify_disposable_ownership(settings: dict[str, Any], admin: dict[str, Any]) -> None:
    """CR-30: xác minh target THẬT (không chỉ biến môi trường) trước mọi thao tác ghi.

    - Cổng không được trùng MySQL chia sẻ mặc định 3306.
    - Instance phải mang ownership marker gắn với instance và lần chạy test này
      (port + tài khoản dự án tồn tại KHÔNG đủ để chứng minh quyền sở hữu).
    - Tài khoản ứng dụng phải tồn tại và là tài khoản của dự án trên chính server đó.
    - Tài khoản quản trị không được trùng tài khoản ứng dụng.
    """
    from flask_app.db import quote_ident

    if settings["port"] == 3306:
        pytest.fail("CR-30: từ chối cổng MySQL chia sẻ mặc định 3306 cho test ghi dữ liệu")
    if admin["user"] == settings["user"]:
        pytest.fail("CR-30: tài khoản quản trị trùng tài khoản ứng dụng")
    marker = _run_mark() or os.environ.get("TV2_DISPOSABLE_MARKER")
    if not marker:
        pytest.fail("CR-30: thiếu ownership marker (TV2_RUN_MARK/TV2_DISPOSABLE_MARKER) cho instance dùng một lần")
    conn = _admin_connect(settings, admin)
    try:
        with conn.cursor() as cur:
            # @@port là cổng server nghe bên trong (container: 3306) - chỉ ghi nhận, không so với cổng host.
            cur.execute("SELECT @@port AS port, VERSION() AS version")
            info = cur.fetchone()
            assert info["version"], "không đọc được phiên bản server"
            # Marker do lần chạy này cài đặt trên instance; thiếu bảng hoặc khác marker => không sở hữu.
            try:
                cur.execute("SELECT marker FROM mysql.tv2_disposable_ownership")
                markers = {row["marker"] for row in cur.fetchall()}
            except pymysql.MySQLError:
                markers = set()
            if markers != {marker}:
                pytest.fail(
                    "CR-30: instance không mang ownership marker của lần chạy này; "
                    "từ chối reset trên môi trường không xác minh được là dùng một lần"
                )
            cur.execute(
                "SELECT SCHEMA_NAME FROM INFORMATION_SCHEMA.SCHEMATA WHERE SCHEMA_NAME = %s",
                (settings["database"],),
            )
            assert cur.fetchone() is not None, "database đích không tồn tại trên target"
            cur.execute("SELECT User FROM mysql.user WHERE User = %s AND Host = '%%'", (settings["user"],))
            assert cur.fetchone() is not None, "tài khoản ứng dụng không tồn tại trên target"
            cur.execute("SELECT COUNT(*) AS n FROM mysql.user WHERE User LIKE 'lanviet\\_%%'")
            assert cur.fetchone()["n"] >= 1, "không thấy tài khoản dự án nào"
    finally:
        conn.close()


@pytest.fixture()
def disposable_live():
    """Reset trạng thái biến đổi của target demo dùng một lần trước/sau mỗi live test.

    Chỉ chạy khi target đã được xác nhận dùng một lần (TV2_MYSQL_TARGET_CONFIRMED=1) và
    có credential quản trị; xác minh ownership thật rồi mới reset bộ đếm khóa của users.

    Các test GHI dữ liệu (dùng fixture này): WA04-LIVE-01..04, WB02-13, DB07 live,
    CR-29 live. Test chỉ đọc không dùng fixture này.
    """
    from flask_app.db import quote_ident

    settings = require_live_mysql()
    admin = require_admin_mysql()
    if os.environ.get("TV2_MYSQL_TARGET_CONFIRMED") != "1":
        pytest.skip("Thiếu TV2_MYSQL_TARGET_CONFIRMED=1 cho target dùng một lần")
    verify_disposable_ownership(settings, admin)
    db = quote_ident(settings["database"])

    def _reset():
        conn = _admin_connect(settings, admin)
        try:
            with conn.cursor() as cur:
                cur.execute(f"DELETE FROM {db}.sessions")
                cur.execute(f"UPDATE {db}.users SET failed_logins = 0, locked_until = NULL")
                run_mark = _run_mark()
                if run_mark:
                    cur.execute(f"DELETE FROM {db}.audit_log WHERE user_agent = %s", (run_mark,))
        finally:
            conn.close()

    _reset()
    yield settings
    _reset()


def live_app():
    """App dùng ĐÚNG cấu hình live đã validate (cùng biến môi trường với mysql_is_reachable)."""
    settings = require_live_mysql()
    return create_app(
        {
            "TESTING": True,
            "MYSQL_HOST": settings["host"],
            "MYSQL_PORT": settings["port"],
            "MYSQL_DATABASE": settings["database"],
            "MYSQL_USER": settings["user"],
            "MYSQL_PASSWORD": settings["password"],
        }
    )
