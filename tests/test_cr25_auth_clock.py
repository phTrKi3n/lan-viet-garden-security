"""CR-25: mốc thời gian khóa tài khoản phải có thẩm quyền SAU khi giữ khóa row user."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager

from flask_app import create_app
from tests.conftest import extract_csrf, login_as

LOGIN_EMAIL = "an.nguyen@demo.local"
LOGIN_PASSWORD = "LanViet@An2026!"


class _ScriptedClock:
    """Đồng hồ trả lần lượt các mốc đã định; lần gọi sau cùng lặp lại giá trị cuối."""

    def __init__(self, values):
        self._values = list(values)
        self.calls = 0

    def __call__(self):
        self.calls += 1
        if len(self._values) > 1:
            return self._values.pop(0)
        return self._values[0]


def _app(test_db_path, clock):
    # Cùng adapter SQLite mà tests/conftest.py dùng cho offline test.
    from tests.conftest import _SQLiteMySQLAdapter

    return create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret-key-for-tv3-suite",
            "SESSION_CLOCK": clock,
            "DB_CONNECTOR": lambda _cfg: _SQLiteMySQLAdapter(str(test_db_path)),
        }
    )


def _csrf(client) -> str:
    return extract_csrf(client.get("/dang-nhap"))


def _failed_logins(test_db_path) -> tuple[int, int | None]:
    with sqlite3.connect(test_db_path) as conn:
        row = conn.execute("SELECT failed_logins, locked_until FROM users WHERE id = 1").fetchone()
    return int(row[0]), (int(row[1]) if row[1] is not None else None)


def test_cr25_lockout_time_sampled_after_row_lock(test_db_path, monkeypatch):
    """Thời điểm hiện tại phải được đọc SAU khi đã giữ khóa row user.

    Spy ghi nhận thời điểm đọc đồng hồ so với câu SELECT ... FOR UPDATE thực tế:
    nếu now được lấy trước khóa, cờ chưa bật và test thất bại ngay.
    """
    import flask_app.security.auth as auth_mod

    state = {"locked": False}
    real_transaction = auth_mod.transaction

    class _CursorProxy:
        def __init__(self, inner):
            self._inner = inner

        def __enter__(self):
            self._inner.__enter__()
            return self

        def __exit__(self, *exc):
            return self._inner.__exit__(*exc)

        def execute(self, sql, args=None):
            result = self._inner.execute(sql, args) if args is not None else self._inner.execute(sql)
            if "FOR UPDATE" in sql and "users" in sql:
                state["locked"] = True
            return result

        def __getattr__(self, name):
            return getattr(self._inner, name)

    class _ConnProxy:
        def __init__(self, inner):
            self._inner = inner

        def cursor(self):
            return _CursorProxy(self._inner.cursor())

        def __getattr__(self, name):
            return getattr(self._inner, name)

    @contextmanager
    def _spy_transaction():
        with real_transaction() as conn:
            yield _ConnProxy(conn)

    real_now = auth_mod._now_ms

    def _now_spy():
        assert state["locked"], "thời gian được đọc TRƯỚC khi giữ khóa row user"
        return real_now()

    monkeypatch.setattr(auth_mod, "transaction", _spy_transaction)
    monkeypatch.setattr(auth_mod, "_now_ms", _now_spy)

    with sqlite3.connect(test_db_path) as conn:
        conn.execute("UPDATE users SET failed_logins = 5, locked_until = 1000 WHERE id = 1")
    app = _app(test_db_path, _ScriptedClock([5000]))
    client = app.test_client()
    resp = login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    # Khóa cũ đã hết hạn theo mốc hiện tại: đăng nhập đúng được chấp nhận, bộ đếm reset.
    assert resp.status_code == 302
    assert _failed_logins(test_db_path) == (0, None)


def test_cr25_lockout_starts_at_threshold_reached(test_db_path):
    """Khi chạm ngưỡng, locked_until = now(sau khóa) + 15 phút, không dùng mốc cũ trước khóa."""
    with sqlite3.connect(test_db_path) as conn:
        conn.execute("UPDATE users SET failed_logins = 4, locked_until = NULL WHERE id = 1")
    now_ms = 1_700_000_000_000
    clock = _ScriptedClock([now_ms])
    app = _app(test_db_path, clock)
    client = app.test_client()
    token = _csrf(client)
    resp = client.post(
        "/dang-nhap",
        data={"email": LOGIN_EMAIL, "password": "Sai#MatKhau000", "csrf_token": token},
    )
    assert resp.status_code == 401
    failed, locked_until = _failed_logins(test_db_path)
    assert failed == 5
    assert locked_until == now_ms + 15 * 60 * 1000


def test_cr25_locked_account_rejects_correct_password(test_db_path):
    """Khóa còn hiệu lực: mật khẩu đúng vẫn bị từ chối 401 chung, trạng thái khóa giữ nguyên."""
    future = 9_999_999_999_999
    with sqlite3.connect(test_db_path) as conn:
        conn.execute("UPDATE users SET failed_logins = 5, locked_until = ? WHERE id = 1", (future,))
    app = _app(test_db_path, _ScriptedClock([1_700_000_000_000]))
    client = app.test_client()
    response = login_as(client, LOGIN_EMAIL, LOGIN_PASSWORD)
    assert response.status_code == 401
    assert _failed_logins(test_db_path) == (5, future)
