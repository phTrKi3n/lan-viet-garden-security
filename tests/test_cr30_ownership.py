"""CR-30: target live phải được xác minh ownership thật trước mọi thao tác ghi.

Các test này dùng mock/spy, KHÔNG kết nối MySQL: chứng minh không có câu lệnh ghi nào
được thực thi khi kiểm tra an toàn thất bại.
"""
from __future__ import annotations

import pytest

import tests.conftest as conftest


class _ForbiddenConnect:
    def __init__(self):
        self.calls = 0

    def __call__(self, **_kwargs):
        self.calls += 1
        raise AssertionError("Không được mở kết nối khi safety check thất bại")


@pytest.fixture()
def no_connect(monkeypatch):
    spy = _ForbiddenConnect()
    monkeypatch.setattr(conftest.pymysql, "connect", spy)
    return spy


@pytest.fixture()
def live_env(monkeypatch):
    monkeypatch.setenv("TV2_ALLOW_MYSQL_LIVE", "1")
    monkeypatch.setenv("MYSQL_HOST", "127.0.0.1")
    monkeypatch.setenv("MYSQL_PORT", "13310")
    monkeypatch.setenv("MYSQL_DATABASE", "lan_viet_garden")
    monkeypatch.setenv("MYSQL_APP_USER", "lanviet_app")
    monkeypatch.setenv("MYSQL_APP_PASSWORD", "Tv2Live-" + "x" * 24)
    monkeypatch.setenv("MYSQL_ADMIN_USER", "root")
    monkeypatch.setenv("MYSQL_ADMIN_PASSWORD", "Tv2Admin-" + "y" * 24)
    monkeypatch.setenv("TV2_MYSQL_TARGET_CONFIRMED", "1")


def test_cr30_default_pytest_never_connects(no_connect, monkeypatch):
    monkeypatch.delenv("TV2_ALLOW_MYSQL_LIVE", raising=False)
    assert conftest.live_mysql_settings() is None
    with pytest.raises(pytest.skip.Exception):
        conftest.require_live_mysql()
    assert no_connect.calls == 0


def test_cr30_marker_alone_does_not_enable_live(no_connect, monkeypatch):
    """Opt-in tường minh là bắt buộc; marker mysql_live một mình không mở kết nối."""
    monkeypatch.delenv("TV2_ALLOW_MYSQL_LIVE", raising=False)
    for name in ("MYSQL_HOST", "MYSQL_PORT", "MYSQL_DATABASE", "MYSQL_APP_USER", "MYSQL_APP_PASSWORD"):
        monkeypatch.setenv(name, "x")
    assert conftest.live_mysql_settings() is None
    assert no_connect.calls == 0


def test_cr30_missing_settings_fail_closed(no_connect, live_env, monkeypatch):
    monkeypatch.delenv("MYSQL_APP_PASSWORD")
    assert conftest.live_mysql_settings() is None
    with pytest.raises(pytest.skip.Exception):
        conftest.require_live_mysql()
    assert no_connect.calls == 0


def test_cr30_shared_port_3306_rejected_before_mutation(no_connect, live_env, monkeypatch):
    monkeypatch.setenv("MYSQL_PORT", "3306")
    settings = conftest.live_mysql_settings()
    admin = {"user": "root", "password": "Tv2Admin-" + "y" * 24}
    with pytest.raises(pytest.fail.Exception):
        conftest.verify_disposable_ownership(settings, admin)
    assert no_connect.calls == 0


def test_cr30_admin_equal_app_account_rejected(no_connect, live_env):
    settings = conftest.live_mysql_settings()
    admin = {"user": settings["user"], "password": "Tv2Admin-" + "y" * 24}
    with pytest.raises(pytest.fail.Exception):
        conftest.verify_disposable_ownership(settings, admin)
    assert no_connect.calls == 0


def test_cr30_destructive_requires_separate_authorization(no_connect, live_env, monkeypatch):
    monkeypatch.delenv("TV2_ALLOW_MYSQL_DESTRUCTIVE", raising=False)
    monkeypatch.setattr(conftest, "require_live_mysql", lambda: conftest.live_mysql_settings())
    with pytest.raises(pytest.skip.Exception):
        conftest.require_live_destructive()
    assert no_connect.calls == 0


def test_cr30_target_confirmation_required(no_connect, live_env, monkeypatch):
    monkeypatch.delenv("TV2_MYSQL_TARGET_CONFIRMED", raising=False)
    monkeypatch.setattr(conftest, "require_live_mysql", lambda: conftest.live_mysql_settings())
    with pytest.raises(pytest.skip.Exception):
        conftest.require_live_destructive()
    assert no_connect.calls == 0


class _RecordingCursor:
    def __init__(self, executed):
        self._executed = executed

    def execute(self, sql, args=None):
        self._executed.append(sql)
        if "information_schema" in sql.lower() or "mysql.user" in sql.lower():
            return 0
        raise AssertionError(f"Không được chạy khi chưa xác minh ownership: {sql}")

    def fetchone(self):
        return {"port": 3306, "version": "fake", "n": 1, "User": "lanviet_app"}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _RecordingConn:
    def __init__(self, executed):
        self._executed = executed

    def cursor(self):
        return _RecordingCursor(self._executed)

    def close(self):
        pass


def test_cr30_fixture_mutations_never_run_without_ownership(live_env, monkeypatch):
    """Port 3306 bị chặn trước khi có bất kỳ câu lệnh GHI nào (chỉ kết nối read-only để phát hiện)."""
    monkeypatch.setenv("MYSQL_PORT", "3306")
    executed: list[str] = []
    monkeypatch.setattr(conftest.pymysql, "connect", lambda **_kw: _RecordingConn(executed))
    generator = conftest.disposable_live.__wrapped__()
    with pytest.raises(pytest.fail.Exception):
        next(generator)
    assert not any(sql.strip().upper().startswith(("DELETE", "UPDATE", "INSERT")) for sql in executed)
