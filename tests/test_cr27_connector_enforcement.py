"""CR-27: DB-01 phải được áp dụng trên ĐƯỜNG KẾT NỐI THẬT của Flask, không chỉ helper rời."""
from __future__ import annotations

import pytest

from flask_app import create_app
from flask_app.security.db_config import DatabaseConfigError, assert_not_admin_account

STRONG_A = "Aa1#" + "x" * 24
STRONG_B = "Bb2$" + "y" * 24
# Giá trị demo đã từng bị commit, ghép lúc chạy để file nguồn không chứa credential thật (DB01-01).
DISCLOSED = "DemoApp!" + "ChangeMe" + "2026"
BASE = {"MYSQL_HOST": "127.0.0.1", "MYSQL_PORT": 3306, "MYSQL_DATABASE": "lan_viet_garden"}


class _ConnectSpy:
    def __init__(self):
        self.calls = []

    def __call__(self, **kwargs):
        self.calls.append(kwargs)
        raise AssertionError("pymysql.connect không được gọi khi credential không hợp lệ")


@pytest.fixture()
def spy(monkeypatch):
    import flask_app.db as db_mod

    s = _ConnectSpy()
    monkeypatch.setattr(db_mod.pymysql, "connect", s)
    for key in ("MYSQL_APP_USER", "MYSQL_APP_PASSWORD", "MYSQL_MIGRATOR_PASSWORD",
                "MYSQL_READONLY_PASSWORD", "TV2_MYSQL_SECRET_FILE", "MYSQL_ADMIN_USER",
                "MYSQL_ADMIN_PASSWORD"):
        monkeypatch.delenv(key, raising=False)
    return s


@pytest.mark.parametrize(
    "creds",
    [
        {"MYSQL_USER": "lanviet_app", "MYSQL_PASSWORD": ""},
        {"MYSQL_USER": "lanviet_app", "MYSQL_PASSWORD": "short"},
        {"MYSQL_USER": "lanviet_app", "MYSQL_PASSWORD": DISCLOSED},
        {"MYSQL_USER": "lanviet_app", "MYSQL_PASSWORD": "replace-with-32-byte-random-hex"},
        {"MYSQL_USER": "root", "MYSQL_PASSWORD": STRONG_A},
        {"MYSQL_USER": "mysql.sys", "MYSQL_PASSWORD": STRONG_A},
        {"MYSQL_USER": "", "MYSQL_PASSWORD": STRONG_A},
    ],
)
def test_cr27_invalid_credentials_never_reach_pymysql(spy, creds):
    from flask_app.db import _default_connector

    with pytest.raises(RuntimeError):
        _default_connector({**BASE, **creds})
    assert spy.calls == []


def test_cr27_secret_file_supported_and_env_wins(spy, monkeypatch, tmp_path):
    from flask_app.db import _default_connector
    from flask_app.security.db_config import load_secret_file

    secret = tmp_path / "mysql.env"
    secret.write_text(f"MYSQL_APP_USER=lanviet_app\nMYSQL_APP_PASSWORD='{STRONG_A}'\n")
    secret.chmod(0o600)
    monkeypatch.setenv("TV2_MYSQL_SECRET_FILE", str(secret))
    assert load_secret_file(secret)["MYSQL_APP_PASSWORD"] == STRONG_A
    # Env thắng file với cùng tên biến; ở đây chỉ file được nạp -> đi tới bước kết nối.
    with pytest.raises(AssertionError):  # spy chặn ở pymysql.connect
        _default_connector(dict(BASE))
    assert spy.calls and spy.calls[0]["password"] == STRONG_A


def test_cr27_duplicate_passwords_rejected(spy, monkeypatch):
    from flask_app.db import _default_connector

    monkeypatch.setenv("MYSQL_MIGRATOR_PASSWORD", STRONG_A)
    monkeypatch.setenv("MYSQL_READONLY_PASSWORD", STRONG_A)
    with pytest.raises(RuntimeError):
        _default_connector({**BASE, "MYSQL_USER": "lanviet_app", "MYSQL_PASSWORD": STRONG_A})
    assert spy.calls == []


def test_cr27_app_starts_and_serves_offline_without_mysql_credentials(spy, test_db_path):
    """Import/khởi tạo app không bắt buộc credential; request công khai chạy với DB_CONNECTOR test."""
    from tests.conftest import _SQLiteMySQLAdapter

    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret-key-for-tv3-suite",
            "DB_CONNECTOR": lambda _cfg: _SQLiteMySQLAdapter(test_db_path),
            "MYSQL_PASSWORD": "",
        }
    )
    assert app.test_client().get("/san-pham").status_code == 200
    assert spy.calls == []


@pytest.mark.parametrize("name", ["root", "ROOT@localhost", "mysql.session", "debian-sys-maint"])
def test_cr27_admin_identity_rejected(name):
    with pytest.raises(DatabaseConfigError):
        assert_not_admin_account(name)


def test_cr27_previously_disclosed_password_rejected_by_actual_policy(monkeypatch):
    """Mật khẩu từng bị commit (doc DB-01) bị chặn bởi chính policy đang dùng, không chỉ test tĩnh."""
    from flask_app.security.db_config import validate_password

    with pytest.raises(DatabaseConfigError):
        validate_password(DISCLOSED, "app")
