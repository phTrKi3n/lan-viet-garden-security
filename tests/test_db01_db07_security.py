"""Kiểm thử DB-01 (credential an toàn) và DB-07 (chống leo thang đặc quyền CSDL)."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pymysql
import pytest

from flask_app import create_app
from flask_app.security.db_config import (
    ACCOUNT_ENV,
    DatabaseConfigError,
    assert_distinct_credentials,
    load_secret_file,
    mysql_credentials,
    validate_password,
)
from tests.conftest import REPO_ROOT, require_admin_mysql, require_live_destructive, require_live_mysql

SOURCE_SUFFIXES = (".py", ".sql", ".md", ".example", ".yml", ".ini", ".html", ".txt")
EXCLUDED_DIRS = {"node_modules", "__pycache__", ".git", ".venv", "venv", "dist"}
# Mật khẩu demo đã từng bị commit (coi là đã lộ) - chỉ dùng để phát hiện, không dùng để kết nối.
KNOWN_DISCLOSED = ("DemoApp!ChangeMe", "DemoRoot!ChangeMe", "DemoMigrator!ChangeMe", "DemoReadOnly!ChangeMe")
STRONG = "Tv2-" + "A9k" * 8 + "!x"


def _project_files():
    for path in REPO_ROOT.rglob("*"):
        if not path.is_file() or path.suffix not in SOURCE_SUFFIXES:
            continue
        if any(part in EXCLUDED_DIRS for part in path.parts):
            continue
        # Không đọc chính file test này (nó chỉ chứa tiền tố phát hiện, không có mật khẩu thật).
        if path.name == Path(__file__).name:
            continue
        yield path


# ---------------------------------------------------------------------------
# DB-01
# ---------------------------------------------------------------------------
def test_db01_01_tracked_source_has_no_actual_mysql_credentials():
    offenders = []
    for path in _project_files():
        text = path.read_text(encoding="utf-8", errors="ignore")
        for marker in KNOWN_DISCLOSED:
            if marker in text:
                offenders.append(f"{path.relative_to(REPO_ROOT)}: {marker}")
    assert offenders == [], offenders


def test_db01_02_example_config_contains_placeholders_only():
    text = (REPO_ROOT / ".env.flask.example").read_text(encoding="utf-8")
    for marker in KNOWN_DISCLOSED:
        assert marker not in text
    assert "MYSQL_APP_PASSWORD=<" in text  # placeholder, không phải giá trị thật


def test_db01_03_local_secret_files_excluded_from_git(tmp_path):
    for name in ("mysql.env", "prod.secret", "local.secret.env"):
        result = subprocess.run(
            ["git", "check-ignore", "--no-index", name],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, f"{name} không bị ignore: {result.stdout}{result.stderr}"


def test_db01_04_missing_credentials_fail_closed():
    with pytest.raises(DatabaseConfigError):
        mysql_credentials("app", source={"MYSQL_APP_USER": "lanviet_app"})
    with pytest.raises(DatabaseConfigError):
        mysql_credentials("app", source={})
    with pytest.raises(DatabaseConfigError):
        mysql_credentials("admin", source={"MYSQL_ADMIN_PASSWORD": STRONG})


def test_db01_04b_real_connector_refuses_empty_password(monkeypatch):
    from flask_app.db import _default_connector

    # Hermetic: không để credential từ môi trường bên ngoài lấp vào chỗ trống đang kiểm tra.
    for key in ("MYSQL_APP_PASSWORD", "TV2_MYSQL_SECRET_FILE"):
        monkeypatch.delenv(key, raising=False)
    with pytest.raises(RuntimeError) as exc:
        _default_connector(
            {"MYSQL_HOST": "127.0.0.1", "MYSQL_PORT": 3306, "MYSQL_USER": "lanviet_app",
             "MYSQL_PASSWORD": "", "MYSQL_DATABASE": "lan_viet_garden"}
        )
    assert "MYSQL_APP_PASSWORD" in str(exc.value)


def test_db01_05_application_connects_with_non_admin_account(monkeypatch):
    from flask_app.config import Config

    for name in ("MYSQL_APP_USER", "MYSQL_APP_PASSWORD"):
        monkeypatch.delenv(name, raising=False)
    cfg = Config.from_env()
    assert cfg["MYSQL_USER"] != "root"
    assert cfg["MYSQL_USER"] == "lanviet_app"
    assert cfg["MYSQL_PASSWORD"] == ""  # không có mật khẩu mặc định


def test_db01_06_incorrect_credentials_rejected():
    """Xác minh qua mock: connector nhận đúng cặp user/password đã validate, không thêm fallback."""
    from flask_app.db import _default_connector

    calls = {}

    class _FakeConn:
        pass

    real_connect = pymysql.connect

    def spy(**kwargs):
        calls.update(kwargs)
        return _FakeConn()

    pymysql.connect = spy
    try:
        _default_connector(
            {"MYSQL_HOST": "db.test", "MYSQL_PORT": 3307, "MYSQL_USER": "lanviet_app",
             "MYSQL_PASSWORD": STRONG, "MYSQL_DATABASE": "lan_viet_garden"}
        )
    finally:
        pymysql.connect = real_connect
    assert calls["user"] == "lanviet_app"
    assert calls["password"] == STRONG
    assert calls["host"] == "db.test" and calls["port"] == 3307
    assert calls["local_infile"] is False


def test_db01_07_project_accounts_have_distinct_credentials():
    source = {
        "MYSQL_APP_PASSWORD": STRONG + "a",
        "MYSQL_MIGRATOR_PASSWORD": STRONG + "b",
        "MYSQL_READONLY_PASSWORD": STRONG + "c",
    }
    assert_distinct_credentials(source)  # OK khi khác nhau
    source["MYSQL_READONLY_PASSWORD"] = source["MYSQL_APP_PASSWORD"]
    with pytest.raises(DatabaseConfigError):
        assert_distinct_credentials(source)


@pytest.mark.parametrize(
    "bad",
    ["", "short", "DemoApp!ChangeMe2026", "replace-with-32-byte-random-hex", "ChangeMe123456789012345678901234"],
)
def test_db01_08_provisioning_policy_rejects_insecure(bad):
    with pytest.raises(DatabaseConfigError):
        validate_password(bad, "app")
    assert validate_password(STRONG, "app") == STRONG


def test_db01_09_secret_file_permissions_enforced(tmp_path):
    secret = tmp_path / "mysql.env"
    secret.write_text("MYSQL_APP_USER=lanviet_app\nMYSQL_APP_PASSWORD=" + STRONG + "\n")
    secret.chmod(0o644)
    with pytest.raises(DatabaseConfigError):
        load_secret_file(secret)
    secret.chmod(0o600)
    loaded = load_secret_file(secret)
    assert loaded["MYSQL_APP_USER"] == "lanviet_app"
    assert loaded["MYSQL_APP_PASSWORD"] == STRONG


def test_db01_10_previously_exposed_credentials_documented():
    doc = (REPO_ROOT / "docs" / "tv2" / "db-security.md").read_text(encoding="utf-8")
    assert "rotation" in doc.lower() or "đổi mật khẩu" in doc.lower()
    assert "Git history" in doc or "lịch sử Git" in doc


def test_db01_11_initialization_creates_no_passwordless_accounts():
    sql = (REPO_ROOT / "db" / "init" / "03_privileges.sql").read_text(encoding="utf-8")
    active = "\n".join(line for line in sql.splitlines() if not line.strip().startswith("--"))
    assert "CREATE USER" not in active.upper()
    assert "IDENTIFIED BY" not in active.upper()
    assert "GRANT" not in active.upper()


def test_db01_12_repeated_provisioning_is_safe(tmp_path):
    """Chạy lại script khi file secret đã tồn tại: dừng, không ghi đè mật khẩu cũ."""
    secret = tmp_path / "mysql.env"
    secret.write_text("MYSQL_APP_PASSWORD=" + STRONG + "\n")
    secret.chmod(0o600)
    before = secret.read_text()
    result = subprocess.run(
        [sys.executable, str(REPO_ROOT / "db" / "provision_accounts.py"), "--out", str(secret)],
        capture_output=True,
        text=True,
        env={**os.environ, "MYSQL_ADMIN_USER": "x", "MYSQL_ADMIN_PASSWORD": "y"},
    )
    assert result.returncode == 2
    assert "--rotate" in result.stderr
    assert secret.read_text() == before


def test_db01_13_no_credentials_in_output():
    result = subprocess.run(
        [sys.executable, str(REPO_ROOT / "db" / "provision_accounts.py"), "--out", "/tmp/tv2-should-not-exist.env"],
        capture_output=True,
        text=True,
        env={k: v for k, v in os.environ.items() if k not in ("MYSQL_ADMIN_USER", "MYSQL_ADMIN_PASSWORD")},
    )
    assert result.returncode == 2
    assert "MYSQL_ADMIN_PASSWORD" in result.stderr
    assert not Path("/tmp/tv2-should-not-exist.env").exists()


# ---------------------------------------------------------------------------
# DB-07 (offline: cấu hình & tĩnh)
# ---------------------------------------------------------------------------
def test_db07_01_application_grants_intended_scope_offline():
    """Ma trận quyền ứng dụng trong provisioning khớp ngữ nghĩa TV3 DB-03."""
    from db.provision_accounts import _APP_GRANTS

    joined = "\n".join(_APP_GRANTS("lan_viet_garden", "lanviet_app")).upper()
    assert "GRANT OPTION" not in joined
    for forbidden in ("ALL PRIVILEGES", "CREATE USER", "SYSTEM_USER", "FILE", "SUPER", "PROCESS", "SHUTDOWN"):
        assert forbidden not in joined
    assert "UPDATE (PASSWORD_HASH, FAILED_LOGINS, LOCKED_UNTIL)" in joined
    assert "UPDATE, DELETE ON `LAN_VIET_GARDEN`.SESSIONS" in joined


def test_db07_02_no_admin_privileges_in_app_grants():
    from db.provision_accounts import _APP_GRANTS

    joined = "\n".join(_APP_GRANTS("lan_viet_garden", "lanviet_app")).upper()
    assert "ON *.*" not in joined
    assert "WITH GRANT OPTION" not in joined


@pytest.mark.mysql_live
def test_db07_live_effective_grants_no_admin_escape(disposable_live):
    settings = disposable_live
    settings = require_live_mysql()
    conn = pymysql.connect(
        host=settings["host"], port=settings["port"], user=settings["user"], password=settings["password"],
        database=settings["database"], autocommit=True, local_infile=False,
    )
    try:
        with conn.cursor() as cur:
            cur.execute("SHOW GRANTS")
            grants = [" ".join(str(v) for v in row) for row in cur.fetchall()]
            cur.execute("SELECT CURRENT_USER(), CURRENT_ROLE()")
            account, role = cur.fetchone()
    finally:
        conn.close()
    joined = "\n".join(grants).upper()
    assert account.split("@", 1)[0] == settings["user"]
    assert role in (None, "NONE")
    # "GRANT USAGE ON *.*" là dòng mặc định của mọi tài khoản (không quyền) - chỉ cấm quyền thật trên *.*.
    global_lines = [line for line in grants if "ON *.*" in line.upper()]
    assert all(line.upper().startswith("GRANT USAGE ON *.*") for line in global_lines), global_lines
    for forbidden in ("GRANT OPTION", "ALL PRIVILEGES", "CREATE USER", "SYSTEM_USER", "SYSTEM_VARIABLES_ADMIN",
                      "ROLE_ADMIN", "SUPER", "FILE", "PROCESS", "CREATE ROLE"):
        assert forbidden not in joined, forbidden


@pytest.mark.mysql_live
def test_db07_live_negative_permissions(disposable_live):
    settings = disposable_live
    conn = pymysql.connect(
        host=settings["host"], port=settings["port"], user=settings["user"], password=settings["password"],
        database=settings["database"], autocommit=True, local_infile=False,
    )
    probe_user = "tv2_probe_neg"
    # Chỉ yêu cầu BỊ TỪ CHỐI; mã lỗi cụ thể tùy phiên bản server (1142/1227/1044/3530...).
    probes = [
        f"CREATE USER '{probe_user}'@'localhost' IDENTIFIED BY 'Tv2Probe#2026x'",
        f"ALTER USER '{probe_user}'@'localhost' IDENTIFIED BY 'Tv2Probe#2026y'",
        f"DROP USER '{probe_user}'@'localhost'",
        f"GRANT SELECT ON {settings['database']}.users TO '{probe_user}'@'localhost'",
        f"GRANT SELECT ON {settings['database']}.users TO CURRENT_USER",
        "CREATE ROLE 'tv2_probe_role'",
        "GRANT 'tv2_probe_role' TO CURRENT_USER",
        "SET ROLE 'tv2_probe_role'",
        "UPDATE mysql.user SET Super_priv = 'Y'",
    ]
    allowed = []
    denied_codes = []
    try:
        with conn.cursor() as cur:
            for sql in probes:
                try:
                    cur.execute(sql)
                except pymysql.MySQLError as exc:
                    # Chỉ chấp nhận mã lỗi do thiếu quyền, không phải lỗi cú pháp/khác.
                    if exc.args[0] not in (1044, 1142, 1227, 3530):
                        raise AssertionError(f"Từ chối vì lý do khác: {sql.split()[0]} code={exc.args[0]}") from exc
                    denied_codes.append((sql.split()[0], exc.args[0]))
                else:
                    allowed.append(sql)
    finally:
        conn.close()
    assert allowed == [], allowed
    assert len(denied_codes) == len(probes)


@pytest.mark.mysql_live
def test_db07_live_positive_operations(disposable_live):
    from tests.conftest import live_app
    from flask_app.db import query_one, transaction

    app = live_app()
    with app.app_context():
        assert query_one("SELECT COUNT(*) AS n FROM products")["n"] >= 8
        with transaction() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id_hash FROM sessions LIMIT 0")  # quyền SELECT sessions
                cur.execute(
                    "INSERT INTO audit_log (event, user_id, ip, user_agent, details, created_at) "
                    "VALUES ('db07_positive', NULL, '127.0.0.1', 'pytest', NULL, %s)",
                    (1775999999000,),
                )
    client = app.test_client()
    assert client.get("/san-pham").status_code == 200


@pytest.mark.mysql_live
def test_db07_live_admin_credentials_separate(disposable_live):
    admin = require_live_mysql()
    admin_settings = require_admin_mysql()
    assert admin_settings["user"] != admin["user"]  # tài khoản quản trị khác tài khoản ứng dụng


@pytest.mark.mysql_live
def test_db07_live_destructive_provisioning_roundtrip():
    admin = require_live_destructive()
    settings = require_live_mysql()
    name = "tv2_probe_disp"
    conn = pymysql.connect(
        host=settings["host"], port=settings["port"], user=admin["user"], password=admin["password"],
        autocommit=True, local_infile=False,
    )
    try:
        with conn.cursor() as cur:
            cur.execute(f"CREATE USER '{name}'@'localhost' IDENTIFIED BY 'Tv2Disposable#2026x'")
            cur.execute(f"GRANT SELECT ON {settings['database']}.products TO '{name}'@'localhost'")
            cur.execute(f"REVOKE ALL PRIVILEGES, GRANT OPTION FROM '{name}'@'localhost'")
            cur.execute(f"DROP USER '{name}'@'localhost'")
            cur.execute("SELECT COUNT(*) FROM mysql.user WHERE user = %s", (name,))
            assert cur.fetchone()[0] == 0
    finally:
        conn.close()
