"""CR-26: provisioning an toàn - không chạm tài khoản ngoài phạm vi, không lộ bí mật."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from db.provision_accounts import ProvisioningError, _write_secret_file, quote_identifier
from flask_app.security.db_config import load_secret_file
from tests.conftest import REPO_ROOT

SCRIPT = REPO_ROOT / "db" / "provision_accounts.py"


def _run(args, env_extra=None):
    env = {**os.environ, "MYSQL_ADMIN_USER": "admin", "MYSQL_ADMIN_PASSWORD": "AdminSecret#2026x"}
    env.update(env_extra or {})
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, env=env)


def test_cr26_existing_output_file_refused_without_rotate(tmp_path):
    secret = tmp_path / "mysql.env"
    secret.write_text("MYSQL_APP_PASSWORD='giu-nguyen'\n")
    secret.chmod(0o600)
    before = secret.read_text()
    result = _run(["--out", str(secret), "--host", "127.0.0.1", "--port", "1"])
    assert result.returncode == 2
    assert "--rotate" in result.stderr
    assert secret.read_text() == before


def test_cr26_existing_account_refused_without_rotate(tmp_path):
    """Tài khoản đã tồn tại trên server: từ chối, không ALTER/REVOKE (chỉ truy vấn mysql.user)."""
    executed = []

    class _Cursor:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, sql, args=None):
            executed.append(sql)
            self._sql = sql

        def fetchone(self):
            return (1,) if "mysql.user" in self._sql else None

        def close(self):
            pass

    class _Conn:
        def cursor(self):
            return _Cursor()

        def close(self):
            pass

    import db.provision_accounts as prov

    original_connect = prov.pymysql.connect
    prov.pymysql.connect = lambda **_kw: _Conn()
    try:
        out = tmp_path / "new.env"
        code = prov.main(["--out", str(out), "--host", "127.0.0.1", "--port", "1", "--database", "lan_viet_garden"])
    finally:
        prov.pymysql.connect = original_connect
    assert code == 2
    assert not out.exists()
    mutating = [s for s in executed if any(k in s.upper() for k in ("ALTER USER", "CREATE USER", "REVOKE", "GRANT "))]
    assert mutating == [], mutating


def test_cr26_unauthorized_account_refused():
    """Chỉ tài khoản thuộc danh sách dự án mới được cấp quyền."""
    result = _run(["--out", "/tmp/tv2-cr26-unauth.env", "--accounts", "root,app"])
    assert result.returncode == 2
    assert "không hợp lệ" in result.stderr
    assert not Path("/tmp/tv2-cr26-unauth.env").exists()


@pytest.mark.parametrize("bad", ["bad`db", "db name", "db-name", "", "x" * 65, "db;DROP"])
def test_cr26_invalid_database_identifier_rejected(bad):
    with pytest.raises(ProvisioningError):
        quote_identifier(bad)


def test_cr26_valid_identifier_quoted():
    assert quote_identifier("lan_viet_garden") == "`lan_viet_garden`"


def test_cr26_secret_file_symlink_refused(tmp_path):
    target = tmp_path / "target.env"
    target.write_text("x")
    link = tmp_path / "link.env"
    link.symlink_to(target)
    with pytest.raises(ProvisioningError):
        _write_secret_file(link, {"MYSQL_APP_PASSWORD": "Strong#Pass2026xx"})


def test_cr26_secret_file_atomic_and_private(tmp_path):
    out = tmp_path / "sub" / "mysql.env"
    _write_secret_file(out, {"MYSQL_APP_PASSWORD": "Strong#Pass2026xx"})
    assert out.stat().st_mode & 0o777 == 0o600
    assert out.read_text() == "MYSQL_APP_PASSWORD='Strong#Pass2026xx'\n"
    # Không còn file tạm nào sót lại.
    assert list(out.parent.iterdir()) == [out]


def test_cr26_sanitized_error_has_no_password(monkeypatch, tmp_path):
    """Lỗi DDL giữa chừng: thông báo chỉ có mã lỗi + tài khoản, không có mật khẩu; secret vẫn còn."""
    import pymysql

    # DDL giả lập cần qua bước kiểm tra env kể cả trên máy chưa cấp credential.
    monkeypatch.setenv("MYSQL_ADMIN_USER", "demo_admin")
    monkeypatch.setenv("MYSQL_ADMIN_PASSWORD", "test-only")
    passwords = []

    class _Cursor:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, sql, args=None):
            if isinstance(args, dict) and "pw" in args:
                passwords.append(args["pw"])
            if sql.upper().startswith("GRANT"):
                raise pymysql.err.OperationalError(1142, "GRANT command denied")

        def fetchone(self):
            return None

        def close(self):
            pass

    class _Conn:
        def cursor(self):
            return _Cursor()

        def close(self):
            pass

    import db.provision_accounts as prov

    monkeypatch.setattr(prov.pymysql, "connect", lambda **_kw: _Conn())
    out = tmp_path / "mysql.env"
    with pytest.raises(ProvisioningError) as info:
        prov.main(["--out", str(out), "--accounts", "app", "--database", "lan_viet_garden"])
    message = str(info.value)
    assert "1142" in message
    # CR-26: file chính thức KHÔNG bị ghi đè; credential mới nằm ở file tạm để phục hồi.
    assert not out.exists()
    pending = list(tmp_path.glob(".mysql.env.pending-*"))
    assert len(pending) == 1
    assert pending[0].stat().st_mode & 0o077 == 0
    for pw in passwords:
        assert pw not in message


def test_cr26_no_password_in_subprocess_output(tmp_path):
    result = _run(["--out", str(tmp_path / "o.env"), "--host", "127.0.0.1", "--port", "1"])
    assert result.returncode == 1  # không kết nối được -> lỗi sạch, không traceback mật khẩu
    assert "AdminSecret#2026x" not in (result.stdout + result.stderr)


def test_cr26_rotate_preserves_out_of_scope_credentials(tmp_path, monkeypatch):
    """Rotate chỉ tài khoản được chọn: credential của tài khoản ngoài phạm vi trong file secret được giữ nguyên."""
    secret = tmp_path / "mysql.env"
    _write_secret_file(secret, {
        "MYSQL_APP_PASSWORD": "OldApp#Password2026x",
        "MYSQL_READONLY_PASSWORD": "ReadOnly#Keep2026xx",
        "MYSQL_MIGRATOR_PASSWORD": "Migrator#Keep2026x",
    })
    readonly_before = load_secret_file(secret)["MYSQL_READONLY_PASSWORD"]
    migrator_before = load_secret_file(secret)["MYSQL_MIGRATOR_PASSWORD"]
    app_before = load_secret_file(secret)["MYSQL_APP_PASSWORD"]

    class _Cursor:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, sql, args=None):
            self._sql = sql

        def fetchone(self):
            return (1,) if "mysql.user" in self._sql else None

        def close(self):
            pass

    class _Conn:
        def cursor(self):
            return _Cursor()

        def close(self):
            pass

    import db.provision_accounts as prov

    monkeypatch.setattr(prov.pymysql, "connect", lambda **_kw: _Conn())
    code = prov.main([
        "--out", str(secret), "--rotate", "--accounts", "app",
        "--host", "127.0.0.1", "--port", "1", "--database", "lan_viet_garden",
    ])
    assert code == 0
    after = load_secret_file(secret)
    assert after["MYSQL_READONLY_PASSWORD"] == readonly_before
    assert after["MYSQL_MIGRATOR_PASSWORD"] == migrator_before
    assert after["MYSQL_APP_PASSWORD"] != app_before
    assert secret.stat().st_mode & 0o777 == 0o600
    assert list(tmp_path.glob(".mysql.env.*")) == []
