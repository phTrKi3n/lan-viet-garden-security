"""TV1 · DB-05 (cấu hình MySQL tập trung, giới hạn mạng) và DB-10 (TLS bắt buộc + mã hóa dữ liệu lưu trữ).

Test offline kiểm tra cấu hình/khung mã; test ``mysql_live`` chạy trên MySQL demo của docker-compose.yml
(cần TV2_ALLOW_MYSQL_LIVE=1, MYSQL_* và MYSQL_SSL_CA; quyền quản trị chỉ để đọc trạng thái máy chủ).
"""
from __future__ import annotations

import ast
import configparser
import datetime as dt
import importlib.util
import re
from pathlib import Path

import pymysql
import pytest

from flask_app.security.db_config import DatabaseConfigError
from flask_app.security.db_tls import tls_connect_kwargs, tls_kwargs_from_app_config
from tests.conftest import live_app, require_admin_mysql, require_live_mysql

REPO_ROOT = Path(__file__).resolve().parent.parent
CNF = REPO_ROOT / "db" / "conf" / "lanviet-mysqld.cnf"
INSTALL = REPO_ROOT / "db" / "conf" / "install-config.sh"
COMPOSE = REPO_ROOT / "docker-compose.yml"
STRONG = "Aa1#" + "x" * 24


def _load_script(name: str):
    path = REPO_ROOT / "scripts" / "tv1" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"tv1_{name}", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _cnf() -> configparser.ConfigParser:
    parser = configparser.ConfigParser(allow_no_value=True, interpolation=None, inline_comment_prefixes=("#",))
    parser.read(CNF, encoding="utf-8")
    return parser


# ---------------------------------------------------------------------------
# DB-05 · cấu hình tập trung + giới hạn kết nối mạng (offline)
# ---------------------------------------------------------------------------


def test_db05_01_central_config_declares_network_limits():
    mysqld = _cnf()["mysqld"]
    assert mysqld["mysqlx"] == "OFF"  # đóng cổng X Protocol 33060
    assert mysqld["skip_name_resolve"] == "ON"
    assert int(mysqld["max_connections"]) <= 100
    assert int(mysqld["max_connect_errors"]) <= 20
    assert mysqld["local_infile"] == "OFF"
    assert "bind_address" not in mysqld  # giới hạn ở phía host bằng publish loopback (DB05-02)


def test_db05_02_compose_publishes_mysql_only_on_loopback():
    text = COMPOSE.read_text(encoding="utf-8")
    ports = re.findall(r'^\s*-\s*"([^"]*:3306)"\s*$', text, re.M)
    assert ports, "không thấy ánh xạ cổng 3306"
    assert all(p.startswith("127.0.0.1:") for p in ports), ports
    assert "33060" not in text


def test_db05_03_config_installed_with_safe_mode_not_bind_mounted():
    """Docker Desktop (Windows) hiện file bind-mount là 0777 -> mysqld BỎ QUA option file world-writable.
    Vì vậy cấu hình phải được cài lại 0444 trong container, không mount thẳng vào /etc/mysql/conf.d."""
    compose = COMPOSE.read_text(encoding="utf-8")
    assert 'entrypoint: ["sh", "/lanviet/conf/install-config.sh"]' in compose
    assert "- ./db/conf:/lanviet/conf:ro" in compose
    assert not re.search(r"^\s*-\s*\S+:/etc/mysql/conf\.d", compose, re.M)

    script = INSTALL.read_text(encoding="utf-8")
    assert "install -m 0444 -o root -g root \"$SRC_CONF/lanviet-mysqld.cnf\" /etc/mysql/conf.d/" in script
    assert "exec gosu mysql docker-entrypoint.sh \"$@\"" in script
    assert "\r" not in script, "script chạy trong Linux phải giữ LF"
    attrs = (REPO_ROOT / ".gitattributes").read_text(encoding="utf-8")
    assert "*.sh text eol=lf" in attrs and "db/conf/* text eol=lf" in attrs


# ---------------------------------------------------------------------------
# DB-10 · TLS bắt buộc (offline)
# ---------------------------------------------------------------------------


def test_db10_01_server_requires_tls_with_project_certificates():
    mysqld = _cnf()["mysqld"]
    assert mysqld["require_secure_transport"] == "ON"
    assert mysqld["tls_version"] == "TLSv1.2,TLSv1.3"
    assert mysqld["ssl_ca"] == "/etc/mysql/tls/ca.pem"
    assert mysqld["ssl_cert"] == "/etc/mysql/tls/server-cert.pem"
    assert mysqld["ssl_key"] == "/etc/mysql/tls/server-key.pem"
    script = INSTALL.read_text(encoding="utf-8")
    assert "install -m 0400 -o root -g root \"$SRC_TLS/server-key.pem\"" in script
    assert "chown mysql:mysql /etc/mysql/tls/server-key.pem" in script


def test_db10_02_client_tls_kwargs_verify_cert_and_identity(tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\n", encoding="ascii")
    assert tls_connect_kwargs({}) == {}
    assert tls_connect_kwargs({"MYSQL_SSL_CA": str(ca)}) == {
        "ssl_ca": str(ca),
        "ssl_verify_cert": True,
        "ssl_verify_identity": True,
    }
    with pytest.raises(DatabaseConfigError, match="MYSQL_SSL_CA"):
        tls_connect_kwargs({"MYSQL_REQUIRE_TLS": "1"})
    with pytest.raises(DatabaseConfigError, match="Không tìm thấy"):
        tls_connect_kwargs({"MYSQL_SSL_CA": str(tmp_path / "missing.pem")})


def test_db10_03_app_connector_passes_tls_or_fails_closed(monkeypatch, tmp_path):
    import flask_app.db as db_mod

    calls = []
    monkeypatch.setattr(db_mod.pymysql, "connect", lambda **kw: calls.append(kw) or object())
    for key in ("MYSQL_APP_USER", "MYSQL_APP_PASSWORD", "MYSQL_MIGRATOR_PASSWORD", "MYSQL_READONLY_PASSWORD",
                "TV2_MYSQL_SECRET_FILE", "MYSQL_SSL_CA", "MYSQL_REQUIRE_TLS"):
        monkeypatch.delenv(key, raising=False)
    ca = tmp_path / "ca.pem"
    ca.write_text("x", encoding="ascii")
    base = {"MYSQL_HOST": "127.0.0.1", "MYSQL_PORT": 3306, "MYSQL_DATABASE": "lan_viet_garden",
            "MYSQL_USER": "lanviet_app", "MYSQL_PASSWORD": STRONG}

    db_mod._default_connector({**base, "MYSQL_SSL_CA": str(ca), "MYSQL_REQUIRE_TLS": True})
    assert calls[-1]["ssl_ca"] == str(ca)
    assert calls[-1]["ssl_verify_cert"] is True and calls[-1]["ssl_verify_identity"] is True

    calls.clear()
    with pytest.raises(RuntimeError, match="MYSQL_SSL_CA"):
        db_mod._default_connector({**base, "MYSQL_REQUIRE_TLS": True})
    assert calls == [], "thiếu CA khi bắt buộc TLS thì không được mở kết nối"
    assert tls_kwargs_from_app_config({"MYSQL_SSL_CA": "", "MYSQL_REQUIRE_TLS": False}) == {}


def test_db10_04_every_project_mysql_connection_carries_tls_kwargs():
    """Mọi pymysql.connect của dự án (app, provisioning, kiểm quyền, fixture live) truyền tham số TLS."""
    files = [REPO_ROOT / "flask_app" / "db.py", REPO_ROOT / "db" / "provision_accounts.py",
             REPO_ROOT / "db" / "verify_privileges.py", REPO_ROOT / "tests" / "conftest.py",
             REPO_ROOT / "scripts" / "tv1" / "tv1_common.py"]
    missing = []
    for path in files:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and ast.unparse(node.func) == "pymysql.connect":
                if not any(kw.arg is None for kw in node.keywords):  # **tls_kwargs
                    missing.append(f"{path.relative_to(REPO_ROOT)}:{node.lineno}")
    assert not missing, f"kết nối MySQL thiếu tham số TLS: {missing}"


def test_db10_05_generated_certificates_chain_and_san(tmp_path):
    from cryptography import x509

    gen = _load_script("gen_mysql_tls")
    assert gen.main(["--out", str(tmp_path)]) == 0
    mysql_dir = tmp_path / "mysql"
    assert sorted(p.name for p in mysql_dir.iterdir()) == ["ca.pem", "server-cert.pem", "server-key.pem"]
    assert (tmp_path / "ca" / "ca-key.pem").is_file(), "khóa CA phải nằm ngoài thư mục mount vào container"

    ca = x509.load_pem_x509_certificate((mysql_dir / "ca.pem").read_bytes())
    server = x509.load_pem_x509_certificate((mysql_dir / "server-cert.pem").read_bytes())
    server.verify_directly_issued_by(ca)
    san = server.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert {"localhost", "lanviet-mysql-84"} <= set(san.get_values_for_type(x509.DNSName))
    assert "127.0.0.1" in {str(ip) for ip in san.get_values_for_type(x509.IPAddress)}
    assert server.not_valid_after_utc - dt.datetime.now(dt.timezone.utc) < dt.timedelta(days=398)
    assert gen.main(["--out", str(tmp_path)]) == 2, "không được ghi đè chứng chỉ khi thiếu --force"


def test_db10_06_secrets_and_keys_never_committed():
    ignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
    for pattern in ("certs/", "*.pem", "*.key"):
        assert pattern in ignore.splitlines()
    compose = COMPOSE.read_text(encoding="utf-8")
    assert "- ./certs/mysql:/lanviet/tls:ro" in compose
    assert "certs/ca" not in compose, "khóa riêng CA không được mount vào container CSDL"


# ---------------------------------------------------------------------------
# DB-10 · mã hóa dữ liệu lưu trữ (offline)
# ---------------------------------------------------------------------------


def test_db10_07_innodb_tde_enabled_with_separate_keyring_volume():
    mysqld = _cnf()["mysqld"]
    for key in ("default_table_encryption", "table_encryption_privilege_check",
                "innodb_redo_log_encrypt", "innodb_undo_log_encrypt", "binlog_encryption"):
        assert mysqld[key] == "ON", key
    manifest = (REPO_ROOT / "db" / "conf" / "mysqld.my").read_text(encoding="utf-8")
    assert '"file://component_keyring_file"' in manifest
    keyring_cfg = (REPO_ROOT / "db" / "conf" / "component_keyring_file.cnf").read_text(encoding="utf-8")
    assert '"/var/lib/mysql-keyring/component_keyring_file"' in keyring_cfg
    compose = COMPOSE.read_text(encoding="utf-8")
    assert "- lanviet_mysql_keyring:/var/lib/mysql-keyring" in compose
    assert re.search(r"^volumes:\n(?:  \S+:\n)*  lanviet_mysql_keyring:", compose, re.M)


# ---------------------------------------------------------------------------
# Live trên MySQL demo (opt-in, xem pytest.ini)
# ---------------------------------------------------------------------------


def _app_connect(settings, **tls):
    return pymysql.connect(
        host=settings["host"], port=settings["port"], user=settings["user"], password=settings["password"],
        database=settings["database"], local_infile=False, connect_timeout=5, **tls,
    )


@pytest.mark.mysql_live
def test_live_db10_app_runtime_connection_uses_verified_tls():
    require_live_mysql()
    if not tls_connect_kwargs():
        pytest.skip("Chưa cấu hình MYSQL_SSL_CA")
    app = live_app()
    with app.app_context():
        from flask_app.db import query_one

        row = query_one("SHOW SESSION STATUS LIKE 'Ssl_version'")
    assert row["Value"] in {"TLSv1.2", "TLSv1.3"}


@pytest.mark.mysql_live
def test_live_db10_plaintext_and_rogue_ca_rejected(tmp_path):
    settings = require_live_mysql()
    with pytest.raises(pymysql.err.OperationalError) as plain:
        _app_connect(settings, ssl_disabled=True)
    assert plain.value.args[0] in (1045, 3159)  # REQUIRE SSL của tài khoản / require_secure_transport

    gen = _load_script("gen_mysql_tls")
    from cryptography.hazmat.primitives import serialization

    _key, rogue = gen.build_ca(dt.datetime.now(dt.timezone.utc))
    rogue_path = tmp_path / "rogue.pem"
    rogue_path.write_bytes(rogue.public_bytes(serialization.Encoding.PEM))
    with pytest.raises(pymysql.err.OperationalError, match="(?i)certificate verify failed"):
        _app_connect(settings, ssl_ca=str(rogue_path), ssl_verify_cert=True, ssl_verify_identity=True)


@pytest.mark.mysql_live
def test_live_db10_application_tables_encrypted_at_rest():
    settings = require_live_mysql()
    conn = _app_connect(settings, **tls_connect_kwargs())
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT TABLE_NAME, CREATE_OPTIONS FROM information_schema.TABLES WHERE TABLE_SCHEMA = %s",
                (settings["database"],),
            )
            rows = cur.fetchall()
    finally:
        conn.close()
    assert rows
    assert all("ENCRYPTION='Y'" in (opts or "") for _name, opts in rows), rows


@pytest.mark.mysql_live
def test_live_db05_effective_values_come_from_central_file():
    settings = require_live_mysql()
    admin = require_admin_mysql()
    conn = pymysql.connect(host=settings["host"], port=settings["port"], user=admin["user"],
                           password=admin["password"], local_infile=False, **tls_connect_kwargs())
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT VARIABLE_NAME, VARIABLE_PATH FROM performance_schema.variables_info "
                "WHERE VARIABLE_NAME IN ('require_secure_transport', 'max_connections', 'default_table_encryption')"
            )
            paths = dict(cur.fetchall())
            cur.execute("SELECT PLUGIN_STATUS FROM information_schema.PLUGINS WHERE PLUGIN_NAME = 'mysqlx'")
            mysqlx = cur.fetchone()
    finally:
        conn.close()
    assert set(paths.values()) == {"/etc/mysql/conf.d/lanviet-mysqld.cnf"}, paths
    assert mysqlx is None or mysqlx[0] != "ACTIVE"
