"""Kiểm thử tự động WB-05 (TV4): chỉ tệp công khai trong flask_app/static được Web phục vụ."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from flask_app import create_app
from flask_app.security.deploy_files import (
    STATIC_DIR,
    check_deploy_layout,
    find_sensitive_files,
    is_sensitive_static_name,
)
from tests.conftest import REPO_ROOT

MARKER = "WB05_TEST_MARKER_91c2"

PROTECTED_PATHS = [
    "/.env",
    "/.env.flask.example",
    "/static/../.env",
    "/static/%2e%2e/.env",
    "/static/..%2f.env",
    "/static/..%5c.env",
    "/static/../../run.py",
    "/logs/wb05_test.log",
    "/static/../../logs/wb05_test.log",
    "/backups/wb05_test.sql",
    "/static/../../backups/wb05_test.sql",
    "/flask_app/config.py",
    "/config.py",
    "/run.py",
    "/templates/base.html",
    "/static/../templates/base.html",
    "/db/init/01_schema.sql",
    "/docker-compose.yml",
    "/.git/config",
    "/static/",
    "/static/css/",
]


@pytest.fixture()
def probe_files():
    """Đặt tệp mẫu có chuỗi đánh dấu vào logs/ và backups/ thật (đều đã gitignore), xóa sau khi kiểm."""
    created = []
    for rel in ("logs/wb05_test.log", "backups/wb05_test.sql"):
        path = REPO_ROOT / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{MARKER}\nCREATE TABLE leak (id INT);\n", encoding="utf-8")
        created.append(path)
    yield created
    for path in created:
        path.unlink(missing_ok=True)


def test_only_one_route_serves_files_and_it_points_to_static(app):
    file_rules = [r for r in app.url_map.iter_rules() if r.endpoint == "static"]
    assert [r.rule for r in file_rules] == ["/static/<path:filename>"]
    assert Path(app.static_folder).resolve() == STATIC_DIR.resolve()


def test_logs_backups_and_config_live_outside_webroot(app):
    static_dir = Path(app.static_folder).resolve()
    for key in ("LOG_DIR", "BACKUP_DIR"):
        location = Path(app.config[key]).resolve()
        assert static_dir not in location.parents and location != static_dir
    assert static_dir not in (REPO_ROOT / ".env").resolve().parents
    assert check_deploy_layout(app) == []


def test_public_static_files_are_served(client):
    css = client.get("/static/css/global.css")
    assert css.status_code == 200
    assert css.mimetype == "text/css"
    assert client.get("/static/favicon.svg").status_code == 200


@pytest.mark.parametrize("path", PROTECTED_PATHS)
def test_protected_files_and_traversal_are_not_served(client, probe_files, path):
    resp = client.get(path)
    assert resp.status_code in (400, 404), path
    body = resp.get_data(as_text=True)
    assert MARKER not in body
    assert "FLASK_SECRET_KEY" not in body and "MYSQL_ROOT_PASSWORD" not in body


def test_sensitive_files_accidentally_copied_into_static_are_blocked(app, tmp_path):
    fake_static = tmp_path / "static"
    shutil.copytree(STATIC_DIR, fake_static)
    for name in (".env", "dump.sql", "app.log", "config.py", "index.html.bak", "notes.txt~", "css/old.sql.enc"):
        (fake_static / name).write_text(MARKER, encoding="utf-8")
    app.static_folder = str(fake_static)
    client = app.test_client()

    assert client.get("/static/css/global.css").status_code == 200
    for name in (".env", "dump.sql", "app.log", "config.py", "index.html.bak", "notes.txt~", "css/old.sql.enc"):
        resp = client.get(f"/static/{name}")
        assert resp.status_code == 404, name
        assert MARKER not in resp.get_data(as_text=True)
    # Kiểm tra khi khởi động cũng phát hiện được các tệp này
    assert len(find_sensitive_files(fake_static)) == 7
    assert any("dump.sql" in p for p in check_deploy_layout(app))


def test_startup_refuses_log_or_backup_dir_inside_webroot():
    for key in ("LOG_DIR", "BACKUP_DIR"):
        with pytest.raises(RuntimeError, match="WB-05"):
            create_app({"TESTING": True, key: str(STATIC_DIR / "leak")})


def test_startup_refuses_placeholder_or_short_secret_key():
    for bad in ("replace-with-32-byte-random-hex", "short-key"):
        with pytest.raises(RuntimeError, match="FLASK_SECRET_KEY"):
            create_app({"TESTING": False, "SECRET_KEY": bad, "LOG_DIR": str(REPO_ROOT / "logs")})


def test_sensitive_name_rules():
    for name in (".env", "a/.git/config", "x.sql", "x.SQL", "b.tar.gz", "y.log", "z.py", "k.pem", "f~", "q.sql.enc"):
        assert is_sensitive_static_name(name), name
    for name in ("css/global.css", "favicon.svg", "img/logo.png", "js/app.min.js"):
        assert not is_sensitive_static_name(name), name


def test_error_responses_are_written_to_log_outside_webroot(tmp_path):
    log_dir = tmp_path / "logs"

    def _no_db(_config):  # không ghi audit vào MySQL demo thật trong test này
        raise ConnectionError("test: không dùng CSDL")

    app = create_app({"TESTING": True, "ENABLE_FILE_LOG": True, "LOG_DIR": str(log_dir), "DB_CONNECTOR": _no_db})
    try:
        app.test_client().get("/.env")
        app.test_client().get("/static/dump.sql")
        for handler in app.logger.handlers:
            handler.flush()
        log_text = (log_dir / "app.log").read_text(encoding="utf-8")
        assert "HTTP 404 GET /.env" in log_text
        assert "WB-05 blocked static file: path=/static/dump.sql" in log_text
    finally:
        # logger "flask_app" dùng chung giữa các app trong cùng tiến trình: gỡ handler của test này
        for handler in list(app.logger.handlers):
            if getattr(handler, "name", "") == "tv4-wb05-file-log":
                app.logger.removeHandler(handler)
                handler.close()


def test_gitignore_excludes_secrets_logs_and_backups():
    ignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    for pattern in (".env", "logs/", "backups/", "*.log", "*.bak"):
        assert pattern in ignore, pattern
    try:
        tracked = subprocess.run(
            ["git", "ls-files"], cwd=REPO_ROOT, capture_output=True, text=True, check=True
        ).stdout.splitlines()
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("git không khả dụng")
    leaked = [f for f in tracked if f == ".env" or f.startswith(("logs/", "backups/")) or f.endswith(".log")]
    assert leaked == []
