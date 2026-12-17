"""WB-05 (TV4): Bảo vệ tệp triển khai.

Nguyên tắc (quy-tac-trien-khai-web-an-toan.md §3.1, §3.4):
- Chỉ thư mục ``flask_app/static`` được phục vụ công khai, qua đúng một route ``/static/<path>``.
- Cấu hình (``.env``), log (``logs/``) và bản sao lưu (``backups/``) nằm NGOÀI thư mục công khai.
  Ứng dụng từ chối khởi động nếu cấu hình triển khai vi phạm điều này.
- Tệp nhạy cảm lỡ bị chép vào ``static/`` (dotfile, ``.bak``, ``.sql``, ``.log``, ``.py``...) vẫn bị chặn (404).
- Ghi log ứng dụng ra ``logs/`` (xoay vòng) để rà soát các phản hồi 4xx/5xx bất thường.
"""
from __future__ import annotations

import logging
import os
from logging.handlers import RotatingFileHandler
from pathlib import Path, PurePosixPath

from flask import Flask, abort, request

from flask_app.security.throttle import client_ip

REPO_ROOT = Path(__file__).resolve().parents[2]
PACKAGE_DIR = REPO_ROOT / "flask_app"
STATIC_DIR = PACKAGE_DIR / "static"

# Đuôi tệp không bao giờ được phục vụ từ thư mục công khai
SENSITIVE_SUFFIXES = frozenset(
    {
        # bản sao lưu / tệp tạm của trình soạn thảo
        ".bak", ".backup", ".old", ".orig", ".swp", ".tmp", ".sql", ".dump", ".enc", ".sha256", ".gz", ".zip", ".7z",
        # log
        ".log",
        # cấu hình & khóa bí mật
        ".env", ".ini", ".cfg", ".conf", ".toml", ".yml", ".yaml", ".pem", ".key", ".crt", ".p12",
        # mã nguồn & CSDL
        ".py", ".pyc", ".db", ".sqlite", ".sqlite3",
    }
)

# Giá trị khóa mẫu không được dùng khi chạy thật (tránh giả mạo cookie phiên ký bằng khóa công khai)
PLACEHOLDER_SECRETS = frozenset({"replace-with-32-byte-random-hex", "changeme", "change-me", "secret", "dev"})
MIN_SECRET_KEY_LENGTH = 32

_FILE_HANDLER_NAME = "tv4-wb05-file-log"


def is_within(child: Path, parent: Path) -> bool:
    """True nếu ``child`` nằm trong (hoặc trùng) ``parent`` sau khi chuẩn hóa đường dẫn."""
    try:
        Path(child).resolve().relative_to(Path(parent).resolve())
        return True
    except ValueError:
        return False


def is_sensitive_static_name(filename: str) -> bool:
    """Tên tệp (tương đối trong static) có thuộc loại không được phục vụ công khai hay không."""
    parts = PurePosixPath(str(filename).replace("\\", "/")).parts
    if not parts:
        return False
    for part in parts:
        if part.startswith(".") or part.endswith("~"):
            return True
    return any(suffix.lower() in SENSITIVE_SUFFIXES for suffix in PurePosixPath(parts[-1]).suffixes)


def find_sensitive_files(static_dir: Path) -> list[str]:
    """Liệt kê tệp nhạy cảm đang nằm trong thư mục công khai."""
    static_dir = Path(static_dir)
    if not static_dir.is_dir():
        return []
    found = [
        path.relative_to(static_dir).as_posix()
        for path in static_dir.rglob("*")
        if path.is_file() and is_sensitive_static_name(path.relative_to(static_dir).as_posix())
    ]
    return sorted(found)


def _resolve_dir(app: Flask, key: str, default_name: str) -> Path:
    raw = app.config.get(key) or os.environ.get(key)
    path = Path(raw) if raw else REPO_ROOT / default_name
    if not path.is_absolute():
        path = REPO_ROOT / path
    return path.resolve()


def protected_locations(app: Flask) -> dict[str, Path]:
    """Các vị trí phải nằm ngoài thư mục công khai."""
    return {
        "LOG_DIR": _resolve_dir(app, "LOG_DIR", "logs"),
        "BACKUP_DIR": _resolve_dir(app, "BACKUP_DIR", "backups"),
        "ENV_FILE": (REPO_ROOT / ".env").resolve(),
        "TEMPLATES": Path(app.root_path, app.template_folder or "templates").resolve(),
        "DB_SCRIPTS": (REPO_ROOT / "db").resolve(),
    }


def _secret_key_problem(app: Flask) -> str | None:
    if app.testing:
        return None
    key = app.config.get("SECRET_KEY") or ""
    if isinstance(key, bytes):
        key = key.decode("utf-8", errors="ignore")
    if key.lower() in PLACEHOLDER_SECRETS or "replace-with" in key.lower() or len(key) < MIN_SECRET_KEY_LENGTH:
        return (
            "FLASK_SECRET_KEY đang là giá trị mẫu hoặc ngắn hơn 32 ký tự. Tạo khóa mới bằng: "
            'python -c "import secrets; print(secrets.token_hex(32))"'
        )
    return None


def check_deploy_layout(app: Flask) -> list[str]:
    """Trả về danh sách vi phạm cấu hình triển khai (rỗng = an toàn)."""
    problems: list[str] = []
    static_dir = Path(app.static_folder or STATIC_DIR).resolve()
    for name, location in protected_locations(app).items():
        if is_within(location, static_dir):
            problems.append(f"{name} ({location}) nằm trong thư mục công khai {static_dir}")
    for rel in find_sensitive_files(static_dir):
        problems.append(f"Tệp nhạy cảm trong thư mục công khai: static/{rel}")
    secret_problem = _secret_key_problem(app)
    if secret_problem:
        problems.append(secret_problem)
    return problems


def _setup_file_logging(app: Flask, log_dir: Path) -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = (log_dir / "app.log").resolve()
    for handler in app.logger.handlers:
        if getattr(handler, "name", "") == _FILE_HANDLER_NAME and Path(handler.baseFilename) == log_file:
            return
    handler = RotatingFileHandler(log_file, maxBytes=1_000_000, backupCount=5, encoding="utf-8")
    handler.name = _FILE_HANDLER_NAME
    handler.setLevel(logging.INFO)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    app.logger.addHandler(handler)
    if app.logger.level == logging.NOTSET or app.logger.level > logging.INFO:
        app.logger.setLevel(logging.INFO)


def init_deploy_file_protection(app: Flask) -> None:
    """Gắn các biện pháp WB-05 vào ứng dụng. Gọi trong ``create_app`` sau khi nạp cấu hình."""
    locations = protected_locations(app)
    app.config["LOG_DIR"] = str(locations["LOG_DIR"])
    app.config["BACKUP_DIR"] = str(locations["BACKUP_DIR"])

    problems = check_deploy_layout(app)
    if problems:
        raise RuntimeError("WB-05: cấu hình triển khai không an toàn:\n - " + "\n - ".join(problems))

    if not app.testing or app.config.get("ENABLE_FILE_LOG"):
        _setup_file_logging(app, locations["LOG_DIR"])

    @app.before_request
    def _block_sensitive_static():
        if request.endpoint != "static":
            return None
        filename = (request.view_args or {}).get("filename", "")
        if is_sensitive_static_name(filename):
            app.logger.warning("WB-05 blocked static file: path=%s ip=%s", request.path[:200], client_ip())
            from flask_app.security.audit import record_audit

            record_audit("static_sensitive_blocked", None, {"path": request.path[:200]})
            abort(404)
        return None

    @app.after_request
    def _log_error_responses(response):
        # Web log phục vụ rà soát 404/403/500 bất thường (§3.4)
        if response.status_code >= 400:
            app.logger.info(
                "HTTP %s %s %s ip=%s",
                response.status_code,
                request.method,
                request.path[:200],
                client_ip(),
            )
        return response
