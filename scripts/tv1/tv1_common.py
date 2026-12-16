"""Tiện ích dùng chung cho script TV1 (WB-01, DB-05, DB-10). Không chứa bí mật."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pymysql

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dotenv import load_dotenv  # noqa: E402

load_dotenv(REPO_ROOT / ".env")

from flask_app.db import quote_ident  # noqa: E402
from flask_app.security.db_config import mysql_credentials  # noqa: E402
from flask_app.security.db_tls import tls_connect_kwargs  # noqa: E402

HOST = os.environ.get("MYSQL_HOST", "127.0.0.1")
PORT = int(os.environ.get("MYSQL_PORT", "3306"))
DATABASE = os.environ.get("MYSQL_DATABASE", "lan_viet_garden")
CONTAINER = os.environ.get("MYSQL_CONTAINER", "lanviet-mysql-84")
PROJECT_ACCOUNTS = ("lanviet_migrator", "lanviet_app", "lanviet_readonly")


def utf8_console() -> None:
    """Console Windows mặc định cp1252 không in được tiếng Việt."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def connect(account: str, *, database: str | None = DATABASE, tls: dict[str, Any] | None = None, **extra: Any):
    """Kết nối bằng tài khoản ``admin``/``app``... qua TLS có xác minh máy chủ (bắt buộc có MYSQL_SSL_CA)."""
    user, password = mysql_credentials(account)
    kwargs = tls if tls is not None else tls_connect_kwargs({**os.environ, "MYSQL_REQUIRE_TLS": "1"})
    return pymysql.connect(
        host=HOST,
        port=PORT,
        user=user,
        password=password,
        database=database,
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
        local_infile=False,
        connect_timeout=5,
        **kwargs,
        **extra,
    )


def docker(*args: str, check: bool = True) -> str:
    """Chạy lệnh docker (không truyền bí mật qua argv), trả stdout đã strip."""
    result = subprocess.run(
        ["docker", *args], capture_output=True, text=True, encoding="utf-8", errors="replace", check=False
    )
    if check and result.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args[:2])} lỗi: {result.stderr.strip()[:300]}")
    return result.stdout.strip()


__all__ = [
    "CONTAINER",
    "DATABASE",
    "HOST",
    "PORT",
    "PROJECT_ACCOUNTS",
    "REPO_ROOT",
    "connect",
    "docker",
    "quote_ident",
    "utf8_console",
]
