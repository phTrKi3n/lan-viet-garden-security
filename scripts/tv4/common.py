"""Tiện ích dùng chung cho các script TV4: đọc .env, kết nối MySQL, gọi lệnh docker.

Không chứa bí mật: mật khẩu đọc từ biến môi trường / tệp .env (ngoài git). Giá trị mặc định chỉ là
mật khẩu demo cục bộ đã công bố trong .env.flask.example.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pymysql
from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

load_dotenv(REPO_ROOT / ".env")

HOST = os.environ.get("MYSQL_HOST", "127.0.0.1")
PORT = int(os.environ.get("MYSQL_PORT", "3306"))
DATABASE = os.environ.get("MYSQL_DATABASE", "lan_viet_garden")
ROOT_PASSWORD = os.environ.get("MYSQL_ROOT_PASSWORD", "DemoRoot!ChangeMe2026")
APP_USER = os.environ.get("MYSQL_APP_USER", "lanviet_app")
APP_PASSWORD = os.environ.get("MYSQL_APP_PASSWORD", "DemoApp!ChangeMe2026")
CONTAINER = os.environ.get("MYSQL_CONTAINER", "lanviet-mysql-84")


def use_utf8_stdout() -> None:
    """Đảm bảo in được tiếng Việt kể cả khi stdout bị chuyển hướng ra tệp trên Windows."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")


def root_connect(database: str | None = DATABASE, *, local_infile: bool = False) -> pymysql.Connection:
    """Kết nối quản trị (root) - chỉ dùng cho script kiểm chứng/sao lưu, không dùng trong ứng dụng."""
    return pymysql.connect(
        host=HOST,
        port=PORT,
        user="root",
        password=ROOT_PASSWORD,
        database=database,
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
        local_infile=local_infile,
        connect_timeout=5,
    )


def app_connect() -> pymysql.Connection:
    """Kết nối y hệt ứng dụng Flask: dùng chính hàm _default_connector của flask_app/db.py."""
    from flask_app.db import _default_connector

    return _default_connector(
        {
            "MYSQL_HOST": HOST,
            "MYSQL_PORT": PORT,
            "MYSQL_USER": APP_USER,
            "MYSQL_PASSWORD": APP_PASSWORD,
            "MYSQL_DATABASE": DATABASE,
        }
    )


def mysql_reachable() -> bool:
    try:
        root_connect().close()
        return True
    except Exception:
        return False


def docker(*args: str, input_bytes: bytes | None = None, check: bool = True) -> subprocess.CompletedProcess:
    """Chạy lệnh docker, trả về CompletedProcess (stdout/stderr dạng bytes)."""
    return subprocess.run(["docker", *args], input=input_bytes, capture_output=True, check=check)


def docker_available() -> bool:
    try:
        return docker("info", "--format", "{{.ServerVersion}}", check=False).returncode == 0
    except FileNotFoundError:
        return False
