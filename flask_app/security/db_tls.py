"""TV1 · DB-10: tham số TLS cho MỌI kết nối PyMySQL của dự án (ứng dụng, provisioning, kiểm chứng, test live).

Nguyên tắc:
- Có ``MYSQL_SSL_CA`` -> bật TLS và xác minh đầy đủ: chứng chỉ máy chủ phải do CA của dự án ký
  (``ssl_verify_cert``) và tên/IP máy chủ phải khớp SAN (``ssl_verify_identity``).
  Không có chế độ "mã hóa nhưng không xác minh" (dễ bị MITM).
- ``MYSQL_REQUIRE_TLS=1`` mà thiếu/sai ``MYSQL_SSL_CA`` -> lỗi cấu hình, từ chối kết nối (fail closed).
- Không cấu hình gì -> không thêm tham số TLS; máy chủ MySQL của dự án đặt ``require_secure_transport=ON``
  nên kết nối không mã hóa vẫn bị CHÍNH MÁY CHỦ từ chối (lỗi 3159).
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping

from flask_app.security.db_config import DatabaseConfigError

_TRUE = frozenset({"1", "true", "yes", "on"})


def tls_required(source: Mapping[str, Any] | None = None) -> bool:
    env = source if source is not None else os.environ
    return str(env.get("MYSQL_REQUIRE_TLS", "0")).strip().lower() in _TRUE


def tls_connect_kwargs(source: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Trả kwargs TLS cho ``pymysql.connect`` từ ``source`` (mặc định biến môi trường).

    Lỗi trả về không chứa bí mật (chỉ đường dẫn CA, vốn là dữ liệu công khai).
    """
    env = source if source is not None else os.environ
    ca = str(env.get("MYSQL_SSL_CA") or "").strip()
    if not ca:
        if tls_required(env):
            raise DatabaseConfigError("MYSQL_REQUIRE_TLS=1 nhưng chưa cấu hình MYSQL_SSL_CA (CA của máy chủ MySQL).")
        return {}
    path = Path(ca)
    if not path.is_file():
        raise DatabaseConfigError(f"Không tìm thấy file CA MySQL tại MYSQL_SSL_CA={ca}.")
    return {
        "ssl_ca": str(path),
        "ssl_verify_cert": True,
        "ssl_verify_identity": True,
    }


def tls_kwargs_from_app_config(app_config: Mapping[str, Any]) -> dict[str, Any]:
    """Phiên bản dùng cấu hình Flask (Config.from_env đọc MYSQL_SSL_CA / MYSQL_REQUIRE_TLS)."""
    return tls_connect_kwargs(
        {
            "MYSQL_SSL_CA": app_config.get("MYSQL_SSL_CA", ""),
            "MYSQL_REQUIRE_TLS": "1" if app_config.get("MYSQL_REQUIRE_TLS") else "0",
        }
    )
