"""Ghi nhận sự kiện kiểm toán vào bảng audit_log (append-only)."""
from __future__ import annotations

import json
import time
from typing import Any

from flask import request

from flask_app.db import execute
from flask_app.security.throttle import client_ip


def record_audit(event: str, user_id: int | None = None, details: dict[str, Any] | None = None) -> None:
    """Ghi sự kiện bảo mật bằng truy vấn tham số hóa; không làm gián đoạn luồng chính nếu log lỗi."""
    try:
        ip = client_ip()
        ua = (request.headers.get("User-Agent") or "")[:255]
        payload = json.dumps(details, ensure_ascii=False) if details else None
        execute(
            "INSERT INTO audit_log (event, user_id, ip, user_agent, details, created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (event[:80], user_id, ip, ua, payload, int(time.time() * 1000)),
        )
    except Exception:
        # Không để lỗi phụ từ audit làm sập phản hồi an toàn tới client
        pass
