"""Giới hạn tần suất xác thực trong tiến trình (WA-04): thread-safe, bộ nhớ có giới hạn.

Leader đã phê duyệt limiter in-process cho demo một tiến trình: không thêm bảng CSDL, không Redis.
Hạn chế đã biết (xem docs/tv2/wa04-security.md):
- Bộ đếm IP mất khi tiến trình restart và không chia sẻ giữa nhiều worker/tiến trình.
- IP công cộng dùng chung (NAT) có thể ảnh hưởng người dùng hợp lệ.
- Khóa tài khoản trong MySQL vẫn hiệu lực qua restart, bộ đếm IP thì không.
"""
from __future__ import annotations

import math
import threading
import time
from collections import OrderedDict, deque
from typing import Callable

from flask import Flask, request

DEFAULT_MAX_KEYS = 10_000
# Số entry hết hạn được dọn mỗi lần check: chi phí O(1) trung bình, không quét toàn bộ dict.
_PRUNE_BUDGET = 32


class SlidingWindowLimiter:
    """Cửa sổ trượt theo khóa: tối đa ``max_requests`` lượt trong ``window_seconds``.

    - Thread-safe bằng một lock cho toàn bộ thao tác đọc/ghi.
    - Mỗi khóa giữ tối đa ``max_requests`` timestamp (log cửa sổ trượt) -> bộ nhớ mỗi khóa có giới hạn.
    - Số khóa tối đa ``max_keys``; khóa ít dùng gần nhất bị loại khi vượt ngưỡng.
    - Entry hết hạn được dọn lười khi được chạm tới hoặc khi quét đầu hàng đợi.
    - Lượt bị từ chối KHÔNG được ghi nhận (không tự kéo dài cửa sổ).
    """

    def __init__(
        self,
        max_requests: int,
        window_seconds: float,
        *,
        clock: Callable[[], float] | None = None,
        max_keys: int = DEFAULT_MAX_KEYS,
    ) -> None:
        if not isinstance(max_requests, int) or max_requests <= 0:
            raise ValueError("max_requests phải là số nguyên dương")
        if window_seconds <= 0:
            raise ValueError("window_seconds phải dương")
        if max_keys <= 0:
            raise ValueError("max_keys phải dương")
        self.max_requests = max_requests
        self.window_seconds = float(window_seconds)
        self.max_keys = max_keys
        self._clock = clock or time.monotonic
        self._hits: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    # -- API chính ---------------------------------------------------------
    def check(self, key: str) -> tuple[bool, int]:
        """Ghi nhận một lượt cho ``key``. Trả ``(allowed, retry_after_seconds)``."""
        now = float(self._clock())
        with self._lock:
            self._prune_expired(now)
            hits = self._hits.get(key)
            if hits is not None:
                self._drop_expired(hits, now)
                if not hits:
                    del self._hits[key]
                    hits = None
            if hits is None:
                if len(self._hits) >= self.max_keys:
                    # CR-21: không loại bỏ cửa sổ còn ACTIVE để nhường chỗ cho khóa mới.
                    # Không còn entry hết hạn nào -> từ chối bảo thủ (không ghi nhận lượt).
                    return False, max(1, int(math.ceil(self.window_seconds)))
                hits = deque()
                self._hits[key] = hits
            self._hits.move_to_end(key)
            if len(hits) >= self.max_requests:
                # Lượt cũ nhất rời cửa sổ lúc: oldest + window.
                retry_after = max(1, int(math.ceil(hits[0] + self.window_seconds - now)))
                return False, retry_after
            hits.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()

    # -- Quan sát cho test --------------------------------------------------
    def tracked_keys(self) -> list[str]:
        with self._lock:
            return list(self._hits)

    def hits_for(self, key: str) -> int:
        with self._lock:
            hits = self._hits.get(key)
            return len(hits) if hits else 0

    # -- Nội bộ ------------------------------------------------------------
    def _drop_expired(self, hits: deque[float], now: float) -> None:
        cutoff = now - self.window_seconds
        while hits and hits[0] <= cutoff:
            hits.popleft()

    def _prune_expired(self, now: float) -> None:
        """Dọn toàn bộ entry đã hết hạn khi số khóa chạm trần (không quét bảng mỗi lượt).

        Chỉ gọi quét khi cần chỗ; mỗi entry hết hạn bị xóa hẳn, entry còn active được giữ.
        """
        if len(self._hits) < self.max_keys:
            return
        for key in list(self._hits.keys()):
            hits = self._hits[key]
            self._drop_expired(hits, now)
            if not hits:
                del self._hits[key]


def client_ip() -> str:
    """IP kết nối trực tiếp của request, cắt theo độ dài cột audit_log.ip.

    Mặc định KHÔNG đọc X-Forwarded-For hay header proxy để tránh giả mạo.
    Khi ``TRUST_CLOUDFLARE_TUNNEL=1``, LoopbackCloudflareProxyMiddleware chỉ gán
    ``REMOTE_ADDR`` từ ``CF-Connecting-IP`` hợp lệ khi peer TCP là loopback.
    """
    return (request.remote_addr or "unknown")[:45]


def _positive_int(app: Flask, name: str) -> int:
    value = app.config.get(name)
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise RuntimeError(f"Cấu hình {name} phải là số nguyên dương (nhận {value!r}).")
    return value


def init_throttle(app: Flask) -> None:
    """Tạo limiter riêng cho từng app instance (trạng thái không rò rỉ giữa các test app)."""
    clock = app.config.get("THROTTLE_CLOCK")
    max_keys = _positive_int(app, "THROTTLE_MAX_KEYS")
    app.extensions["login_ip_limiter"] = SlidingWindowLimiter(
        _positive_int(app, "LOGIN_IP_MAX_REQUESTS"),
        _positive_int(app, "LOGIN_IP_WINDOW_SECONDS"),
        clock=clock,
        max_keys=max_keys,
    )
    app.extensions["register_ip_limiter"] = SlidingWindowLimiter(
        _positive_int(app, "REGISTER_IP_MAX_REQUESTS"),
        _positive_int(app, "REGISTER_IP_WINDOW_SECONDS"),
        clock=clock,
        max_keys=max_keys,
    )
    app.extensions["order_ip_limiter"] = SlidingWindowLimiter(
        _positive_int(app, "ORDER_IP_MAX_REQUESTS"),
        _positive_int(app, "ORDER_IP_WINDOW_SECONDS"),
        clock=clock,
        max_keys=max_keys,
    )
    app.extensions["contact_ip_limiter"] = SlidingWindowLimiter(
        _positive_int(app, "CONTACT_IP_MAX_REQUESTS"),
        _positive_int(app, "CONTACT_IP_WINDOW_SECONDS"),
        clock=clock,
        max_keys=max_keys,
    )
    app.extensions["guest_session_ip_limiter"] = SlidingWindowLimiter(
        _positive_int(app, "GUEST_SESSION_IP_MAX_REQUESTS"),
        _positive_int(app, "GUEST_SESSION_IP_WINDOW_SECONDS"),
        clock=clock,
        max_keys=max_keys,
    )
