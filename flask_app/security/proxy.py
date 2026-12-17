"""Reverse-proxy middleware tin cậy duy nhất cho Cloudflare Tunnel cục bộ (loopback)."""
from __future__ import annotations

import ipaddress
from typing import Callable, Iterable

_LOOPBACK_PEERS = frozenset({"127.0.0.1", "::1"})


class LoopbackCloudflareProxyMiddleware:
    """Chuẩn hóa IP khách và scheme HTTPS CHỈ khi peer TCP là loopback (`127.0.0.1` / `::1`).

    - Chống giả mạo header từ mạng ngoài: nếu `REMOTE_ADDR` không phải loopback, mọi header
      `CF-Connecting-IP`, `X-Forwarded-Proto` và `CF-Visitor` đều bị bỏ qua hoàn toàn.
    - Không đọc `X-Forwarded-For` hoặc `X-Real-IP` để tránh thay đổi hành vi mặc định ở `WA-04`.
    """

    def __init__(self, wsgi_app: Callable[..., Iterable[bytes]]) -> None:
        self.wsgi_app = wsgi_app

    def __call__(self, environ: dict, start_response: Callable[..., object]) -> Iterable[bytes]:
        peer_ip = (environ.get("REMOTE_ADDR") or "").strip()
        if peer_ip in _LOOPBACK_PEERS:
            cf_ip_raw = (environ.get("HTTP_CF_CONNECTING_IP") or "").strip()
            if cf_ip_raw:
                try:
                    environ["REMOTE_ADDR"] = str(ipaddress.ip_address(cf_ip_raw))
                except ValueError:
                    pass

            xf_proto = (environ.get("HTTP_X_FORWARDED_PROTO") or "").split(",", 1)[0].strip().lower()
            cf_visitor = (environ.get("HTTP_CF_VISITOR") or "").replace(" ", "").lower()
            if xf_proto == "https" or '"scheme":"https"' in cf_visitor:
                environ["wsgi.url_scheme"] = "https"

        return self.wsgi_app(environ, start_response)
