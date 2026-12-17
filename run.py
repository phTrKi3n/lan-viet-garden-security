"""Điểm khởi chạy ứng dụng Flask (mặc định Waitress WSGI an toàn, debug=False)."""
from __future__ import annotations

import os
from dotenv import load_dotenv

load_dotenv()

from flask_app import create_app
from flask_app.security.web_hardening import QuietRequestHandler, SERVER_HEADER

app = create_app()

_FALSE = frozenset({"0", "false", "no", "off"})


def serve_app(flask_app, host: str, port: int) -> None:
    """Chạy bằng Waitress WSGI (mặc định) hoặc fallback Werkzeug đã ẩn Server/tắt debug."""
    use_waitress = os.environ.get("USE_WAITRESS", "1").strip().lower() not in _FALSE
    if use_waitress:
        from waitress import serve

        threads = max(1, int(os.environ.get("WAITRESS_THREADS", "8")))
        max_body = int(flask_app.config["MAX_CONTENT_LENGTH"])
        serve(
            flask_app,
            host=host,
            port=port,
            ident=SERVER_HEADER,
            max_request_body_size=max_body,
            channel_timeout=30,
            threads=threads,
        )
        return
    # WB-01 (TV1): không lộ phiên bản Werkzeug/Python trong header Server.
    flask_app.run(host=host, port=port, debug=False, request_handler=QuietRequestHandler)


if __name__ == "__main__":
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    serve_app(app, host, port)
