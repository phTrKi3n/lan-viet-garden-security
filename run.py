"""Điểm khởi chạy ứng dụng Flask (chế độ an toàn mặc định debug=False)."""
from __future__ import annotations

import os
from dotenv import load_dotenv

from flask_app import create_app

load_dotenv()

app = create_app()

if __name__ == "__main__":
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    app.run(host=host, port=port, debug=False)
