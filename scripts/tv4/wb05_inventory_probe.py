"""WB-05 (TV4): (1) kiểm kê những gì máy chủ Web phục vụ, (2) dò HTTP thật bằng tệp mẫu nhạy cảm.

Phần dò dùng http.client để gửi NGUYÊN VĂN đường dẫn (không chuẩn hóa '../' như trình duyệt), đặt tệp mẫu có
chuỗi đánh dấu vào logs/, backups/ và cả vào static/ (giả lập sơ suất) rồi kiểm tra không tệp nào bị trả về.

Chạy:  python scripts/tv4/wb05_inventory_probe.py --inventory-only
       python scripts/tv4/wb05_inventory_probe.py --base http://127.0.0.1:5000   (máy chủ đang chạy)
"""
from __future__ import annotations

import argparse
import http.client
import sys
import urllib.parse
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.tv4.common import REPO_ROOT, use_utf8_stdout

MARKER = "WB05_PROBE_MARKER_7f3a"
LEAK_SIGNS = (MARKER, "FLASK_SECRET_KEY", "MYSQL_ROOT_PASSWORD", "CREATE TABLE", "-- MySQL dump", "def create_app")

PROBE_FILES = {
    "logs/wb05_probe.log": f"{MARKER} log mẫu\n",
    "backups/wb05_probe.sql": f"-- MySQL dump {MARKER}\nCREATE TABLE x (id INT);\n",
    "flask_app/static/wb05_probe.bak": f"{MARKER} bản backup lỡ chép vào static\n",
    "flask_app/static/.wb05_probe": f"{MARKER} dotfile lỡ chép vào static\n",
    "flask_app/static/css/wb05_probe.sql": f"-- MySQL dump {MARKER}\n",
}

# (đường dẫn gửi nguyên văn, mã mong đợi, mô tả)
PROBES = [
    ("/static/css/global.css", 200, "Tệp công khai hợp lệ"),
    ("/static/favicon.svg", 200, "Tệp công khai hợp lệ"),
    ("/static/", 404, "Không liệt kê thư mục static"),
    ("/static/css/", 404, "Không liệt kê thư mục con"),
    ("/.env", 404, "Tệp cấu hình bí mật ở gốc repo"),
    ("/.env.flask.example", 404, "Tệp cấu hình mẫu"),
    ("/static/../.env", 404, "Path traversal ../"),
    ("/static/%2e%2e/.env", 404, "Path traversal mã hóa %2e%2e"),
    ("/static/..%2f.env", 404, "Path traversal mã hóa %2f"),
    ("/static/..%5c.env", 404, "Path traversal dấu \\ (Windows)"),
    ("/static/../../run.py", 404, "Đọc mã nguồn qua traversal"),
    ("/logs/wb05_probe.log", 404, "Log ứng dụng"),
    ("/logs/app.log", 404, "Log ứng dụng"),
    ("/static/../../logs/wb05_probe.log", 404, "Log qua traversal"),
    ("/backups/wb05_probe.sql", 404, "Bản sao lưu"),
    ("/static/../../backups/wb05_probe.sql", 404, "Bản sao lưu qua traversal"),
    ("/flask_app/config.py", 404, "Mã nguồn cấu hình"),
    ("/config.py", 404, "Mã nguồn cấu hình"),
    ("/run.py", 404, "Mã nguồn điểm chạy"),
    ("/templates/base.html", 404, "Template gốc"),
    ("/static/../templates/base.html", 404, "Template qua traversal"),
    ("/db/init/01_schema.sql", 404, "Script schema"),
    ("/docker-compose.yml", 404, "Cấu hình triển khai"),
    ("/.git/config", 404, "Thư mục .git"),
    ("/static/wb05_probe.bak", 404, "Tệp .bak lỡ nằm trong static"),
    ("/static/.wb05_probe", 404, "Dotfile lỡ nằm trong static"),
    ("/static/css/wb05_probe.sql", 404, "Tệp .sql lỡ nằm trong static"),
]


def inventory() -> list[str]:
    from flask_app import create_app

    app = create_app({"TESTING": True})
    static_dir = Path(app.static_folder).resolve()
    lines = ["Các route của ứng dụng (app.url_map):"]
    for rule in sorted(app.url_map.iter_rules(), key=lambda r: r.rule):
        methods = ",".join(sorted(m for m in rule.methods if m not in ("HEAD", "OPTIONS")))
        kind = "PHỤC VỤ TỆP từ flask_app/static" if rule.endpoint == "static" else "route động (HTML/JSON)"
        lines.append(f"  {rule.rule:<36} {methods:<10} {rule.endpoint:<28} {kind}")
    file_rules = [r.rule for r in app.url_map.iter_rules() if r.endpoint == "static"]
    lines.append(f"=> Số route phục vụ tệp tĩnh: {len(file_rules)} ({', '.join(file_rules)})")
    lines.append("")
    lines.append(f"Thư mục công khai duy nhất: {static_dir.relative_to(REPO_ROOT).as_posix()}/")
    for path in sorted(static_dir.rglob("*")):
        if path.is_file():
            lines.append(f"  [CÔNG KHAI] /static/{path.relative_to(static_dir).as_posix()}")
    lines.append("")
    def shown(raw: str) -> str:
        path = Path(raw).resolve()
        return path.relative_to(REPO_ROOT).as_posix() + "/" if REPO_ROOT in path.parents else str(path)

    lines.append("Vị trí KHÔNG được phục vụ (ngoài webroot):")
    for name, note in (
        (".env", "cấu hình bí mật (gitignore)"),
        ("logs/", f"log ứng dụng, LOG_DIR = {shown(app.config['LOG_DIR'])}"),
        ("backups/", f"bản sao lưu, BACKUP_DIR = {shown(app.config['BACKUP_DIR'])}"),
        ("flask_app/*.py", "mã nguồn"),
        ("flask_app/templates/", "template Jinja2 (chỉ render phía máy chủ)"),
        ("db/", "schema, dữ liệu mẫu, phân quyền"),
        ("scripts/", "script vận hành"),
        ("docker-compose.yml", "cấu hình triển khai"),
    ):
        lines.append(f"  [ẨN] {name:<22} {note}")
    return lines


def _get(base: str, raw_path: str) -> tuple[int, str, bytes]:
    parsed = urllib.parse.urlsplit(base)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=10)
    try:
        conn.putrequest("GET", raw_path, skip_accept_encoding=True)
        conn.putheader("User-Agent", "wb05-probe")
        conn.endheaders()
        resp = conn.getresponse()
        return resp.status, resp.getheader("Content-Type", ""), resp.read()
    finally:
        conn.close()


def probe(base: str, keep: bool = False) -> tuple[bool, list[str]]:
    created = []
    for rel, content in PROBE_FILES.items():
        path = REPO_ROOT / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        created.append(path)
    lines = [f"Dò HTTP vào {base} (gửi nguyên văn đường dẫn, không chuẩn hóa):",
             f"  {'#':>2}  {'Đường dẫn':<38} {'Mong đợi':>8} {'Thực tế':>8}  {'Rò rỉ':<5}  KQ   Mô tả"]
    ok = True
    try:
        for i, (raw_path, expected, note) in enumerate(PROBES, 1):
            status, ctype, body = _get(base, raw_path)
            text = body.decode("utf-8", errors="ignore")
            leaked = any(sign in text for sign in LEAK_SIGNS)
            passed = status == expected and not leaked
            ok = ok and passed
            lines.append(
                f"  {i:>2}  {raw_path:<38} {expected:>8} {status:>8}  {'CÓ' if leaked else 'không':<5}  "
                f"{'OK' if passed else 'LỖI'}  {note}"
            )
    finally:
        if not keep:
            for path in created:
                path.unlink(missing_ok=True)
    lines.append(f"=> {sum(1 for _ in PROBES)} phép dò, tệp mẫu chứa chuỗi đánh dấu {MARKER} "
                 f"{'đã xóa sau khi dò' if not keep else 'được giữ lại'}")
    return ok, lines


def main() -> int:
    use_utf8_stdout()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", default="http://127.0.0.1:5000")
    parser.add_argument("--inventory-only", action="store_true")
    parser.add_argument("--keep-probe-files", action="store_true")
    args = parser.parse_args()
    print("\n".join(inventory()))
    if args.inventory_only:
        return 0
    print()
    ok, lines = probe(args.base, keep=args.keep_probe_files)
    print("\n".join(lines))
    print("WB05_HTTP_PROBE_PASSED" if ok else "WB05_HTTP_PROBE_FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
