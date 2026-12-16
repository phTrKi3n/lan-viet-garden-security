"""Chạy toàn bộ kiểm tra của TV4 trên bản demo và ghi bằng chứng vào docs/tv4/evidence/.

Yêu cầu: `docker compose up -d` đã chạy, .env có FLASK_SECRET_KEY thật + BACKUP_ENCRYPTION_KEY, venv đã cài requirements.
Script tự khởi động Flask (run.py) để dò HTTP rồi tự tắt đúng tiến trình đó.

Chạy:  python scripts/tv4/run_all_checks.py
"""
from __future__ import annotations

import datetime as dt
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cryptography.fernet import Fernet

from scripts.tv4.common import CONTAINER, REPO_ROOT, docker, mysql_reachable, root_connect, use_utf8_stdout

EVIDENCE = REPO_ROOT / "docs" / "tv4" / "evidence"
PY = sys.executable
ENV = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONPATH": str(REPO_ROOT)}


def run(args: list[str], env: dict | None = None, timeout: float = 600) -> tuple[int, str]:
    try:
        proc = subprocess.run(args, cwd=REPO_ROOT, capture_output=True, env=env or ENV, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, f"(quá {timeout:.0f}s: tiến trình vẫn chạy, nghĩa là KHÔNG bị chặn)"
    text = (proc.stdout + proc.stderr).decode("utf-8", errors="replace").replace("\r\n", "\n")
    return proc.returncode, text.replace(str(REPO_ROOT) + os.sep, "").replace(str(REPO_ROOT), ".")


def save(name: str, text: str) -> None:
    (EVIDENCE / name).write_text(text.rstrip() + "\n", encoding="utf-8")


def wait_mysql(timeout: float = 90) -> None:
    end = time.time() + timeout
    while time.time() < end:
        if mysql_reachable():
            return
        time.sleep(2)
    raise SystemExit("MySQL không sẵn sàng")


def step_entrypoint() -> bool:
    logs = docker("logs", CONTAINER, check=False)
    text = (logs.stdout + logs.stderr).decode("utf-8", errors="replace").splitlines()
    keep = [ln for ln in text if "[Entrypoint]" in ln or "ready for connections" in ln or "[ERROR]" in ln]
    save("01_mysql_entrypoint.txt", "\n".join(keep) or "(không còn log khởi tạo: volume đã có dữ liệu từ trước)")
    return not any("[ERROR]" in ln for ln in keep)


def restart_mysql() -> None:
    """Khởi động lại MySQL: mọi SET GLOBAL tạm thời mất, giá trị lấy lại từ cờ dòng lệnh của compose."""
    docker("compose", "restart", "mysql", check=False)
    time.sleep(3)
    wait_mysql()


def step_db04() -> bool:
    restart_mysql()  # bắt đầu từ trạng thái sạch (nguồn COMMAND_LINE)
    code, out = run([PY, "scripts/tv4/verify_db04_local_infile.py"])
    restart_mysql()
    code2, status = run([PY, "scripts/tv4/verify_db04_local_infile.py", "--status"])
    out += (
        "\n=== Sau 'docker compose restart mysql' (giá trị lấy lại từ cờ --local-infile=0 trong docker-compose.yml) ===\n"
        + status
    )
    save("db04_local_infile.txt", out)
    return code == 0 and code2 == 0 and "COMMAND_LINE" in status


def step_db09() -> bool:
    code, out = run([PY, "scripts/tv4/check_mysql_version.py", "--online"])
    save("db09_version_check.txt", out)
    return code in (0, 2)


def step_backup() -> bool:
    code, out = run([PY, "scripts/tv4/backup_restore.py", "drill"])
    save("backup_restore_drill.txt", out)
    return code == 0


def step_backup_integrity() -> bool:
    from scripts.tv4 import backup_restore as br

    latest = sorted(br.backup_dir().glob("*.sql.enc"))[-1]
    rel = latest.relative_to(REPO_ROOT).as_posix()
    lines = [f"Bản sao lưu: {rel}", "", f"(a) python scripts/tv4/backup_restore.py verify {rel}"]
    code_a, out = run([PY, "scripts/tv4/backup_restore.py", "verify", str(latest)])
    lines.append(out.rstrip())
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / latest.name
        shutil.copy(latest, copy)
        shutil.copy(f"{latest}.sha256", f"{copy}.sha256")
        data = bytearray(copy.read_bytes())
        data[100] ^= 0x01
        copy.write_bytes(bytes(data))
        code_b, out = run([PY, "scripts/tv4/backup_restore.py", "verify", str(copy)])
        lines += ["", "(b) Bản sao bị sửa 1 byte (vị trí 100):", out.strip().replace(tmp, "<thư mục tạm>") + f"   [exit={code_b}]"]
        shutil.copy(latest, copy)
        env = {**ENV, "BACKUP_ENCRYPTION_KEY": Fernet.generate_key().decode()}
        code_c, out = run([PY, "scripts/tv4/backup_restore.py", "verify", str(copy)], env=env)
        lines += ["", "(c) Bản nguyên vẹn nhưng dùng SAI khóa BACKUP_ENCRYPTION_KEY:", out.strip() + f"   [exit={code_c}]"]
    raw = latest.read_bytes()
    lines += [
        "",
        f"(d) 60 byte đầu của tệp .enc: {raw[:60].decode('ascii', errors='replace')}",
        f"    Có chuỗi rõ 'INSERT INTO' / 'CREATE TABLE' trong tệp? {b'INSERT INTO' in raw or b'CREATE TABLE' in raw}",
        "",
        f"(e) Manifest {rel}.json:",
        Path(f"{latest}.json").read_text(encoding="utf-8"),
    ]
    save("backup_integrity_checks.txt", "\n".join(lines))
    return code_a == 0 and code_b != 0 and code_c != 0 and b"INSERT INTO" not in raw


def step_wb05() -> bool:
    started_ms = int(time.time() * 1000)
    log_file = REPO_ROOT / "logs" / "app.log"
    log_offset = log_file.stat().st_size if log_file.exists() else 0
    server = subprocess.Popen([PY, "run.py"], cwd=REPO_ROOT, env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(40):
            try:
                urllib.request.urlopen("http://127.0.0.1:5000/static/favicon.svg", timeout=2)
                break
            except OSError:
                time.sleep(0.5)
        code, out = run([PY, "scripts/tv4/wb05_inventory_probe.py", "--base", "http://127.0.0.1:5000"])
        save("wb05_inventory_probe.txt", out)
    finally:
        server.terminate()
        server.wait(timeout=10)

    lines = ["=== logs/app.log (ngoài webroot): dòng sinh ra trong lần dò này ==="]
    with open(log_file, encoding="utf-8") as fh:
        fh.seek(log_offset)
        new = [ln.rstrip() for ln in fh if "WB-05 blocked" in ln or " HTTP " in ln]
    lines += new[:14] + [f"... tổng: {sum(' HTTP 4' in ln for ln in new)} dòng HTTP 4xx, "
                         f"{sum('WB-05 blocked' in ln for ln in new)} dòng WB-05 blocked"]
    lines += ["", "=== audit_log (MySQL): sự kiện static_sensitive_blocked trong lần dò này ==="]
    with root_connect() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT id, event, details FROM audit_log WHERE event = 'static_sensitive_blocked' AND created_at >= %s "
            "ORDER BY id",
            (started_ms,),
        )
        rows = cur.fetchall()
    lines += [f"  #{r['id']} {r['event']} {r['details']}" for r in rows]

    guard_ok = True
    for title, extra in (
        ("FLASK_SECRET_KEY là giá trị mẫu", {"FLASK_SECRET_KEY": "replace-with-32-byte-random-hex"}),
        ("LOG_DIR/BACKUP_DIR đặt trong flask_app/static", {"LOG_DIR": "flask_app/static/logs",
                                                          "BACKUP_DIR": "flask_app/static/backups"}),
    ):
        rc, out = run([PY, "run.py"], env={**ENV, **extra}, timeout=20)
        tail = [ln for ln in out.splitlines() if ln.startswith(("RuntimeError", " - "))]
        guard_ok = guard_ok and rc != 0 and bool(tail)
        lines += ["", f"=== Khởi động khi {title} -> exit={rc} (ứng dụng từ chối chạy) ==="] + tail
    save("wb05_logs_audit_startup_guard.txt", "\n".join(lines))
    return code == 0 and len(rows) >= 10 and guard_ok


def step_pytest() -> bool:
    code, out = run([PY, "-m", "pytest", "-v", "-rs", "-p", "no:cacheprovider"])
    save("pytest_all.txt", out)
    restart_mysql()  # test DB-04 trên MySQL thật có bật/tắt tạm local_infile -> trả về cấu hình gốc
    return code == 0 and " skipped" not in out.splitlines()[-1]


def main() -> int:
    use_utf8_stdout()
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    wait_mysql()
    steps = [
        ("MySQL khởi tạo schema + dữ liệu mẫu", step_entrypoint),
        ("DB-04 LOCAL INFILE tắt 2 phía", step_db04),
        ("DB-09 phiên bản 8.4 LTS đã khóa + đối chiếu bản vá", step_db09),
        ("Sao lưu mã hóa + diễn tập phục hồi", step_backup),
        ("Toàn vẹn bản sao lưu (sửa byte / sai khóa)", step_backup_integrity),
        ("WB-05 kiểm kê + dò HTTP + log/audit + chặn khởi động", step_wb05),
        ("pytest toàn bộ (gồm mysql_live)", step_pytest),
    ]
    summary = [f"TV4 · chạy lúc {dt.datetime.now().isoformat(timespec='seconds')}"]
    all_ok = True
    for title, func in steps:
        ok = func()
        all_ok = all_ok and ok
        summary.append(f"[{'ĐẠT' if ok else 'LỖI'}] {title}")
        print(summary[-1], flush=True)
    summary.append("TV4_ALL_CHECKS_PASSED" if all_ok else "TV4_SOME_CHECKS_FAILED")
    save("00_SUMMARY.txt", "\n".join(summary))
    print(summary[-1])
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
