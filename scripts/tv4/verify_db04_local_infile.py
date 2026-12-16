"""DB-04 (TV4): kiểm chứng tính năng LOAD DATA LOCAL INFILE bị tắt ở CẢ máy chủ MySQL và thư viện kết nối.

Cách kiểm:
1. Đọc giá trị hiệu lực ``@@GLOBAL.local_infile`` và nguồn đặt giá trị (performance_schema.variables_info).
2. Ma trận 2x2 (máy chủ bật/tắt x client bật/tắt) trên bảng TẠM của root, kèm phép đối chứng:
   chỉ khi CẢ HAI phía bật thì lệnh mới chạy được -> chứng minh mỗi lớp tự nó đủ chặn.
3. Thử bằng đúng kết nối của ứng dụng (flask_app.db._default_connector) khi máy chủ tắt và khi máy chủ
   tạm bật: cả hai đều phải bị từ chối.
4. Trả máy chủ về local_infile=0 và kiểm tra lại.
5. Dữ liệu mẫu khởi tạo được khi LOCAL INFILE tắt: đếm bản ghi + rà db/init không dùng LOAD DATA.

Chạy:  python scripts/tv4/verify_db04_local_infile.py           (đầy đủ)
       python scripts/tv4/verify_db04_local_infile.py --status  (chỉ đọc trạng thái, không bật/tắt gì)
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import tempfile
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import pymysql

from scripts.tv4.common import REPO_ROOT, app_connect, root_connect, use_utf8_stdout

EXPECTED_SEED = {"products": 8, "users": 2, "orders": 3, "order_items": 4}


def server_status() -> dict[str, str]:
    with root_connect() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT @@GLOBAL.local_infile AS local_infile, @@GLOBAL.secure_file_priv AS secure_file_priv, "
            "VERSION() AS version"
        )
        row = cur.fetchone()
        cur.execute(
            "SELECT VARIABLE_SOURCE AS source FROM performance_schema.variables_info "
            "WHERE VARIABLE_NAME = 'local_infile'"
        )
        src = cur.fetchone() or {"source": "?"}
    return {
        "local_infile": str(row["local_infile"]),
        "source": str(src["source"]),
        "secure_file_priv": str(row["secure_file_priv"]),
        "version": str(row["version"]),
    }


def _probe_file() -> str:
    handle = tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8")
    handle.write("db04_probe,1\n")
    handle.close()
    return handle.name


def try_load_root(client_local_infile: bool) -> tuple[bool, str]:
    """LOAD DATA LOCAL vào bảng TẠM của phiên root (không chạm dữ liệu thật)."""
    path = _probe_file()
    try:
        with root_connect(local_infile=client_local_infile) as conn, conn.cursor() as cur:
            cur.execute("CREATE TEMPORARY TABLE tv4_infile_probe (event VARCHAR(32), n INT)")
            cur.execute(
                "LOAD DATA LOCAL INFILE %s INTO TABLE tv4_infile_probe FIELDS TERMINATED BY ','",
                (Path(path).as_posix(),),
            )
            cur.execute("SELECT COUNT(*) AS n FROM tv4_infile_probe")
            return True, f"LOADED rows={cur.fetchone()['n']}"
    except pymysql.MySQLError as exc:
        return False, f"error {exc.args[0]}: {exc.args[1]}"
    finally:
        os.unlink(path)


def try_load_app() -> tuple[bool, str]:
    """LOAD DATA LOCAL bằng đúng kết nối của ứng dụng Flask (tài khoản lanviet_app)."""
    path = _probe_file()
    try:
        with app_connect() as conn, conn.cursor() as cur:
            cur.execute(
                "LOAD DATA LOCAL INFILE %s INTO TABLE audit_log FIELDS TERMINATED BY ',' (event, created_at)",
                (Path(path).as_posix(),),
            )
            return True, "LOADED (KHÔNG mong đợi)"
    except pymysql.MySQLError as exc:
        return False, f"error {exc.args[0]}: {exc.args[1]}"
    finally:
        os.unlink(path)


def set_server_local_infile(value: int) -> None:
    with root_connect() as conn, conn.cursor() as cur:
        cur.execute("SET GLOBAL local_infile = %s", (int(value),))


def seed_counts() -> dict[str, int]:
    counts = {}
    with root_connect() as conn, conn.cursor() as cur:
        for table in EXPECTED_SEED:
            cur.execute(f"SELECT COUNT(*) AS n FROM `{table}`")  # tên bảng là hằng nội bộ
            counts[table] = int(cur.fetchone()["n"])
    return counts


def init_scripts_use_load_data() -> list[str]:
    offenders = []
    for path in sorted((REPO_ROOT / "db" / "init").glob("*.sql")):
        if re.search(r"LOAD\s+DATA", path.read_text(encoding="utf-8"), re.IGNORECASE):
            offenders.append(path.name)
    return offenders


def run_full() -> tuple[bool, list[str]]:
    lines: list[str] = []
    ok = True

    def check(cond: bool, label: str, detail: str) -> None:
        nonlocal ok
        ok = ok and cond
        lines.append(f"[{'PASS' if cond else 'FAIL'}] {label}: {detail}")

    before = server_status()
    lines.append(
        f"MySQL {before['version']} | @@GLOBAL.local_infile={before['local_infile']} "
        f"(nguồn: {before['source']}) | secure_file_priv={before['secure_file_priv']}"
    )
    check(before["local_infile"] == "0", "Máy chủ tắt local_infile", f"giá trị hiệu lực = {before['local_infile']}")

    lines.append("")
    lines.append("Ma trận kiểm thử (root, bảng TẠM):  máy chủ x client -> kết quả")
    matrix = []
    app_results = []
    try:
        for server_on in (0, 1):
            set_server_local_infile(server_on)
            for client_on in (False, True):
                loaded, detail = try_load_root(client_on)
                expect_loaded = bool(server_on) and client_on
                matrix.append((server_on, client_on, loaded, expect_loaded, detail))
            app_results.append((server_on, *try_load_app()))
    finally:
        set_server_local_infile(0)

    for server_on, client_on, loaded, expect_loaded, detail in matrix:
        label = f"  máy chủ={'BẬT' if server_on else 'TẮT'} x client={'BẬT' if client_on else 'TẮT'}"
        check(loaded == expect_loaded, label, f"{'cho phép' if loaded else 'TỪ CHỐI'} ({detail})")
    lines.append("")
    lines.append("Kết nối của ứng dụng Flask (flask_app.db._default_connector, tài khoản lanviet_app):")
    for server_on, app_loaded, app_detail in app_results:
        check(not app_loaded, f"  máy chủ local_infile={server_on}", f"{'cho phép' if app_loaded else 'TỪ CHỐI'} ({app_detail})")

    after = server_status()
    lines.append("")
    check(after["local_infile"] == "0", "Đã trả máy chủ về local_infile=0", f"giá trị hiện tại = {after['local_infile']}")

    counts = seed_counts()
    check(
        all(counts[t] >= n for t, n in EXPECTED_SEED.items()),
        "Dữ liệu mẫu khởi tạo khi LOCAL INFILE tắt",
        ", ".join(f"{t}={n}" for t, n in counts.items()),
    )
    offenders = init_scripts_use_load_data()
    check(not offenders, "db/init/*.sql không dùng LOAD DATA", "không có" if not offenders else ", ".join(offenders))
    return ok, lines


def main() -> int:
    use_utf8_stdout()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--status", action="store_true", help="chỉ đọc trạng thái hiện tại")
    args = parser.parse_args()
    if args.status:
        status = server_status()
        print(
            f"MySQL {status['version']} | @@GLOBAL.local_infile={status['local_infile']} "
            f"(nguồn: {status['source']}) | secure_file_priv={status['secure_file_priv']}"
        )
        return 0 if status["local_infile"] == "0" else 1
    ok, lines = run_full()
    print("\n".join(lines))
    print("DB04_LOCAL_INFILE_CHECKS_PASSED" if ok else "DB04_LOCAL_INFILE_CHECKS_FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
