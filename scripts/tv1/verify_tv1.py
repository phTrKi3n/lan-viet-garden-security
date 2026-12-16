#!/usr/bin/env python3
"""TV1 · kiểm chứng LIVE WB-01, DB-05, DB-10 trên môi trường demo (docker compose + Flask thật).

Yêu cầu môi trường (không có giá trị mặc định cho bí mật):
- MySQL của docker-compose.yml đang chạy (container lanviet-mysql-84), đã provision tài khoản dự án.
- MYSQL_HOST, MYSQL_PORT, MYSQL_DATABASE, MYSQL_SSL_CA
- MYSQL_APP_USER/MYSQL_APP_PASSWORD (tài khoản ứng dụng) và MYSQL_ADMIN_USER/MYSQL_ADMIN_PASSWORD
  (chỉ để đọc trạng thái máy chủ; không đưa vào tiến trình Flask).

Ví dụ:
    python scripts/tv1/verify_tv1.py --restart > docs/tv1/evidence/verify_tv1.txt

Không in mật khẩu/khóa. Mã thoát 0 khi mọi phép kiểm ĐẠT.
"""
from __future__ import annotations

import argparse
import datetime as dt
import http.cookiejar
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import closing
from pathlib import Path
from typing import Callable

import pymysql

from tv1_common import CONTAINER, DATABASE, HOST, PORT, PROJECT_ACCOUNTS, REPO_ROOT, connect, docker, utf8_console

CONF_PATH = "/etc/mysql/conf.d/lanviet-mysqld.cnf"
# Giá trị hiệu lực mong đợi -> phải đến từ file cấu hình tập trung (VARIABLE_PATH).
EXPECTED_FROM_CONF = {
    "skip_name_resolve": "ON",
    "max_connections": "60",
    "max_connect_errors": "10",
    "max_allowed_packet": "16777216",
    "wait_timeout": "600",
    "require_secure_transport": "ON",
    "tls_version": "TLSv1.2,TLSv1.3",
    "ssl_ca": "/etc/mysql/tls/ca.pem",
    "ssl_cert": "/etc/mysql/tls/server-cert.pem",
    "ssl_key": "/etc/mysql/tls/server-key.pem",
    "default_table_encryption": "ON",
    "table_encryption_privilege_check": "ON",
    "innodb_redo_log_encrypt": "ON",
    "innodb_undo_log_encrypt": "ON",
    "binlog_encryption": "ON",
}
# local_infile cũng được TV4 đặt bằng cờ dòng lệnh trong compose (DB-04): chấp nhận cả hai nguồn.
EXPECTED_ANY_SOURCE = {"local_infile": "OFF"}

DEMO_LOGIN = ("an.nguyen@demo.local", "LanViet@An2026!")  # tài khoản demo công khai trong README-NHOM

RESULTS: list[tuple[str, bool]] = []


def check(code: str, title: str, fn: Callable[[], str]) -> bool:
    try:
        detail = fn()
        ok = True
    except Exception as exc:  # in lý do, không in bí mật
        detail = f"{type(exc).__name__}: {exc}"
        ok = False
    RESULTS.append((code, ok))
    print(f"[{'ĐẠT' if ok else 'KHÔNG ĐẠT'}] {code} · {title}")
    for line in str(detail).splitlines():
        print(f"        {line}")
    return ok


def info(code: str, title: str, detail: str) -> None:
    print(f"[THÔNG TIN] {code} · {title}")
    for line in detail.splitlines():
        print(f"        {line}")


# ---------------------------------------------------------------------------
# DB-05 · cấu hình MySQL tập trung + giới hạn mạng
# ---------------------------------------------------------------------------


def db05_effective_config() -> str:
    names = list(EXPECTED_FROM_CONF) + list(EXPECTED_ANY_SOURCE)
    placeholders = ", ".join(["%s"] * len(names))
    with closing(connect("admin", database=None)) as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT i.VARIABLE_NAME AS name, g.VARIABLE_VALUE AS value, i.VARIABLE_SOURCE AS source, "
            "i.VARIABLE_PATH AS path FROM performance_schema.variables_info i "
            "JOIN performance_schema.global_variables g ON g.VARIABLE_NAME = i.VARIABLE_NAME "
            f"WHERE i.VARIABLE_NAME IN ({placeholders}) ORDER BY i.VARIABLE_NAME",
            names,
        )
        rows = {r["name"]: r for r in cur.fetchall()}
    lines, bad = [], []
    for name in names:
        row = rows.get(name)
        if row is None:
            bad.append(f"{name}: không có")
            continue
        expected = EXPECTED_FROM_CONF.get(name) or EXPECTED_ANY_SOURCE[name]
        origin = row["path"] or row["source"]
        lines.append(f"{name} = {row['value']}  ({origin})")
        if str(row["value"]) != expected:
            bad.append(f"{name}={row['value']} (mong đợi {expected})")
        if name in EXPECTED_FROM_CONF and row["path"] != CONF_PATH:
            bad.append(f"{name} không lấy từ {CONF_PATH} (nguồn {origin})")
    if bad:
        raise AssertionError("; ".join(bad))
    return "\n".join(lines)


def db05_xprotocol_off() -> str:
    with closing(connect("admin", database=None)) as conn, conn.cursor() as cur:
        cur.execute("SELECT PLUGIN_STATUS FROM information_schema.PLUGINS WHERE PLUGIN_NAME = 'mysqlx'")
        row = cur.fetchone()
    status = row["PLUGIN_STATUS"] if row else "NOT LOADED"
    if status == "ACTIVE":
        raise AssertionError("X Plugin đang ACTIVE")
    listening = docker("exec", CONTAINER, "sh", "-c", "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null")
    # Cổng ở dạng hex trong /proc/net/tcp; 33060 = 0x8124, trạng thái LISTEN = 0A.
    open_x = [ln for ln in listening.splitlines() if ":8124 " in ln and " 0A " in ln]
    if open_x:
        raise AssertionError("cổng 33060 đang LISTEN trong container")
    with socket.socket() as s:
        s.settimeout(1.5)
        reachable = s.connect_ex(("127.0.0.1", 33060)) == 0
    if reachable:
        raise AssertionError("127.0.0.1:33060 vẫn kết nối được từ máy host")
    return f"mysqlx plugin = {status}; không có socket LISTEN :33060 trong container; host:33060 đóng"


def db05_port_binding() -> str:
    mapping = docker("port", CONTAINER)
    lines = [ln for ln in mapping.splitlines() if ln.strip()]
    if not lines:
        raise AssertionError("container không publish cổng nào")
    for ln in lines:
        host_part = ln.split("->", 1)[1].strip()
        if not host_part.startswith("127.0.0.1:"):
            raise AssertionError(f"cổng publish ra ngoài loopback: {ln}")
    return "\n".join(lines)


def db05_config_file_protected() -> str:
    stat = docker("exec", CONTAINER, "stat", "-c", "%a %U:%G %n", CONF_PATH,
                  "/etc/mysql/tls/server-key.pem", "/etc/mysql/tls/server-cert.pem")
    perms = {ln.split()[2]: ln.split()[0] for ln in stat.splitlines()}
    if perms.get(CONF_PATH) != "444" or perms.get("/etc/mysql/tls/server-key.pem") != "400":
        raise AssertionError(f"quyền file không đúng: {perms}")
    proc = subprocess.run(["docker", "logs", CONTAINER], capture_output=True, text=True, errors="replace")
    logs = proc.stdout + proc.stderr
    if re.search(r"World-writable config file", logs):
        raise AssertionError("log mysqld có cảnh báo World-writable config file (cấu hình bị bỏ qua)")
    return stat + "\nlog mysqld: không có cảnh báo 'World-writable config file ... is ignored'"


def db05_app_connection() -> str:
    with closing(connect("app")) as conn, conn.cursor() as cur:
        cur.execute("SELECT CURRENT_USER() AS account, COUNT(*) AS n FROM products")
        row = cur.fetchone()
    if not str(row["account"]).startswith("lanviet_app@") or row["n"] <= 0:
        raise AssertionError(f"kết nối ứng dụng bất thường: {row}")
    return f"CURRENT_USER={row['account']}, SELECT products -> {row['n']} dòng"


def wait_healthy(timeout: float = 120.0) -> str:
    deadline = time.time() + timeout
    status = ""
    while time.time() < deadline:
        status = docker("inspect", "-f", "{{.State.Health.Status}}", CONTAINER, check=False)
        if status == "healthy":
            # healthcheck dùng socket nội bộ; chờ thêm tới khi tài khoản ứng dụng kết nối TCP+TLS được.
            try:
                db05_app_connection()
                return status
            except Exception:
                pass
        time.sleep(2)
    raise TimeoutError(f"container chưa sẵn sàng (health={status})")


# ---------------------------------------------------------------------------
# DB-10 · dữ liệu trên đường truyền
# ---------------------------------------------------------------------------


def db10_app_session_tls() -> str:
    with closing(connect("app")) as conn, conn.cursor() as cur:
        cur.execute("SHOW SESSION STATUS WHERE Variable_name IN ('Ssl_version', 'Ssl_cipher')")
        status = {r["Variable_name"]: r["Value"] for r in cur.fetchall()}
    if status.get("Ssl_version") not in {"TLSv1.2", "TLSv1.3"} or not status.get("Ssl_cipher"):
        raise AssertionError(f"phiên ứng dụng không dùng TLS: {status}")
    return f"Ssl_version={status['Ssl_version']}, Ssl_cipher={status['Ssl_cipher']} (xác minh CA + tên máy chủ)"


def db10_plaintext_rejected() -> str:
    # Lưu ý: PyMySQL không có tham số TLS vẫn tự nâng lên TLS KHÔNG xác minh (giống ssl-mode=PREFERRED),
    # nên phải tắt TLS tường minh để mô phỏng client gửi dạng rõ.
    # - Tài khoản quản trị (không đặt REQUIRE SSL): chặn bởi require_secure_transport=ON -> 3159.
    # - Tài khoản dự án (REQUIRE SSL): chặn ngay ở bước xác thực -> 1045.
    lines = []
    for account, allowed in (("admin", {3159}), ("app", {1045, 3159})):
        try:
            conn = connect(account, database=None, tls={"ssl_disabled": True})
        except pymysql.err.OperationalError as exc:
            if exc.args[0] not in allowed:
                raise AssertionError(f"{account}: bị từ chối nhưng sai mã lỗi: {exc.args}") from None
            lines.append(f"{account} tắt TLS (ssl_disabled=True) -> từ chối {exc.args[0]}: {exc.args[1]}")
            continue
        conn.close()
        raise AssertionError(f"{account}: kết nối không mã hóa vẫn được chấp nhận")
    return "\n".join(lines)


def db10_wrong_ca_rejected() -> str:
    """CA lạ (không phải CA dự án) -> client phải từ chối chứng chỉ máy chủ (chống giả mạo/MITM)."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from gen_mysql_tls import build_ca  # noqa: PLC0415
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415

    _key, rogue = build_ca(dt.datetime.now(dt.timezone.utc))
    with tempfile.TemporaryDirectory() as tmp:
        rogue_path = Path(tmp) / "rogue-ca.pem"
        rogue_path.write_bytes(rogue.public_bytes(serialization.Encoding.PEM))
        try:
            conn = connect("app", tls={"ssl_ca": str(rogue_path), "ssl_verify_cert": True, "ssl_verify_identity": True})
        except (pymysql.err.OperationalError, ssl.SSLError) as exc:
            text = str(exc)
            if "CERTIFICATE_VERIFY_FAILED" not in text and "certificate verify failed" not in text:
                raise AssertionError(f"bị từ chối nhưng không phải do xác minh chứng chỉ: {text[:200]}") from None
            return "CA không thuộc dự án -> client từ chối: certificate verify failed"
    conn.close()
    raise AssertionError("client chấp nhận máy chủ dù CA không khớp")


def db10_accounts_require_ssl() -> str:
    with closing(connect("admin", database=None)) as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT User, ssl_type FROM mysql.user WHERE Host = '%%' AND User IN (%s, %s, %s) ORDER BY User",
            PROJECT_ACCOUNTS,
        )
        rows = cur.fetchall()
    if not rows or any(r["ssl_type"] != "ANY" for r in rows):
        raise AssertionError(f"tài khoản chưa REQUIRE SSL: {rows}")
    return ", ".join(f"{r['User']}: REQUIRE SSL" for r in rows)


# ---------------------------------------------------------------------------
# DB-10 · dữ liệu lưu trữ
# ---------------------------------------------------------------------------


def db10_tde_state() -> str:
    with closing(connect("admin", database=None)) as conn, conn.cursor() as cur:
        cur.execute("SELECT STATUS_KEY, STATUS_VALUE FROM performance_schema.keyring_component_status")
        ks = {r["STATUS_KEY"]: r["STATUS_VALUE"] for r in cur.fetchall()}
        cur.execute(
            "SELECT NAME, ENCRYPTION FROM information_schema.INNODB_TABLESPACES "
            "WHERE NAME LIKE %s OR NAME = 'mysql' ORDER BY NAME",
            (f"{DATABASE}/%",),
        )
        spaces = cur.fetchall()
        cur.execute("SELECT @@innodb_redo_log_encrypt AS redo_enc, @@innodb_undo_log_encrypt AS undo_enc, "
                    "@@binlog_encryption AS binlog_enc")
        logs = cur.fetchone()
    if ks.get("Component_status") != "Active":
        raise AssertionError(f"keyring chưa Active: {ks}")
    plain = [s["NAME"] for s in spaces if s["ENCRYPTION"] != "Y"]
    if plain or not spaces:
        raise AssertionError(f"tablespace chưa mã hóa: {plain or 'không thấy tablespace'}")
    if not all(int(v) == 1 for v in logs.values()):
        raise AssertionError(f"log chưa mã hóa: {logs}")
    names = ", ".join(s["NAME"] for s in spaces)
    return (f"keyring {ks.get('Implementation_name')} Active, file {ks.get('Data_file')}\n"
            f"ENCRYPTION='Y': {names}\nredo/undo/binlog encryption = ON")


def db10_raw_file_proof() -> str:
    """So sánh trực tiếp file .ibd: bảng ENCRYPTION='N' lộ dữ liệu, bảng mã hóa thì không."""
    marker = f"TV1-TDE-{secrets.token_hex(6)}"
    probe_db = "tv1_tde_probe"
    with closing(connect("admin", database=None)) as conn, conn.cursor() as cur:
        try:
            cur.execute(f"DROP DATABASE IF EXISTS {probe_db}")
            cur.execute(f"CREATE DATABASE {probe_db} DEFAULT ENCRYPTION = 'N'")
            cur.execute(f"CREATE TABLE {probe_db}.plain_t (s VARCHAR(64)) ENCRYPTION = 'N'")
            cur.execute(f"CREATE TABLE {probe_db}.enc_t (s VARCHAR(64)) ENCRYPTION = 'Y'")
            cur.execute(f"INSERT INTO {probe_db}.plain_t VALUES (%s)", (marker,))
            cur.execute(f"INSERT INTO {probe_db}.enc_t VALUES (%s)", (marker,))
            # Ép InnoDB ghi trang xuống đĩa trước khi đọc file thô.
            cur.execute(f"FLUSH TABLES {probe_db}.plain_t, {probe_db}.enc_t FOR EXPORT")
            cur.execute("UNLOCK TABLES")

            def count(path: str, needle: str) -> int:
                out = docker("exec", CONTAINER, "grep", "-c", "-a", needle, path, check=False)
                return int(out or "0")

            plain_hits = count(f"/var/lib/mysql/{probe_db}/plain_t.ibd", marker)
            enc_hits = count(f"/var/lib/mysql/{probe_db}/enc_t.ibd", marker)
            user_hits = count(f"/var/lib/mysql/{DATABASE}/users.ibd", "@demo.local")
        finally:
            cur.execute(f"DROP DATABASE IF EXISTS {probe_db}")
    if plain_hits < 1:
        raise AssertionError("đối chứng thất bại: không thấy chuỗi trong bảng không mã hóa")
    if enc_hits or user_hits:
        raise AssertionError(f"lộ dữ liệu dạng rõ trong file mã hóa: enc_t={enc_hits}, users={user_hits}")
    return (f"grep chuỗi đánh dấu trong plain_t.ibd (ENCRYPTION='N', đối chứng) = {plain_hits} lần\n"
            f"grep cùng chuỗi trong enc_t.ibd (ENCRYPTION='Y') = 0 lần\n"
            f"grep '@demo.local' trong {DATABASE}/users.ibd = 0 lần (email người dùng không đọc được từ file)")


def host_disk_encryption() -> str:
    if os.name != "nt":
        return "Không tự kiểm tra trên hệ điều hành này; xác nhận thủ công (LUKS/dm-crypt) theo docs/tv1."
    meaning = {
        "0": "không hỗ trợ/không bật BitLocker", "1": "BẬT (đã mã hóa)", "2": "TẮT", "3": "đang mã hóa",
        "4": "đang giải mã", "5": "tạm dừng", "6": "BẬT (đang khóa)",
    }
    script = ("$s=New-Object -ComObject Shell.Application; foreach($d in 'C:','E:'){"
              "\"$d=\"+$s.NameSpace($d).Self.ExtendedProperty('System.Volume.BitLockerProtection')}")
    out = subprocess.run(["powershell.exe", "-NoProfile", "-Command", script],
                         capture_output=True, text=True, errors="replace").stdout
    lines = []
    for ln in out.split():
        if "=" in ln:
            drive, value = ln.split("=", 1)
            lines.append(f"{drive} BitLockerProtection={value or '?'} ({meaning.get(value, 'không xác định')})")
    lines.append("Docker Desktop lưu volume MySQL trong ổ ảo WSL2 trên ổ C:; nếu ổ host chưa mã hóa thì "
                 "InnoDB TDE ở trên là lớp mã hóa dữ liệu lưu trữ thực tế của bản demo.")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# WB-01 · Flask chạy thật
# ---------------------------------------------------------------------------


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _flask_env(port: int, debug: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("MYSQL_ADMIN_")}  # admin không vào Flask
    env.update({
        "FLASK_HOST": "127.0.0.1",
        "FLASK_PORT": str(port),
        "FLASK_DEBUG": debug,
        "FLASK_SECRET_KEY": secrets.token_hex(32),
        "MYSQL_REQUIRE_TLS": "1",
        "PYTHONUTF8": "1",
    })
    return env


def wb01_debug_refused() -> str:
    port = _free_port()
    proc = subprocess.run([sys.executable, "run.py"], cwd=REPO_ROOT, env=_flask_env(port, "1"),
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    if proc.returncode == 0 or "WB-01" not in proc.stderr:
        raise AssertionError(f"FLASK_DEBUG=1 nhưng ứng dụng vẫn chạy/không báo lỗi (rc={proc.returncode})")
    last = [ln for ln in proc.stderr.splitlines() if "WB-01" in ln][-1].strip()
    return f"FLASK_DEBUG=1 python run.py -> thoát mã {proc.returncode}\n{last}"


def wb01_running_server() -> str:
    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen([sys.executable, "run.py"], cwd=REPO_ROOT, env=_flask_env(port, "0"),
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.time() + 30
        while time.time() < deadline:
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.3)
        else:
            raise TimeoutError("Flask không mở cổng")

        jar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), _NoRedirect())

        def request(path: str, data: bytes | None = None,
                    content_type: str = "application/x-www-form-urlencoded") -> tuple[int, dict[str, str], str]:
            req = urllib.request.Request(base + path, data=data)
            if data is not None:
                req.add_header("Content-Type", content_type)
            try:
                with opener.open(req, timeout=15) as resp:
                    return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")
            except urllib.error.HTTPError as err:
                return err.code, dict(err.headers), err.read().decode("utf-8", "replace")

        lines = []
        status, headers, _ = request("/san-pham")
        if status != 200 or headers.get("Server") != "LanViet":
            raise AssertionError(f"GET /san-pham -> {status}, Server={headers.get('Server')!r}")
        lines.append(f"GET /san-pham -> 200 (đọc MySQL qua TLS), header Server: {headers['Server']}")

        status, _, page = request("/dang-nhap")
        token = re.search(r'name="csrf_token"\s+value="([^"]+)"', page).group(1)
        big = urllib.parse.urlencode({"csrf_token": token, "email": DEMO_LOGIN[0], "note": "a" * 20_000}).encode()
        status, headers, body = request("/dang-nhap", big)
        if status != 413:
            raise AssertionError(f"POST {len(big)} byte -> {status} (mong đợi 413)")
        lines.append(f"POST /dang-nhap {len(big)} byte (> 16 KB) -> 413, Server: {headers.get('Server')}, "
                     f"không có traceback: {'Traceback' not in body}")

        boundary = secrets.token_hex(8)
        many = "".join(
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"f{i}\"\r\n\r\nx\r\n" for i in range(40)
        ).encode() + f"--{boundary}--\r\n".encode()
        status, _, _ = request("/dang-nhap", many, f"multipart/form-data; boundary={boundary}")
        if status != 413:
            raise AssertionError(f"POST multipart 40 phần ({len(many)} byte) -> {status} (mong đợi 413)")
        lines.append(f"POST /dang-nhap multipart 40 phần ({len(many)} byte, < 16 KB) -> 413 (MAX_FORM_PARTS=32)")

        form = urllib.parse.urlencode({"csrf_token": token, "email": DEMO_LOGIN[0],
                                       "password": DEMO_LOGIN[1], "next": "/tai-khoan"}).encode()
        status, headers, _ = request("/dang-nhap", form)
        if status != 302 or headers.get("Location", "").rstrip("/") not in {"/tai-khoan", f"{base}/tai-khoan"}:
            raise AssertionError(f"đăng nhập hợp lệ ({len(form)} byte) -> {status} {headers.get('Location')}")
        lines.append(f"POST /dang-nhap hợp lệ {len(form)} byte -> 302 /tai-khoan (luồng bình thường không bị chặn)")
        status, _, _ = request("/tai-khoan")
        if status != 200:
            raise AssertionError(f"GET /tai-khoan sau đăng nhập -> {status}")
        lines.append("GET /tai-khoan -> 200 (phiên ghi/đọc MySQL qua TLS)")
        return "\n".join(lines)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # giữ nguyên 302 để kiểm tra Location
        return None


# ---------------------------------------------------------------------------


def run_db05(label: str) -> None:
    check(f"DB-05.1{label}", "Giá trị hiệu lực lấy từ file cấu hình tập trung", db05_effective_config)
    check(f"DB-05.2{label}", "Tắt X Protocol, cổng 33060 đóng", db05_xprotocol_off)
    check(f"DB-05.3{label}", "Chỉ publish cổng MySQL trên loopback", db05_port_binding)
    check(f"DB-05.4{label}", "File cấu hình/khóa TLS đúng quyền, không bị mysqld bỏ qua", db05_config_file_protected)
    check(f"DB-05.5{label}", "Ứng dụng kết nối hợp lệ (lanviet_app qua TLS)", db05_app_connection)


def main(argv: list[str] | None = None) -> int:
    utf8_console()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--restart", action="store_true", help="Khởi động lại container rồi kiểm lại DB-05")
    args = parser.parse_args(argv)

    print(f"TV1 · kiểm chứng live lúc {dt.datetime.now():%Y-%m-%dT%H:%M:%S}")
    print(f"MySQL {HOST}:{PORT}/{DATABASE} · container {CONTAINER} · CA {os.environ.get('MYSQL_SSL_CA')}")
    with closing(connect("app")) as conn, conn.cursor() as cur:
        cur.execute("SELECT VERSION() AS v")
        print(f"VERSION() = {cur.fetchone()['v']}")
    print()

    print("== WB-01 · Gia cố máy chủ web ==")
    check("WB-01.1", "Bật debug -> ứng dụng từ chối khởi động", wb01_debug_refused)
    check("WB-01.2", "Flask chạy thật: giới hạn kích thước request, ẩn phiên bản, luồng demo vẫn chạy",
          wb01_running_server)
    print()
    print("== DB-05 · Quản lý cấu hình MySQL ==")
    run_db05("")
    if args.restart:
        print(f"-- docker restart {CONTAINER} --")
        docker("restart", CONTAINER)
        check("DB-05.6", "Sau khởi động lại container: sẵn sàng", lambda: f"health={wait_healthy()}")
        run_db05("R")
    print()
    print("== DB-10 · Dữ liệu không mã hóa ==")
    check("DB-10.1", "Phiên ứng dụng dùng TLS có xác minh máy chủ", db10_app_session_tls)
    check("DB-10.2", "Kết nối không TLS bị máy chủ từ chối", db10_plaintext_rejected)
    check("DB-10.3", "CA lạ -> client từ chối máy chủ (chống MITM)", db10_wrong_ca_rejected)
    check("DB-10.4", "Tài khoản dự án REQUIRE SSL", db10_accounts_require_ssl)
    check("DB-10.5", "InnoDB TDE: keyring Active, bảng + tablespace mysql + redo/undo/binlog mã hóa", db10_tde_state)
    check("DB-10.6", "Đối chứng file .ibd thô: dữ liệu mã hóa không đọc được", db10_raw_file_proof)
    info("DB-10.7", "Trạng thái mã hóa ổ đĩa máy host", host_disk_encryption())
    print()
    failed = [code for code, ok in RESULTS if not ok]
    print(f"Tổng: {len(RESULTS) - len(failed)}/{len(RESULTS)} ĐẠT")
    print("TV1_ALL_CHECKS_PASSED" if not failed else f"TV1_CHECKS_FAILED: {', '.join(failed)}")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
