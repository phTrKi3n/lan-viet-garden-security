"""Sao lưu & phục hồi dữ liệu mẫu MySQL (TV4 · quy tắc §5.7 sao lưu, khôi phục).

- mysqldump chạy TRONG container MySQL; mật khẩu root đưa qua tệp option tạm (quyền 600) trong container,
  không xuất hiện trên dòng lệnh của máy chủ.
- Bản sao lưu lưu ở backups/ (NGOÀI webroot, ngoài git - WB-05), kèm SHA-256 và manifest;
  mã hóa Fernet (AES-128-CBC + HMAC-SHA256) khi có BACKUP_ENCRYPTION_KEY.
- Trước khi phục hồi luôn kiểm tra SHA-256 + giải mã + dấu kết thúc của bản dump.

Lệnh:
  genkey                              in khóa mã hóa mới (đặt vào .env: BACKUP_ENCRYPTION_KEY=...)
  backup  [--no-encrypt] [--keep-last N]
  verify  FILE
  restore FILE --target DB [--yes]    phục hồi vào CSDL DB (ghi đè CSDL chính cần --yes)
  drill   [--no-encrypt] [--keep-db]  diễn tập: sao lưu -> phục hồi vào CSDL tạm -> giả lập sự cố -> phục hồi lại
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cryptography.fernet import Fernet, InvalidToken

from flask_app.security.deploy_files import STATIC_DIR, is_within
from scripts.tv4.common import CONTAINER, DATABASE, REPO_ROOT, docker, root_connect, use_utf8_stdout

DRILL_DB = f"{DATABASE}_restore_drill"
NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
SET_RE = re.compile(r"^(?P<stem>" + re.escape(DATABASE) + r"_\d{8}-\d{6})\.sql(?:\.enc)?$")
DUMP_FOOTER = b"-- Dump completed"

# Tệp option tạm trong container: mật khẩu không nằm trên dòng lệnh, xóa ngay khi xong
_WITH_OPTION_FILE = (
    'set -e; f=$(mktemp); chmod 600 "$f"; trap \'rm -f "$f"\' EXIT; '
    'printf \'[client]\\nuser=root\\npassword="%s"\\n\' "$MYSQL_ROOT_PASSWORD" > "$f"; '
)
DUMP_SH = _WITH_OPTION_FILE + (
    'mysqldump --defaults-extra-file="$f" --single-transaction --routines --triggers --events --hex-blob '
    '--default-character-set=utf8mb4 --set-gtid-purged=OFF --no-tablespaces "$1"'
)
LOAD_SH = _WITH_OPTION_FILE + 'mysql --defaults-extra-file="$f" --default-character-set=utf8mb4 "$1"'


def backup_dir() -> Path:
    raw = os.environ.get("BACKUP_DIR")
    path = Path(raw) if raw else REPO_ROOT / "backups"
    if not path.is_absolute():
        path = REPO_ROOT / path
    path = path.resolve()
    if is_within(path, STATIC_DIR):
        raise SystemExit(f"WB-05: BACKUP_DIR ({path}) không được nằm trong thư mục công khai {STATIC_DIR}")
    path.mkdir(parents=True, exist_ok=True)
    return path


def _fernet() -> Fernet | None:
    key = os.environ.get("BACKUP_ENCRYPTION_KEY", "").strip()
    return Fernet(key.encode()) if key else None


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _check_name(name: str) -> str:
    if not NAME_RE.match(name):
        raise SystemExit(f"Tên CSDL không hợp lệ: {name!r}")
    return name


# ---------------------------------------------------------------- truy vấn so sánh
def table_stats(db: str) -> dict[str, tuple[int, int]]:
    """{bảng: (số dòng, CHECKSUM TABLE)} của CSDL ``db``."""
    _check_name(db)
    stats: dict[str, tuple[int, int]] = {}
    with root_connect(None) as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT TABLE_NAME AS t FROM information_schema.TABLES "
            "WHERE TABLE_SCHEMA = %s AND TABLE_TYPE = 'BASE TABLE' ORDER BY TABLE_NAME",
            (db,),
        )
        for table in [r["t"] for r in cur.fetchall()]:
            _check_name(table)
            cur.execute(f"SELECT COUNT(*) AS n FROM `{db}`.`{table}`")  # định danh đã kiểm tra whitelist
            rows = int(cur.fetchone()["n"])
            cur.execute(f"CHECKSUM TABLE `{db}`.`{table}`")
            stats[table] = (rows, int(cur.fetchone()["Checksum"] or 0))
    return stats


def schema_objects(db: str) -> dict[str, list[str]]:
    with root_connect(None) as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT CONCAT(TRIGGER_NAME, ' (', ACTION_TIMING, ' ', EVENT_MANIPULATION, ' ', EVENT_OBJECT_TABLE, ')') "
            "AS x FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = %s ORDER BY TRIGGER_NAME",
            (db,),
        )
        triggers = [r["x"] for r in cur.fetchall()]
        cur.execute(
            "SELECT CONSTRAINT_NAME AS x FROM information_schema.CHECK_CONSTRAINTS "
            "WHERE CONSTRAINT_SCHEMA = %s ORDER BY CONSTRAINT_NAME",
            (db,),
        )
        checks = [r["x"] for r in cur.fetchall()]
    return {"triggers": triggers, "checks": checks}


def compare(src: str, dst: str) -> tuple[bool, list[str]]:
    a, b = table_stats(src), table_stats(dst)
    lines = [f"  {'Bảng':<18}{'Dòng gốc':>9}{'Dòng phục hồi':>15}   {'CHECKSUM gốc':>12}  {'CHECKSUM phục hồi':>17}  KQ"]
    ok = set(a) == set(b)
    for table in sorted(set(a) | set(b)):
        ra, ca = a.get(table, (-1, -1))
        rb, cb = b.get(table, (-1, -1))
        same = (ra, ca) == (rb, cb)
        ok = ok and same
        lines.append(f"  {table:<18}{ra:>9}{rb:>15}   {ca:>12}  {cb:>17}  {'OK' if same else 'KHÁC'}")
    oa, ob = schema_objects(src), schema_objects(dst)
    for kind, label in (("triggers", "Trigger"), ("checks", "Ràng buộc CHECK")):
        same = oa[kind] == ob[kind]
        ok = ok and same
        lines.append(f"  {label}: gốc={len(oa[kind])}, phục hồi={len(ob[kind])} -> {'OK' if same else 'KHÁC'}")
    return ok, lines


# ---------------------------------------------------------------- sao lưu / kiểm tra / phục hồi
def server_package_version() -> str:
    out = docker("exec", CONTAINER, "rpm", "-q", "--qf", "%{VERSION}", "mysql-community-server-minimal", check=False)
    return out.stdout.decode().strip() or "?"


def do_backup(encrypt: bool = True, keep_last: int = 10) -> Path:
    target_dir = backup_dir()
    fernet = _fernet()
    if encrypt and fernet is None:
        raise SystemExit(
            "Chưa có BACKUP_ENCRYPTION_KEY. Tạo khóa: python scripts/tv4/backup_restore.py genkey "
            "(đặt vào .env), hoặc chạy với --no-encrypt cho bản thử."
        )
    dump = docker("exec", CONTAINER, "sh", "-c", DUMP_SH, "sh", DATABASE).stdout
    if DUMP_FOOTER not in dump[-200:]:
        raise SystemExit("mysqldump không hoàn tất (thiếu dòng '-- Dump completed').")
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    payload = fernet.encrypt(dump) if encrypt else dump
    path = target_dir / f"{DATABASE}_{stamp}.sql{'.enc' if encrypt else ''}"
    path.write_bytes(payload)
    digest = sha256_hex(payload)
    Path(f"{path}.sha256").write_text(f"{digest}  {path.name}\n", encoding="utf-8")
    manifest = {
        "file": path.name,
        "created_at": dt.datetime.now().isoformat(timespec="seconds"),
        "database": DATABASE,
        "mysql_server_package": server_package_version(),
        "encrypted": encrypt,
        "cipher": "Fernet (AES-128-CBC + HMAC-SHA256)" if encrypt else None,
        "sha256": digest,
        "size_bytes": len(payload),
        "tables": {t: {"rows": r, "checksum": c} for t, (r, c) in table_stats(DATABASE).items()},
    }
    Path(f"{path}.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    if os.name != "nt":
        for p in (path, Path(f"{path}.sha256"), Path(f"{path}.json")):
            p.chmod(0o600)
    prune(keep_last)
    return path


def prune(keep_last: int) -> list[str]:
    """Dọn bản sao lưu cũ, giữ ``keep_last`` bộ mới nhất (§5.7.2)."""
    folder = backup_dir()
    sets = sorted({m.group("stem") for p in folder.iterdir() if (m := SET_RE.match(p.name))})
    removed = []
    for stem in sets[: max(0, len(sets) - keep_last)]:
        for p in folder.glob(stem + ".sql*"):
            p.unlink()
            removed.append(p.name)
    return removed


def load_verified(path: Path) -> tuple[bytes, list[str]]:
    """Kiểm tra SHA-256, giải mã (nếu cần) và dấu kết thúc; trả về nội dung dump gốc."""
    notes = []
    payload = path.read_bytes()
    sha_file = Path(f"{path}.sha256")
    if not sha_file.exists():
        raise SystemExit(f"Thiếu {sha_file.name}: không phục hồi bản sao lưu chưa xác minh.")
    expected = sha_file.read_text(encoding="utf-8").split()[0]
    actual = sha256_hex(payload)
    if actual != expected:
        raise SystemExit(f"SHA-256 KHÔNG khớp ({actual[:16]}… != {expected[:16]}…): bản sao lưu đã bị thay đổi.")
    notes.append(f"SHA-256 khớp: {actual[:16]}…")
    if path.name.endswith(".enc"):
        fernet = _fernet()
        if fernet is None:
            raise SystemExit("Bản sao lưu đã mã hóa nhưng thiếu BACKUP_ENCRYPTION_KEY.")
        try:
            dump = fernet.decrypt(payload)
        except InvalidToken:
            raise SystemExit("Giải mã thất bại: sai khóa hoặc dữ liệu bị sửa (HMAC không hợp lệ).") from None
        notes.append("Giải mã Fernet + xác thực HMAC: OK")
    else:
        dump = payload
        notes.append("Bản sao lưu KHÔNG mã hóa (chỉ dùng cho bản thử)")
    if DUMP_FOOTER not in dump[-200:]:
        raise SystemExit("Bản dump không trọn vẹn (thiếu '-- Dump completed').")
    notes.append("Dump trọn vẹn (có dòng '-- Dump completed')")
    return dump, notes


def recreate_database(db: str) -> None:
    _check_name(db)
    with root_connect(None) as conn, conn.cursor() as cur:
        cur.execute(f"DROP DATABASE IF EXISTS `{db}`")
        cur.execute(f"CREATE DATABASE `{db}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")


def do_restore(path: Path, target: str) -> list[str]:
    dump, notes = load_verified(path)
    _check_name(target)
    if target != DATABASE:
        recreate_database(target)
    docker("exec", "-i", CONTAINER, "sh", "-c", LOAD_SH, "sh", target, input_bytes=dump)
    notes.append(f"Đã nạp {len(dump):,} byte vào CSDL `{target}`")
    return notes


def drop_database(db: str) -> None:
    _check_name(db)
    if db == DATABASE:
        raise SystemExit("Không xóa CSDL chính.")
    with root_connect(None) as conn, conn.cursor() as cur:
        cur.execute(f"DROP DATABASE IF EXISTS `{db}`")


def simulate_incident(db: str) -> str:
    """Giả lập sự cố mất/hỏng dữ liệu trên CSDL diễn tập (không bao giờ trên CSDL chính)."""
    _check_name(db)
    if db == DATABASE:
        raise SystemExit("Chỉ giả lập sự cố trên CSDL diễn tập.")
    with root_connect(db) as conn, conn.cursor() as cur:
        cur.execute("DROP TABLE order_items")
        cur.execute("DELETE FROM orders")
        cur.execute("UPDATE products SET price = 1, stock = 0")
    return "Giả lập sự cố: DROP TABLE order_items; DELETE FROM orders; UPDATE products SET price=1, stock=0"


def do_drill(encrypt: bool, keep_db: bool) -> tuple[bool, list[str]]:
    lines = [f"Diễn tập sao lưu/phục hồi · máy chủ MySQL gói {server_package_version()} · container {CONTAINER}"]
    path = do_backup(encrypt=encrypt)
    manifest = json.loads(Path(f"{path}.json").read_text(encoding="utf-8"))
    rel = path.relative_to(REPO_ROOT).as_posix() if is_within(path, REPO_ROOT) else str(path)
    lines.append(f"1. Sao lưu: {rel} ({manifest['size_bytes']:,} byte, mã hóa={manifest['encrypted']})")
    lines.append(f"   Nằm ngoài webroot: {not is_within(path, STATIC_DIR)} (webroot = flask_app/static)")
    _, notes = load_verified(path)
    lines.append("2. Kiểm tra bản sao lưu: " + "; ".join(notes))
    lines.append(f"3. Phục hồi vào CSDL mới `{DRILL_DB}` (giả lập máy chủ thay thế):")
    lines += ["   " + n for n in do_restore(path, DRILL_DB)[-1:]]
    ok1, cmp1 = compare(DATABASE, DRILL_DB)
    lines += cmp1
    lines.append("4. " + simulate_incident(DRILL_DB))
    lines.append("   " + table_summary(DRILL_DB))
    lines.append("5. Phục hồi lại từ bản sao lưu và so sánh với CSDL gốc:")
    do_restore(path, DRILL_DB)
    ok2, cmp2 = compare(DATABASE, DRILL_DB)
    lines += cmp2
    if not keep_db:
        drop_database(DRILL_DB)
        lines.append(f"6. Đã xóa CSDL diễn tập `{DRILL_DB}`")
    return ok1 and ok2, lines


def table_summary(db: str) -> str:
    stats = table_stats(db)
    names = ", ".join(f"{t}={r}" for t, (r, _) in stats.items())
    missing = "" if "order_items" in stats else " · order_items: MẤT BẢNG"
    return f"Sau sự cố: {names}{missing}"


def main() -> int:
    use_utf8_stdout()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("genkey")
    p_backup = sub.add_parser("backup")
    p_backup.add_argument("--no-encrypt", action="store_true")
    p_backup.add_argument("--keep-last", type=int, default=10)
    p_verify = sub.add_parser("verify")
    p_verify.add_argument("file", type=Path)
    p_restore = sub.add_parser("restore")
    p_restore.add_argument("file", type=Path)
    p_restore.add_argument("--target", required=True)
    p_restore.add_argument("--yes", action="store_true", help="xác nhận ghi đè CSDL chính")
    p_drill = sub.add_parser("drill")
    p_drill.add_argument("--no-encrypt", action="store_true")
    p_drill.add_argument("--keep-db", action="store_true")
    args = parser.parse_args()

    if args.cmd == "genkey":
        print(Fernet.generate_key().decode())
        return 0
    if args.cmd == "backup":
        path = do_backup(encrypt=not args.no_encrypt, keep_last=args.keep_last)
        print(f"Đã sao lưu: {path}")
        return 0
    if args.cmd == "verify":
        _, notes = load_verified(args.file.resolve())
        print("\n".join(notes))
        print("BACKUP_VERIFY_PASSED")
        return 0
    if args.cmd == "restore":
        if args.target == DATABASE and not args.yes:
            raise SystemExit(f"Phục hồi đè CSDL chính `{DATABASE}` cần thêm --yes.")
        print("\n".join(do_restore(args.file.resolve(), args.target)))
        return 0
    ok, lines = do_drill(encrypt=not args.no_encrypt, keep_db=args.keep_db)
    print("\n".join(lines))
    print("RESTORE_DRILL_PASSED" if ok else "RESTORE_DRILL_FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
