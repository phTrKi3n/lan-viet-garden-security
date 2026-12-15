"""CR-29: đánh giá đầy đủ quyền hiệu lực và role của các tài khoản dự án (DB-07, live)."""
from __future__ import annotations

import re

import pymysql
import pytest

from tests.conftest import live_mysql_settings, require_admin_mysql, require_live_mysql

pytestmark = pytest.mark.mysql_live

# Quyền quản trị động mà tài khoản ứng dụng tuyệt đối không được có (trực tiếp hoặc qua role).
FORBIDDEN_DYNAMIC = (
    "SUPER", "FILE", "PROCESS", "SHUTDOWN", "CREATE USER", "CREATE ROLE", "DROP ROLE",
    "SYSTEM_VARIABLES_ADMIN", "SYSTEM_USER", "ROLE_ADMIN", "GRANT OPTION", "ALL PRIVILEGES",
    "RELOAD", "REPLICATION SLAVE", "REPLICATION CLIENT", "SET_USER_ID", "BACKUP_ADMIN",
)


def _admin_conn():
    admin = require_admin_mysql()
    settings = require_live_mysql()
    return pymysql.connect(
        host=settings["host"], port=settings["port"], user=admin["user"], password=admin["password"],
        autocommit=True, local_infile=False, cursorclass=pymysql.cursors.DictCursor,
    )


def _account_names() -> dict[str, str]:
    settings = live_mysql_settings()
    return {
        "app": settings["user"],
        "readonly": settings.get("readonly_user") or _env("MYSQL_READONLY_USER", "lanviet_readonly"),
        "migrator": _env("MYSQL_MIGRATOR_USER", "lanviet_migrator"),
    }


def _env(name: str, default: str) -> str:
    import os

    return os.environ.get(name, default)


def _direct_grants(cur, user: str) -> list[str]:
    # SHOW GRANTS không nhận tài khoản dạng tham số hóa: validate tên rồi quote 'user'@'host'
    # (MySQL 8.4 báo 1064/1141 nếu truyền cả chuỗi 'user@host' làm một tham số).
    if not re.fullmatch(r"[A-Za-z0-9_.]{1,32}", user):
        pytest.fail(f"Tên tài khoản không hợp lệ để kiểm tra: {user!r}")
    try:
        cur.execute(f"SHOW GRANTS FOR '{user}'@'%'")
    except pymysql.MySQLError as exc:
        if exc.args[0] == 1141:
            pytest.fail(f"Tài khoản dự án {user} không tồn tại trên target - quyền hiệu lực KHÔNG được xác minh")
        raise
    rows = cur.fetchall()
    return [next(iter(row.values())) if isinstance(row, dict) else row[0] for row in rows]


def _granted_roles(cur, user: str) -> list[str]:
    """Mọi role được cấp (kể cả role không kích hoạt). CURRENT_ROLE() = NONE không đủ kết luận."""
    cur.execute(
        "SELECT FROM_USER, FROM_HOST, TO_USER, TO_HOST FROM mysql.role_edges WHERE TO_USER = %s AND TO_HOST = %s",
        (user, "%"),
    )
    return [f"{row['FROM_USER']}@{row['FROM_HOST']}" for row in cur.fetchall()]


def _default_roles(cur, user: str) -> list[str]:
    cur.execute(
        "SELECT DEFAULT_ROLE_USER, DEFAULT_ROLE_HOST FROM mysql.default_roles "
        "WHERE USER = %s AND HOST = %s AND DEFAULT_ROLE_USER <> ''",
        (user, "%"),
    )
    return [f"{row['DEFAULT_ROLE_USER']}@{row['DEFAULT_ROLE_HOST']}" for row in cur.fetchall()]


def _effective_privileges(cur) -> set[str]:
    """Quyền hiệu lực của PHIÊN hiện tại (role đang kích hoạt), không phải của tài khoản khác.

    SHOW GRANTS FOR user chỉ cho quyền trực tiếp + dòng "GRANT <role>" gián tiếp; đây là
    góc nhìn hiệu lực thật của phiên sau SET ROLE ALL.
    """
    cur.execute("SET ROLE NONE")
    cur.execute("SET ROLE ALL")
    try:
        cur.execute("SHOW GRANTS")
        rows = [next(iter(row.values())) for row in cur.fetchall()]
    finally:
        cur.execute("SET ROLE NONE")
    return set(rows)


def _mandatory_roles(cur) -> list[str]:
    """Danh sách role bắt buộc (mandatory_roles): tự động kích hoạt cho MỌI tài khoản."""
    cur.execute("SELECT @@GLOBAL.mandatory_roles AS mandatory_roles")
    raw = cur.fetchone()["mandatory_roles"] or ""
    return [part.strip() for part in raw.split(",") if part.strip()]


def _role_parents(cur, role: str) -> list[str]:
    """Role được cấp cho `role` (kế thừa lồng), đọc từ mysql.role_edges."""
    cur.execute(
        "SELECT FROM_USER, FROM_HOST FROM mysql.role_edges WHERE TO_USER = %s AND TO_HOST = %s",
        (role.split("@")[0], "%"),
    )
    return [f"{row['FROM_USER']}@{row['FROM_HOST']}" for row in cur.fetchall()]


def _effective_role_set(cur, user: str) -> set[str]:
    """Bao đóng bắc cầu của role cho MỘT tài khoản: role được cấp trực tiếp + mandatory roles + kế thừa."""
    mandatory = set(_mandatory_roles(cur))
    visited: set[str] = set()
    pending = [f"{user}@%"] + _role_parents(cur, f"{user}@%")
    while pending:
        role = pending.pop()
        if role in visited:
            continue
        visited.add(role)
        pending.extend(_role_parents(cur, role))
    visited.discard(f"{user}@%")
    # Mandatory roles luôn kích hoạt cho mọi tài khoản, kể cả khi không có cạnh role_edges.
    return visited | mandatory


def test_cr29_no_roles_or_default_roles_on_project_accounts():
    with _admin_conn() as conn:
        with conn.cursor() as cur:
            for label, user in _account_names().items():
                # CURRENT_ROLE() = NONE KHÔNG suy ra không có role: mandatory roles tự kích hoạt.
                effective = _effective_role_set(cur, user)
                assert effective == set(), f"{label} có role hiệu lực (cấp/kế thừa/mandatory): {effective}"
                assert _granted_roles(cur, user) == [], f"{label} có role được cấp"
                assert _default_roles(cur, user) == [], f"{label} có default role"


def test_cr29_no_dynamic_admin_privileges():
    """Đọc mysql.global_grants / user_attributes: quyền động tách khỏi cột cố định."""
    with _admin_conn() as conn:
        with conn.cursor() as cur:
            for label, user in _account_names().items():
                cur.execute("SELECT * FROM mysql.global_grants WHERE USER = %s AND HOST = %s", (user, "%"))
                rows = cur.fetchall()
                privs = {f"{row['PRIV']}" for row in rows}
                assert not (privs & set(FORBIDDEN_DYNAMIC)), f"{label} có quyền động: {privs}"
                cur.execute("SELECT USER_ATTRIBUTES FROM mysql.user WHERE User = %s AND Host = %s", (user, "%"))
                attrs = cur.fetchone()
                assert not attrs or not attrs["USER_ATTRIBUTES"], f"{label} có user attributes"


def test_cr29_no_grant_option_direct_or_nested():
    with _admin_conn() as conn:
        with conn.cursor() as cur:
            for label, user in _account_names().items():
                joined = "\n".join(_direct_grants(cur, user)).upper()
                assert "GRANT OPTION" not in joined, label
                assert " WITH ADMIN OPTION" not in joined, label


def test_cr29_effective_privileges_bounded():
    """Quyền hiệu lực của phiên ứng dụng (role kích hoạt) không chứa quyền quản trị."""
    settings = require_live_mysql()
    with pymysql.connect(
        host=settings["host"], port=settings["port"], user=settings["user"], password=settings["password"],
        database=settings["database"], autocommit=True, local_infile=False,
        cursorclass=pymysql.cursors.DictCursor,
    ) as conn:
        with conn.cursor() as cur:
            effective = _effective_privileges(cur)
    joined = "\n".join(effective).upper()
    for forbidden in FORBIDDEN_DYNAMIC:
        assert forbidden not in joined, f"app hiệu lực chứa {forbidden}"


def test_cr29_app_has_no_global_object_privileges():
    with _admin_conn() as conn:
        with conn.cursor() as cur:
            for label, user in _account_names().items():
                global_lines = [line for line in _direct_grants(cur, user) if "ON *.*" in line.upper()]
                assert all(line.upper().startswith("GRANT USAGE ON *.*") for line in global_lines), (label, global_lines)


def test_cr29_negative_tests_use_test_owned_targets(disposable_live):
    """Phép thử âm: tài khoản ứng dụng bị từ chối trên đối tượng do test sở hữu, dọn sạch sau đó."""
    admin = require_admin_mysql()
    settings = require_live_mysql()
    admin_conn = pymysql.connect(
        host=settings["host"], port=settings["port"], user=admin["user"], password=admin["password"],
        autocommit=True, local_infile=False,
    )
    probe = "tv2_cr29_probe"
    try:
        with admin_conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM mysql.user WHERE user = %s", (probe,))
            assert cur.fetchone()[0] == 0  # tiền điều kiện: tài nguyên test thật sự mới
            cur.execute(f"CREATE USER '{probe}'@'localhost' IDENTIFIED BY %s", ("Tv2Cr29Probe#2026x",))
            cur.execute(f"GRANT SELECT ON `{settings['database']}`.products TO '{probe}'@'localhost'")

        app_conn = pymysql.connect(
            host=settings["host"], port=settings["port"], user=settings["user"], password=settings["password"],
            database=settings["database"], autocommit=True, local_infile=False,
        )
        try:
            with app_conn.cursor() as cur:
                for sql, reason in [
                    (f"ALTER USER '{probe}'@'localhost' IDENTIFIED BY 'Hijack#2026xxxx'", "ALTER USER"),
                    (f"GRANT SELECT ON `{settings['database']}`.users TO '{probe}'@'localhost'", "GRANT"),
                    (f"DROP USER '{probe}'@'localhost'", "DROP USER"),
                ]:
                    with pytest.raises(pymysql.MySQLError) as info:
                        cur.execute(sql)
                    assert info.value.args[0] in (1044, 1142, 1227, 3530), (reason, info.value.args[0])
            # Thao tác nghiệp vụ hợp lệ vẫn chạy sau phép thử âm.
            with app_conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) FROM products")
                assert cur.fetchone()[0] >= 8
        finally:
            app_conn.close()
    finally:
        with admin_conn.cursor() as cur:
            cur.execute(f"DROP USER IF EXISTS '{probe}'@'localhost'")
        admin_conn.close()


def test_cr29_db01_live_credential_checks():
    """DB-01 live: đúng credential được nhận, sai bị từ chối, tài khoản tách biệt."""
    settings = require_live_mysql()
    with pymysql.connect(
        host=settings["host"], port=settings["port"], user=settings["user"], password=settings["password"],
        database=settings["database"], autocommit=True, local_infile=False,
    ) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT CURRENT_USER(), DATABASE()")
            account, database = cur.fetchone()
    assert account.split("@")[0] == settings["user"]
    assert database == settings["database"]
    with pytest.raises(pymysql.MySQLError):
        pymysql.connect(
            host=settings["host"], port=settings["port"], user=settings["user"],
            password=settings["password"] + "x", database=settings["database"],
        )
