"""Kiểm thử DB-03: Rà ma trận đặc quyền MySQL 8.4 (tĩnh trên SQL + trực tiếp khi MySQL 8.4 chạy)."""
from __future__ import annotations

import re

import pytest

from db.verify_privileges import verify_live_privileges
from tests.conftest import REPO_ROOT, mysql_is_reachable


def test_privilege_sql_script_enforces_least_privilege_separation():
    """DB-01: file SQL không còn tạo tài khoản/mật khẩu; ma trận quyền nằm trong provisioning.

    Cùng một tập assertion với bản TV3, nhưng đọc nguồn sự thật mới (không nới lỏng):
    - Không có GRANT/quyền toàn cục hay GRANT OPTION trong SQL.
    - 7 GRANT nghiệp vụ cho lanviet_app đúng từng bảng/cột (khớp ngữ nghĩa TV3).
    """
    sql = (REPO_ROOT / "db" / "init" / "03_privileges.sql").read_text(encoding="utf-8")
    active = "\n".join(line for line in sql.splitlines() if not line.strip().startswith("--"))
    upper = active.upper()
    assert "*.*" not in upper
    assert "WITH GRANT OPTION" not in upper
    assert "CREATE USER" not in upper and "IDENTIFIED BY" not in upper

    from db.provision_accounts import _APP_GRANTS

    statements = _APP_GRANTS("lan_viet_garden", "lanviet_app")
    app_grants = re.findall(r"GRANT\s+(.+?)\s+ON\s+([^\s]+)\s+TO\s+'lanviet_app'@'%'", "\n".join(statements), re.IGNORECASE)
    assert len(app_grants) == 7

    granted_by_table = {tbl.lower().replace("`", ""): privs.upper() for privs, tbl in app_grants}
    assert granted_by_table == {
        "lan_viet_garden.products": "SELECT, UPDATE (STOCK)",
        "lan_viet_garden.users": "SELECT, INSERT, UPDATE (PASSWORD_HASH, FAILED_LOGINS, LOCKED_UNTIL)",
        "lan_viet_garden.sessions": "SELECT, INSERT, UPDATE, DELETE",
        "lan_viet_garden.orders": "SELECT, INSERT",
        "lan_viet_garden.order_items": "SELECT, INSERT",
        "lan_viet_garden.contact_messages": "INSERT",
        "lan_viet_garden.audit_log": "INSERT",
    }

    for tbl in ("lan_viet_garden.audit_log", "lan_viet_garden.orders", "lan_viet_garden.order_items", "lan_viet_garden.products", "lan_viet_garden.users"):
        assert "DELETE" not in granted_by_table[tbl]
        assert "DROP" not in granted_by_table[tbl]
        assert "ALTER" not in granted_by_table[tbl]


@pytest.mark.mysql_live
def test_live_mysql84_privileges_and_crud_enforcement():
    from tests.conftest import require_live_mysql

    require_live_mysql()
    report = verify_live_privileges()
    assert any("ALLOWED SELECT products" in line for line in report)
    assert any("DENIED DROP TABLE products" in line for line in report)
