"""Kiểm thử DB-03: Rà ma trận đặc quyền MySQL 8.4 (tĩnh trên SQL + trực tiếp khi MySQL 8.4 chạy)."""
from __future__ import annotations

import re

import pytest

from db.verify_privileges import verify_live_privileges
from tests.conftest import REPO_ROOT, mysql_is_reachable


def test_privilege_sql_script_enforces_least_privilege_separation():
    sql = (REPO_ROOT / "db" / "init" / "03_privileges.sql").read_text(encoding="utf-8")
    upper = sql.upper()

    # Tách đủ 3 tài khoản theo vai trò
    assert "'LANVIET_MIGRATOR'@'%'" in upper
    assert "'LANVIET_APP'@'%'" in upper
    assert "'LANVIET_READONLY'@'%'" in upper

    # Không bao giờ cấp quyền trên *.* hay WITH GRANT OPTION
    assert "*.*" not in upper
    assert "WITH GRANT OPTION" not in upper

    # Tài khoản lanviet_app phải được REVOKE sạch trước khi GRANT tối thiểu
    assert "REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'LANVIET_APP'@'%'" in upper

    # Kiểm tra toàn bộ câu GRANT dành cho lanviet_app
    app_grants = re.findall(r"GRANT\s+(.+?)\s+ON\s+([^\s]+)\s+TO\s+'lanviet_app'@'%'", sql, re.IGNORECASE)
    assert len(app_grants) == 7

    granted_by_table = {tbl.lower(): privs.upper() for privs, tbl in app_grants}
    assert granted_by_table == {
        "lan_viet_garden.products": "SELECT, UPDATE (STOCK)",
        "lan_viet_garden.users": "SELECT, INSERT, UPDATE (PASSWORD_HASH, FAILED_LOGINS, LOCKED_UNTIL)",
        "lan_viet_garden.sessions": "SELECT, INSERT, UPDATE, DELETE",
        "lan_viet_garden.orders": "SELECT, INSERT",
        "lan_viet_garden.order_items": "SELECT, INSERT",
        "lan_viet_garden.contact_messages": "INSERT",
        "lan_viet_garden.audit_log": "INSERT",
    }

    # Không có bất kỳ quyền DDL/DELETE trên audit_log, orders, order_items, products, users
    for tbl in ("lan_viet_garden.audit_log", "lan_viet_garden.orders", "lan_viet_garden.order_items", "lan_viet_garden.products", "lan_viet_garden.users"):
        assert "DELETE" not in granted_by_table[tbl]
        assert "DROP" not in granted_by_table[tbl]
        assert "ALTER" not in granted_by_table[tbl]


@pytest.mark.mysql_live
def test_live_mysql84_privileges_and_crud_enforcement():
    if not mysql_is_reachable():
        pytest.skip("MySQL 8.4 Docker container chưa chạy trên 127.0.0.1:3306")
    report = verify_live_privileges()
    assert any("ALLOWED SELECT products" in line for line in report)
    assert any("DENIED DROP TABLE products" in line for line in report)
