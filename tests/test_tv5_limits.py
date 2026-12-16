"""DB-08: kiểm tra luồng demo, kể cả khi MySQL không ngắt truy vấn."""
from unittest.mock import MagicMock

import pymysql
import pytest

from db import verify_tv5 as demo


def test_requires_disposable_loopback(monkeypatch):
    monkeypatch.delenv("TV5_DISPOSABLE", raising=False)
    with pytest.raises(RuntimeError, match="container demo"):
        demo.verify()
    monkeypatch.setenv("TV5_DISPOSABLE", "1")
    monkeypatch.setattr(demo, "HOST", "other-host")
    with pytest.raises(RuntimeError, match="container demo"):
        demo.verify()


@pytest.mark.parametrize("failure", ["none", "timeout", "connection", "unexpected"])
def test_probe_restores_limit(monkeypatch, failure):
    monkeypatch.setenv("TV5_DISPOSABLE", "1")
    monkeypatch.setattr(demo, "HOST", "127.0.0.1")
    monkeypatch.setattr(demo, "mysql_credentials", lambda role: ("lanviet_" + role, ""))
    admin, first, second = MagicMock(), MagicMock(), MagicMock()
    cur = admin.cursor.return_value.__enter__.return_value
    cur.fetchone.return_value = {"version": "8.4.13", "ms": 2000, "connections": 10}
    probe = first.cursor.return_value.__enter__.return_value
    probe.fetchone.return_value = {"ms": 2000}
    if failure != "timeout":
        probe.execute.side_effect = [None, None, pymysql.MySQLError(3024, "timeout")]
    third = MagicMock() if failure == "connection" else pymysql.MySQLError(
        1045 if failure == "unexpected" else 1226, "denied"
    )
    monkeypatch.setattr(demo, "connect", MagicMock(side_effect=[admin, first, second, third]))
    if failure == "none":
        demo.verify()
    else:
        with pytest.raises(pymysql.MySQLError if failure == "unexpected" else RuntimeError):
            demo.verify()
    assert cur.execute.call_args_list[1].args[0].endswith("MAX_USER_CONNECTIONS 2")
    cur.execute.assert_called_with("ALTER USER 'lanviet_app'@'%' WITH MAX_USER_CONNECTIONS 10")
    for connection in (admin, first, second):
        connection.close.assert_called_once()
