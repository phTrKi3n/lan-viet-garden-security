"""Kiểm thử DB-04 (TV4): tắt LOAD DATA LOCAL INFILE ở máy chủ MySQL và ở thư viện kết nối PyMySQL."""
from __future__ import annotations

import ast
import re

import pytest

from tests.conftest import REPO_ROOT, mysql_is_reachable


def test_server_flag_disables_local_infile_in_compose():
    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert re.search(r'^\s*-\s*"--local-infile=0"\s*$', compose, re.MULTILINE)
    assert not re.search(r"local[-_]infile\s*=\s*(1|ON)", compose, re.IGNORECASE)


def test_app_connector_passes_local_infile_false():
    tree = ast.parse((REPO_ROOT / "flask_app" / "db.py").read_text(encoding="utf-8"))
    func = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_default_connector")
    call = next(n for n in ast.walk(func) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "connect")
    kwargs = {kw.arg: kw.value for kw in call.keywords}
    assert isinstance(kwargs.get("local_infile"), ast.Constant) and kwargs["local_infile"].value is False


def test_no_code_or_seed_script_uses_load_data_or_enables_local_infile():
    for path in list((REPO_ROOT / "db" / "init").glob("*.sql")) + list((REPO_ROOT / "flask_app").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"LOAD\s+DATA", text, re.IGNORECASE), path
        assert not re.search(r"local_infile\s*=\s*True", text), path


@pytest.mark.mysql_live
def test_live_local_infile_blocked_on_both_layers():
    if not mysql_is_reachable():
        pytest.skip("MySQL 8.4 Docker container chưa chạy trên 127.0.0.1:3306")
    from scripts.tv4.verify_db04_local_infile import run_full, server_status

    ok, lines = run_full()
    assert ok, "\n".join(lines)
    assert server_status()["local_infile"] == "0"
