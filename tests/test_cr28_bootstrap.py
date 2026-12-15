"""CR-28: chuỗi bootstrap tái lập - tài liệu, compose và script phải nhất quán với mã nguồn."""
from __future__ import annotations

from tests.conftest import REPO_ROOT


def test_cr28_privileges_sql_creates_no_account():
    sql = (REPO_ROOT / "db" / "init" / "03_privileges.sql").read_text(encoding="utf-8")
    active = "\n".join(line for line in sql.splitlines() if not line.strip().startswith("--")).upper()
    for forbidden in ("CREATE USER", "IDENTIFIED BY", "GRANT ", "REVOKE"):
        assert forbidden not in active, forbidden
    assert "provision_accounts.py" in sql
    assert "bootstrap_mysql84.sh" in sql


def test_cr28_compose_has_no_default_credentials():
    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "MYSQL_ROOT_PASSWORD:?" in compose  # bắt buộc, không mặc định
    assert "127.0.0.1:3306:3306" in compose  # chỉ loopback
    assert "password=root" not in compose.lower()
    assert "MYSQL_PASSWORD:" not in compose  # mật khẩu ứng dụng chỉ qua secret file


def test_cr28_bootstrap_script_order_and_safety():
    script = (REPO_ROOT / "db" / "bootstrap_mysql84.sh").read_text(encoding="utf-8")
    # Chỉ các dòng lệnh thực thi (bỏ comment mô tả thứ tự ở đầu file).
    commands = "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))
    order = ["01_schema.sql", "02_seed.sql", "provision_accounts.py", "verify_privileges.py", "-m flask"]
    script = commands
    positions = [script.index(item) for item in order]
    assert positions == sorted(positions)
    # Không mật khẩu qua argv, không in credential.
    assert "-p$(cat" not in script
    assert "MYSQL_ROOT_PASSWORD=" not in script
    assert "MYSQL_ROOT_PASSWORD_FILE=/run/secrets/mysql-root.pw" in script
    assert "$RUN_DIR/root.pw:/run/secrets/mysql-root.pw:ro" in script
    assert "--defaults-extra-file" in script
    assert "127.0.0.1:$PORT:3306" in script


def test_cr28_docs_cover_native_and_docker_and_rotation():
    doc = (REPO_ROOT / "docs" / "tv2" / "bootstrap-mysql84.md").read_text(encoding="utf-8")
    for needle in ("mysql:8.4", "MySQL native", "Docker Compose", "--rotate", "Thứ tự khởi tạo"):
        assert needle in doc, needle


def test_cr28_readme_no_longer_claims_sql_creates_account():
    readme = (REPO_ROOT / "README-NHOM.md").read_text(encoding="utf-8")
    assert "tạo sẵn tài khoản `lanviet_app`" not in readme
    assert "bootstrap-mysql84.md" in readme
