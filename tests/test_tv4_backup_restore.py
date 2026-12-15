"""Kiểm thử sao lưu & phục hồi dữ liệu mẫu (TV4): vị trí lưu, toàn vẹn, mã hóa và diễn tập phục hồi."""
from __future__ import annotations

from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from flask_app.security.deploy_files import STATIC_DIR, is_within
from scripts.tv4 import backup_restore as br
from scripts.tv4.common import docker_available
from tests.conftest import mysql_is_reachable

FAKE_DUMP = b"-- MySQL dump\nCREATE TABLE t (id INT);\n-- Dump completed on 2026-12-15 10:00:00\n"


def _write_set(folder: Path, name: str, payload: bytes) -> Path:
    path = folder / name
    path.write_bytes(payload)
    Path(f"{path}.sha256").write_text(f"{br.sha256_hex(payload)}  {name}\n", encoding="utf-8")
    return path


def test_backup_dir_is_outside_webroot_and_refuses_static(monkeypatch, tmp_path):
    monkeypatch.setenv("BACKUP_DIR", str(tmp_path / "bk"))
    assert not is_within(br.backup_dir(), STATIC_DIR)
    monkeypatch.setenv("BACKUP_DIR", str(STATIC_DIR / "backups"))
    with pytest.raises(SystemExit, match="WB-05"):
        br.backup_dir()


def test_encrypted_backup_roundtrip_and_tamper_detection(monkeypatch, tmp_path):
    key = Fernet.generate_key()
    monkeypatch.setenv("BACKUP_ENCRYPTION_KEY", key.decode())
    path = _write_set(tmp_path, "lan_viet_garden_20261215-100000.sql.enc", Fernet(key).encrypt(FAKE_DUMP))
    dump, notes = br.load_verified(path)
    assert dump == FAKE_DUMP
    assert any("HMAC" in n for n in notes)

    # Sửa 1 byte -> SHA-256 không khớp -> từ chối phục hồi
    data = bytearray(path.read_bytes())
    data[10] ^= 0x01
    path.write_bytes(bytes(data))
    with pytest.raises(SystemExit, match="SHA-256"):
        br.load_verified(path)


def test_wrong_key_or_missing_checksum_is_rejected(monkeypatch, tmp_path):
    path = _write_set(tmp_path, "lan_viet_garden_20261215-100001.sql.enc", Fernet(Fernet.generate_key()).encrypt(FAKE_DUMP))
    monkeypatch.setenv("BACKUP_ENCRYPTION_KEY", Fernet.generate_key().decode())
    with pytest.raises(SystemExit, match="Giải mã thất bại"):
        br.load_verified(path)
    Path(f"{path}.sha256").unlink()
    with pytest.raises(SystemExit, match="Thiếu"):
        br.load_verified(path)


def test_prune_keeps_only_latest_sets(monkeypatch, tmp_path):
    monkeypatch.setenv("BACKUP_DIR", str(tmp_path))
    for i in range(5):
        p = _write_set(tmp_path, f"lan_viet_garden_20261215-10000{i}.sql", FAKE_DUMP)
        Path(f"{p}.json").write_text("{}", encoding="utf-8")
    (tmp_path / "ghi-chu.txt").write_text("không phải bản sao lưu", encoding="utf-8")
    removed = br.prune(keep_last=2)
    assert len(removed) == 9
    remaining = sorted(p.name for p in tmp_path.iterdir())
    assert "ghi-chu.txt" in remaining
    assert [n for n in remaining if n.endswith(".sql")] == [
        "lan_viet_garden_20261215-100003.sql",
        "lan_viet_garden_20261215-100004.sql",
    ]


@pytest.mark.mysql_live
def test_live_restore_drill_recovers_sample_data(monkeypatch, tmp_path):
    if not mysql_is_reachable() or not docker_available():
        pytest.skip("MySQL 8.4 Docker container chưa chạy trên 127.0.0.1:3306")
    monkeypatch.setenv("BACKUP_DIR", str(tmp_path / "backups"))
    monkeypatch.setenv("BACKUP_ENCRYPTION_KEY", Fernet.generate_key().decode())
    ok, lines = br.do_drill(encrypt=True, keep_db=False)
    assert ok, "\n".join(lines)
