"""Kiểm thử DB-09 (TV4): MySQL 8.4 LTS được khóa phiên bản + digest và không thấp hơn bản vá tối thiểu."""
from __future__ import annotations

import datetime as dt

import pytest

from scripts.tv4.check_mysql_version import (
    EXACT_TAG_RE,
    compose_image,
    load_policy,
    run_checks,
    split_image,
    vtuple,
)
from scripts.tv4.common import docker_available
from tests.conftest import mysql_is_reachable


def test_compose_pins_exact_lts_patch_and_digest():
    repo, tag, digest = split_image(compose_image())
    assert repo == "mysql"
    assert EXACT_TAG_RE.match(tag), f"tag trôi nổi không được phép: {tag}"
    assert digest.startswith("sha256:") and len(digest) == 71


def test_policy_is_consistent_with_compose_and_advisories():
    policy = load_policy()
    assert compose_image() == policy["pinned_image"]
    _, tag, _ = split_image(policy["pinned_image"])
    assert tag == policy["pinned_version"]
    assert tag.startswith(policy["lts_series"] + ".")
    assert vtuple(policy["pinned_version"]) >= vtuple(policy["minimum_patched_version"])
    for adv in policy["advisories"]:
        assert adv["url"].startswith("https://www.oracle.com/security-alerts/")
        if adv["fixed_in"]:
            assert vtuple(policy["pinned_version"]) >= vtuple(adv["fixed_in"]), adv["name"]
    assert dt.date.fromisoformat(policy["next_review"]) > dt.date.fromisoformat(policy["checked_on"])


def test_version_parsing_handles_hotfix_numbers():
    assert vtuple("8.4.13.1") > vtuple("8.4.13")
    assert vtuple("8.4.13-1.el9") == (8, 4, 13)
    assert vtuple("8.4.9") < vtuple("8.4.13")


@pytest.mark.mysql_live
def test_live_running_server_matches_pinned_patched_version():
    if not mysql_is_reachable() or not docker_available():
        pytest.skip("MySQL 8.4 Docker container chưa chạy trên 127.0.0.1:3306")
    status, lines = run_checks(online=False)
    assert status in (0, 2), "\n".join(lines)
    assert not any(line.startswith("[FAIL]") for line in lines), "\n".join(lines)
