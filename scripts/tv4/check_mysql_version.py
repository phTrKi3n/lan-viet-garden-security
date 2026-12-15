"""DB-09 (TV4): kiểm tra MySQL đang chạy là bản 8.4 LTS đã vá, đúng phiên bản + digest đã khóa, và dò bản vá mới.

Căn cứ đối chiếu nằm trong scripts/tv4/mysql_version_policy.json (thông báo bảo mật Oracle + release notes).

Chạy:  python scripts/tv4/check_mysql_version.py            (kiểm tra cục bộ)
       python scripts/tv4/check_mysql_version.py --online   (+ hỏi Docker Hub xem có bản 8.4.x mới hơn không)
Mã thoát: 0 = đạt · 1 = vi phạm · 2 = đạt nhưng có cảnh báo (có bản mới / đã quá hạn rà soát bản vá)
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import urllib.request
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.tv4.common import CONTAINER, REPO_ROOT, app_connect, docker, use_utf8_stdout

HERE = Path(__file__).resolve().parent
POLICY_PATH = HERE / "mysql_version_policy.json"
COMPOSE_PATH = REPO_ROOT / "docker-compose.yml"
EXACT_TAG_RE = re.compile(r"^8\.4\.\d+(?:\.\d+)?$")
HUB_URL = "https://hub.docker.com/v2/repositories/library/mysql/tags?name=8.4.&page_size=100"


def vtuple(version: str) -> tuple[int, ...]:
    match = re.match(r"\d+(?:\.\d+)*", version.strip())
    if not match:
        raise ValueError(f"Không đọc được phiên bản: {version!r}")
    return tuple(int(x) for x in match.group(0).split("."))


def load_policy() -> dict:
    return json.loads(POLICY_PATH.read_text(encoding="utf-8"))


def compose_image() -> str:
    match = re.search(r"^\s*image:\s*(\S+)", COMPOSE_PATH.read_text(encoding="utf-8"), re.MULTILINE)
    if not match:
        raise ValueError("docker-compose.yml không có dòng image:")
    return match.group(1).strip("\"'")


def split_image(ref: str) -> tuple[str, str, str]:
    """'mysql:8.4.13.1@sha256:abc' -> ('mysql', '8.4.13.1', 'sha256:abc')."""
    name, _, digest = ref.partition("@")
    repo, _, tag = name.partition(":")
    return repo, tag, digest


def running_info() -> dict[str, str]:
    info: dict[str, str] = {}
    # Đọc phiên bản bằng tài khoản ứng dụng (quyền tối thiểu), không cần root
    with app_connect() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT VERSION() AS version, @@version_comment AS comment, "
            "@@version_compile_os AS os, @@version_compile_machine AS machine"
        )
        row = cur.fetchone()
    info.update({k: str(v) for k, v in row.items()})

    inspect = docker("inspect", CONTAINER, "--format", "{{.Config.Image}}|{{.Image}}|{{.State.Running}}").stdout
    config_image, image_id, running = inspect.decode().strip().split("|")
    info.update({"container_image": config_image, "image_id": image_id, "running": running})
    digests = docker("image", "inspect", image_id, "--format", "{{json .RepoDigests}}").stdout
    info["repo_digests"] = ",".join(json.loads(digests.decode() or "[]"))
    pkg = docker(
        "exec", CONTAINER, "rpm", "-q", "--qf", "%{VERSION}", "mysql-community-server-minimal", check=False
    ).stdout
    info["package_version"] = pkg.decode().strip()
    return info


def hub_latest_84(timeout: float = 10.0) -> tuple[str, list[str]]:
    tags: set[str] = set()
    url: str | None = HUB_URL
    for _ in range(5):
        if not url:
            break
        req = urllib.request.Request(url, headers={"User-Agent": "lanviet-db09-check"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - URL cố định
            data = json.loads(resp.read().decode())
        tags.update(r["name"] for r in data.get("results", []) if EXACT_TAG_RE.match(r.get("name", "")))
        url = data.get("next")
    ordered = sorted(tags, key=vtuple)
    return (ordered[-1] if ordered else ""), ordered


def run_checks(online: bool) -> tuple[int, list[str]]:
    policy = load_policy()
    lines: list[str] = []
    status = 0

    def report(level: str, label: str, detail: str) -> None:
        nonlocal status
        if level == "FAIL":
            status = 1
        elif level == "WARN" and status == 0:
            status = 2
        lines.append(f"[{level}] {label}: {detail}")

    image = compose_image()
    _, tag, digest = split_image(image)
    report(
        "PASS" if EXACT_TAG_RE.match(tag) and digest.startswith("sha256:") else "FAIL",
        "Compose khóa phiên bản cụ thể (tag + digest)",
        image,
    )
    report("PASS" if image == policy["pinned_image"] else "FAIL", "Compose khớp chính sách", policy["pinned_image"])

    info = running_info()
    lines.append(
        f"Đang chạy: VERSION()={info['version']} | gói máy chủ={info['package_version']} | "
        f"{info['comment']} | {info['os']}/{info['machine']}"
    )
    digest_ok = digest in info["repo_digests"] or info["image_id"] == digest
    report(
        "PASS" if info["running"] == "true" and digest_ok else "FAIL",
        "Container chạy đúng image đã khóa",
        f"{info['container_image']} (digest {digest[:19]}…)",
    )
    pkg = info["package_version"]
    report(
        "PASS" if pkg.startswith(policy["lts_series"] + ".") else "FAIL",
        "Thuộc dòng LTS còn hỗ trợ",
        f"{pkg} thuộc {policy['lts_series']}.x LTS",
    )
    report("PASS" if pkg == policy["pinned_version"] else "FAIL", "Phiên bản gói = phiên bản đã khóa", pkg)
    report(
        "PASS" if vtuple(info["version"])[:3] == vtuple(policy["pinned_version"])[:3] else "FAIL",
        "VERSION() khớp phần lõi của bản đã khóa",
        f"{info['version']} (MySQL không in số hotfix .1 trong VERSION(), xem gói)",
    )
    report(
        "PASS" if vtuple(pkg) >= vtuple(policy["minimum_patched_version"]) else "FAIL",
        "Không thấp hơn bản vá tối thiểu",
        f"{pkg} >= {policy['minimum_patched_version']}",
    )
    for adv in policy["advisories"]:
        if adv.get("fixed_in"):
            patched = vtuple(pkg) >= vtuple(adv["fixed_in"])
            report(
                "PASS" if patched else "FAIL",
                f"Đã vá theo {adv['name']}",
                f"bị ảnh hưởng {adv['mysql_server_84_affected']} ({adv['mysql_server_84_cves']} CVE, CVSS tối đa "
                f"{adv['max_cvss']}) -> sửa ở {adv['fixed_in']}",
            )
        else:
            lines.append(f"[INFO] {adv['name']}: {adv['mysql_server_84_affected']}")

    today = dt.date.today()
    next_review = dt.date.fromisoformat(policy["next_review"])
    report(
        "PASS" if today <= next_review else "WARN",
        "Hạn rà soát bản vá kế tiếp",
        f"hôm nay {today.isoformat()}, rà lại trước/đúng {next_review.isoformat()} (đợt CPU kế tiếp của Oracle)",
    )

    if online:
        try:
            latest, tags = hub_latest_84()
            newer = latest and vtuple(latest) > vtuple(policy["pinned_version"])
            report(
                "WARN" if newer else "PASS",
                "Docker Hub: bản 8.4.x mới nhất",
                f"{latest} ({len(tags)} tag 8.4.x) -> "
                + ("CÓ BẢN MỚI, cần nâng cấp và cập nhật chính sách" if newer else "đang dùng bản mới nhất"),
            )
        except OSError as exc:
            report("WARN", "Docker Hub", f"không kiểm được ({exc}); kiểm thủ công trước khi nộp")
    return status, lines


def main() -> int:
    use_utf8_stdout()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--online", action="store_true", help="hỏi Docker Hub để dò bản vá mới")
    args = parser.parse_args()
    status, lines = run_checks(args.online)
    print("\n".join(lines))
    print({0: "DB09_VERSION_CHECKS_PASSED", 1: "DB09_VERSION_CHECKS_FAILED", 2: "DB09_PASSED_WITH_WARNINGS"}[status])
    return status


if __name__ == "__main__":
    sys.exit(main())
