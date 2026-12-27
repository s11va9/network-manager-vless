# SPDX-License-Identifier: GPL-2.0-or-later
"""Release packaging must use the same upstream version and Xray pin."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from check_secrets import findings

import nm_vless

ROOT = Path(__file__).resolve().parent.parent


def test_rendered_rpm_uses_upstream_version_and_locked_xray() -> None:
    rendered = subprocess.run(
        ["sh", str(ROOT / "build-aux/build-rpm.sh"), "--spec-only"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    lock = (ROOT / "build-aux/xray.lock").read_text()
    match = re.search(r"^version=v(.+)$", lock, re.MULTILINE)
    assert match is not None
    assert re.search(rf"^Version:\s+{re.escape(nm_vless.__version__)}$", rendered, re.MULTILINE)
    assert f"Provides:       bundled(xray-core) = {match.group(1)}" in rendered
    assert not re.search(r"@[A-Z_]+@", rendered)


def test_release_notes_name_both_native_package_formats() -> None:
    notes = subprocess.run(
        ["sh", str(ROOT / "build-aux/release-notes.sh"), nm_vless.__version__],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    for filename in (
        f"network-manager-vless_{nm_vless.__version__}+ubuntu24.04_amd64.deb",
        f"network-manager-vless_{nm_vless.__version__}+deb13_amd64.deb",
        f"NetworkManager-vless-{nm_vless.__version__}-1.fc44.x86_64.rpm",
        f"NetworkManager-vless-{nm_vless.__version__}-1.fc45.x86_64.rpm",
    ):
        assert filename in notes
    assert "SELinux" in notes


def test_release_without_changelog_is_rejected() -> None:
    result = subprocess.run(
        ["sh", str(ROOT / "build-aux/release-notes.sh"), "9999.0.0"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert "no section" in result.stderr


def test_source_manifest_and_python_install_list() -> None:
    manifest = ROOT / "build-aux/package-files"
    lines = manifest.read_text().splitlines()
    assert lines == sorted(set(lines))
    for line in lines:
        assert line.startswith("./")
        path = ROOT / line
        assert path.resolve().is_relative_to(ROOT)
        assert not path.is_symlink()
        assert path.is_file()
    modules = {p.relative_to(ROOT).as_posix() for p in (ROOT / "src/nm_vless").glob("*.py")}
    modules.discard("src/nm_vless/_build_paths.py")
    installed = set(re.findall(r"'(src/nm_vless/[^']+\.py)'", (ROOT / "meson.build").read_text()))
    assert installed == modules
    expected = modules | {p.relative_to(ROOT).as_posix() for p in (ROOT / "tests").glob("*.py")}
    assert expected <= {line[2:] for line in lines}


def test_source_archive_never_expands_directories(tmp_path: Path) -> None:
    manifest = ROOT / "build-aux/package-files"
    tree = tmp_path / "source"
    for raw in manifest.read_text().splitlines():
        path = tree / raw
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    for relative in (
        ".env",
        ".aws/credentials",
        "debian/local.nmconnection",
        "src/nm_vless/subscriptions.json",
        "tests/unrelated.txt",
        "docs/images/private.png",
    ):
        path = tree / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    archive = tmp_path / "source.tar"
    subprocess.run(
        [
            "tar",
            "-C",
            str(tree),
            "--no-recursion",
            "--verbatim-files-from",
            "-T",
            str(manifest),
            "-cf",
            str(archive),
        ],
        check=True,
    )
    listing = subprocess.check_output(["tar", "-tf", str(archive)], text=True)
    assert listing == manifest.read_text()


@pytest.mark.parametrize(
    "sample",
    [
        b"-----BEGIN " + b"PRIVATE KEY-----",
        b"ghp_" + b"a" * 36,
        b"Authorization: Bearer " + b"X" * 24,
        b"password=" + b'"' + b"X" * 12 + b'"',
        b"https://provider.invalid/sub/" + b"x" * 40,
        b"https://provider.invalid/api/v2/sub/" + b"x" * 32,
        b"https://[2001:db8::1]:8080/sub/" + b"x" * 27,
        b"https://provider.invalid/?auth=" + b"x" * 30,
        b"vless://" + b"secret@" + b"vpn.internal:443",
        b"ss://" + b"a" * 30 + b"@vpn.internal:443",
        b"ss://" + b"a" * 48 + b"==#Example",
        b"trojan://" + b"x" * 32 + b"@vpn.internal:443",
        b"[vpn-secrets]\nuuid=example",
        b"01234567-" + b"89ab-4cde-8fed-0123456789ab",
    ],
)
def test_secret_guard_reports_category_only(sample: bytes) -> None:
    issues = findings(sample)
    assert issues
    assert sample not in str(issues).encode()


def test_secret_guard_covers_index_history_and_private_filenames(tmp_path: Path) -> None:
    git = shutil.which("git")
    if not git:
        pytest.skip("Git is unavailable in this build environment")
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }

    def run(*args: str) -> None:
        subprocess.run(
            [git, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.org", *args],
            cwd=tmp_path,
            env=env,
            check=True,
            capture_output=True,
        )

    def scan(*args: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [sys.executable, "-I", str(ROOT / "build-aux/check_secrets.py"), *args],
            cwd=tmp_path,
            env=env,
            check=False,
            capture_output=True,
        )

    run("init", "--quiet")
    sample = tmp_path / "source.txt"
    token = b"ghp_" + b"x" * 36
    sample.write_bytes(token)
    run("add", "source.txt")
    sample.write_text("clean")
    staged = scan()
    assert staged.returncode == 1
    assert b"service token" in staged.stderr
    assert token not in staged.stdout + staged.stderr
    run("-c", "commit.gpgsign=false", "commit", "-qm", "Synthetic history")
    run("add", "source.txt")
    run("-c", "commit.gpgsign=false", "commit", "-qm", "Clean version")
    assert scan().returncode == 0
    old = scan("--history")
    assert old.returncode == 1
    assert b"service token" in old.stderr
    assert token not in old.stdout + old.stderr
    for path in ("netplan-private-marker.yaml", "dist/private-audit/private-marker.md"):
        private = tmp_path / path
        private.parent.mkdir(parents=True, exist_ok=True)
        private.write_bytes(b"")
        run("add", "-f", path)
    flagged = scan()
    assert flagged.returncode == 1
    assert flagged.stderr.count(b"private file") == 4  # worktree and index
    assert b"private-marker" not in flagged.stdout + flagged.stderr
