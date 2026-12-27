# SPDX-License-Identifier: GPL-2.0-or-later
"""Offline guard against committing connection exports and common credential formats.

The output contains object numbers and categories only. No matched text, file
names or Git messages are printed, even for files with credentials in the name.
This complements manual review, it cannot identify arbitrary passwords or images.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

_PRIVATE = re.compile(
    rb"(?:^|/)(?:\.private|backups|private-audit|BACKLOG\.md|"
    rb"\.env(?:\..*)?|\.aws|\.codex|\.agents|\.netrc|\.npmrc|\.pypirc|"
    rb"subscriptions\.json(?:\.[^/]*)?|\.subscriptions-[^/]+|[^/]*\.nmconnection\.[^/]+|"
    rb"(?:90-NM|netplan)-[^/]*\.ya?ml|"
    rb"[^/]*\.(?:key|pem|pfx|p12|nmconnection|vless|ovpn)|id_(?:rsa|ed25519))(?:/|$)",
    re.I,
)
_PATTERNS = {
    "private key": re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"),
    "service token": re.compile(
        rb"\b(?:gh[pousr]_[a-zA-Z0-9]{30,}|github_pat_[a-zA-Z0-9_]{40,}|"
        rb"AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{16,}|sk-(?:proj-)?[\w-]{25,})\b"
    ),
    "HTTP credentials": re.compile(
        rb"(?i)(?:https?://[^\s/:@]{1,128}:[^/\s@]{4,}@|"
        rb"(?:authorization[\"']?\s*:\s*[\"']?(?:bearer|basic)\s+)[\w.+/=-]{10,}|"
        rb"[?&](?:access_token|token|key|password|api_key|auth|secret)=[\w.+%/=-]{8,})"
    ),
    "literal credential": re.compile(
        rb"""(?i)\b(?:password|passwd|secret|access_token|api_key|token)["']?\s*[:=]\s*"""
        rb"""["'](?!fixture(?:-password)?["'])[\w:+/=.@%-]{8,}["']"""
    ),
    "VPN credentials": re.compile(rb"(?im)^\s*\[vpn-secrets\]\s*$"),
    "encoded Shadowsocks link": re.compile(
        rb"""(?i)\bss://[a-z0-9+/_-]{24,}={0,2}(?=[#\s"'<>]|$)"""
    ),
    "subscription URL": re.compile(
        rb"""(?i)https://(?:[a-z0-9.-]+|\[[0-9a-f:]+\])(?::\d+)?/"""
        rb"""(?:(?:[\w.-]+/){0,5}sub(?:scribe|scription)?/)?[\w=-]{24,}"""
    ),
}
_LINK = re.compile(rb"""(?i)(?:vless|trojan|ss)://([^@\s"'<>]+)@([^/?#\s"'<>]+)""")
_FIXTURE = re.compile(
    rb"(?i)(?:(?:[\w-]+\.)*(?:example(?:\.(?:org|net|com))?|invalid|test)|"
    rb"(?:192\.0\.2|198\.51\.100|203\.0\.113|127\.0\.0)\.\d{1,3}|"
    rb"\[2001:db8:[a-f0-9:]+\]|localhost)(?::[\d{}a-z_]+)?"
)
_UUID = re.compile(rb"(?i)\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b")
_TEST_IDS = {
    b"b831381d-6324-4d53-ad4f-8cda48b30811",
    b"00000000-0000-4000-8000-000000000000",
    b"00000000-0000-4000-8000-000000000001",
}


def findings(data: bytes) -> set[str]:
    result = {name for name, pattern in _PATTERNS.items() if pattern.search(data)}
    if any(m.group().lower() not in _TEST_IDS for m in _UUID.finditer(data)):
        result.add("non-fixture UUID")
    if any(not _FIXTURE.fullmatch(m[2]) and b"{" not in m[1] for m in _LINK.finditer(data)):
        result.add("VPN link")
    return result


def _git(*args: str) -> bytes:
    git = shutil.which("git")
    if not git:
        raise OSError("git is required")
    return subprocess.run([git, *args], capture_output=True, check=True).stdout


def _worktree() -> Iterator[tuple[bytes, bytes]]:
    for name in _git("ls-files", "-co", "--exclude-standard", "-z").split(b"\0"):
        if not name:
            continue
        path = Path(os.fsdecode(name))
        if path.is_symlink():
            yield name, os.fsencode(os.readlink(path))
        elif path.is_file():
            yield name, path.read_bytes()


def _objects(history: bool) -> Iterator[tuple[bytes, bytes]]:
    # Read the index as well, a staged file can differ from a clean working copy.
    seen: set[bytes] = set()
    for record in _git("ls-files", "--stage", "-z").split(b"\0"):
        if not record:
            continue
        mode, _, name = record.partition(b"\t")
        sha = mode.split()[1]
        seen.add(sha)
        yield name, _git("cat-file", "blob", sha.decode("ascii"))
    if not history:
        return
    for line in _git("rev-list", "--objects", "--all").splitlines():
        sha, _, name = line.partition(b" ")
        if sha in seen:
            yield name, b""
            continue
        seen.add(sha)
        oid = sha.decode("ascii")
        kind = _git("cat-file", "-t", oid).strip()
        if kind in (b"blob", b"commit", b"tag"):
            yield name, _git("cat-file", kind.decode("ascii"), oid)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--history", action="store_true", help="include all locally reachable refs")
    args = parser.parse_args()
    failed = False
    for label, inputs in (("worktree", _worktree()), ("Git", _objects(args.history))):
        count = 0
        for count, (name, data) in enumerate(inputs, 1):
            issues = findings(data) | findings(name)
            if _PRIVATE.search(name):
                issues.add("private file")
            for issue in sorted(issues):
                print(f"{label} object {count}: {issue}", file=sys.stderr)
                failed = True
        print(f"{label}: checked {count} entries")
    return int(failed)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, subprocess.SubprocessError):
        sys.exit("Unable to read all Git objects. Run from the repository root.")
