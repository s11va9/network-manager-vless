# SPDX-License-Identifier: GPL-2.0-or-later
"""Test real outbound filtering. Only run inside a fresh unshare --net namespace."""

from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Callable
from ipaddress import IPv4Network, IPv6Network
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from gi.repository import GLib

from nm_vless import routing, service, settings
from nm_vless.link import parse_link


def run(*args: str) -> str:
    return subprocess.run(list(args), text=True, capture_output=True, check=True).stdout


def sent(ip: str) -> bool:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        try:
            sock.sendto(b"fixture", (ip, 8000))
        except PermissionError:
            return False
    return True


def check_restart(binary: Path) -> None:
    """Keep the original TUN and filter while the service replaces its own Xray."""
    plugin = Mock()
    session = service.Session(
        plugin,
        parse_link("vless://fixture@203.0.113.10:443?security=tls&sni=server.example"),
        settings.TunnelOptions(kill_switch=True),
        binary,
    )
    context = GLib.MainContext.default()

    def wait_for(done: Callable[[], bool], *, protected: bool = True) -> None:
        deadline = time.monotonic() + 8
        while not done():
            assert time.monotonic() < deadline
            context.iteration(False)
            if protected:
                assert not sent("192.0.2.17")
            GLib.usleep(20_000)

    # The user namespace maps only one UID. Test the actual privilege drop at
    # package installation in CI. Both the TUN and nftables here are real.
    with (
        patch.object(service, "_privilege_drop_prefix", list),
        patch("nm_vless.service.pwd.getpwnam", return_value=SimpleNamespace(pw_uid=999)),
    ):
        try:
            session.start()
            wait_for(lambda: plugin.set_ip6_config.called)
            index = socket.if_nametoindex(session._tun_name)
            assert len(service._CHILDREN) == 1
            original = next(iter(service._CHILDREN))
            original.send_signal(signal.SIGTERM)
            wait_for(lambda: bool(session._restart_source))
            assert not service._CHILDREN
            assert not sent("192.0.2.17")
            wait_for(
                lambda: (
                    session._process is not None
                    and session._process._ready
                    and original not in service._CHILDREN
                    and bool(service._CHILDREN)
                )
            )
            assert not sent("192.0.2.17")
            assert socket.if_nametoindex(session._tun_name) == index
            plugin.set_config.assert_called_once()
            plugin.report_failure.assert_not_called()
        finally:
            session.stop()
            wait_for(lambda: not service._CHILDREN, protected=False)
    assert sent("192.0.2.17")
    assert routing.TABLE not in run(routing.NFT, "list", "tables")
    assert session._tun_name not in dict(socket.if_nameindex()).values()


def main() -> None:
    if os.readlink("/proc/self/ns/net") == os.environ[
        "ORIGINAL_NET_NS"
    ] or socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("expected isolated namespace")
    run("ip", "link", "set", "lo", "up")
    run("ip", "link", "add", "uplink", "type", "dummy")
    run("ip", "addr", "add", "192.0.2.1/24", "dev", "uplink")
    run("ip", "link", "set", "uplink", "up")
    if len(sys.argv) > 1:
        assert sent("192.0.2.17")
        check_restart(Path(sys.argv[1]))
        return
    run("ip", "link", "add", "vless0", "type", "dummy")
    run("ip", "addr", "add", "198.51.100.1/24", "dev", "vless0")
    run("ip", "link", "set", "vless0", "up")
    ipv6 = os.path.exists("/proc/net/if_inet6") and socket.has_ipv6
    if ipv6:
        run("ip", "-6", "addr", "add", "2001:db8::1/64", "dev", "uplink", "nodad")
        assert sent("2001:db8::17")
    assert sent("192.0.2.17")
    run(routing.NFT, "add", "table", "inet", "unrelated")
    index = socket.if_nametoindex("vless0")
    routing.lock(
        index,
        999,
        "192.0.2.17",
        443,
        [IPv4Network("192.0.2.19/32"), IPv6Network("2001:db8::19/128")],
    )
    if ipv6:
        assert not sent("2001:db8::17")
        assert sent("2001:db8::19")
    assert not sent("192.0.2.17")
    assert sent("192.0.2.19")
    assert sent("198.51.100.4")
    assert sent("127.0.0.1")
    try:
        routing.lock(index, 999, "192.0.2.17", 443, [])
    except routing.RoutingError:
        pass
    else:
        raise AssertionError("a second session took over the guard")
    run("ip", "link", "del", "vless0")
    assert not sent("192.0.2.17")
    routing.unlock()
    if ipv6:
        assert sent("2001:db8::17")
    assert sent("192.0.2.17")
    assert "unrelated" in run(routing.NFT, "list", "tables")


if __name__ == "__main__":
    main()
