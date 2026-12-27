# SPDX-License-Identifier: GPL-2.0-or-later
"""Bounded direct exceptions and a session-owned nftables output filter."""

from __future__ import annotations

import ipaddress
import re
import subprocess
from collections.abc import Iterable
from ipaddress import IPv4Network, IPv6Network
from typing import Final, TypeVar

Network = IPv4Network | IPv6Network
MAX_EXCEPTIONS: Final = 64
IPV4: Final = 4
MAX_PORT: Final = 65535
MAX_DOMAIN: Final = 253
MAX_ROUTES: Final = 1024
TABLE: Final = "nm_vless_guard"
NFT: Final = "/usr/sbin/nft"
_LABEL = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")


class RoutingError(ValueError):
    """Routing policy cannot be installed safely."""


def parse_exceptions(items: tuple[str, ...]) -> tuple[list[Network], list[str]]:
    if len(items) > MAX_EXCEPTIONS:
        raise RoutingError("at most 64 direct exceptions are supported")
    networks: list[Network] = []
    hosts = []
    for item in items:
        try:
            network = ipaddress.ip_network(item)
        except ValueError:
            if (
                "." not in item
                or len(item) > MAX_DOMAIN
                or not any(c.isalpha() for c in item)
                or not all(_LABEL.fullmatch(label) for label in item.split("."))
            ):
                raise RoutingError("expected an exact DNS name, IP or canonical CIDR") from None
            hosts.append(item)
        else:
            if not network.prefixlen or "%" in item:
                raise RoutingError("default routes and scoped addresses cannot be exceptions")
            networks.append(network)
    return networks, hosts


_Net = TypeVar("_Net", IPv4Network, IPv6Network)


def _subtract(routes: list[_Net], bypass: Iterable[_Net]) -> list[Network]:
    for excluded in sorted(bypass, key=lambda item: item.prefixlen):
        remaining: list[_Net] = []
        for route in routes:
            if excluded.subnet_of(route):
                remaining.extend(route.address_exclude(excluded))
            else:
                remaining.append(route)
        routes = remaining
        if not routes or len(routes) > MAX_ROUTES:
            raise RoutingError("direct exceptions cover all addresses or require too many routes")
    return list(routes)


def tunnel_routes(family: int, bypass: Iterable[Network]) -> list[Network]:
    """Subtract explicit exceptions. NM owns and tears down all resulting routes."""
    if family == IPV4:
        return _subtract(
            [IPv4Network("0.0.0.0/1"), IPv4Network("128.0.0.0/1")],
            (net for net in bypass if isinstance(net, IPv4Network)),
        )
    return _subtract(
        [IPv6Network("::/1"), IPv6Network("8000::/1")],
        (net for net in bypass if isinstance(net, IPv6Network)),
    )


def rules(ifindex: int, uid: int, gateway: str, port: int, bypass: Iterable[Network]) -> str:
    """Atomic creation only. Bind to the device index, never a reusable interface name."""
    address = ipaddress.ip_address(gateway)
    if "%" in gateway or uid <= 0 or ifindex <= 0 or not 1 <= port <= MAX_PORT:
        raise RoutingError("invalid kill switch endpoint")
    family = "ip" if address.version == IPV4 else "ip6"
    chain = f"inet {TABLE} output"
    commands = [
        f"create table inet {TABLE}",
        f"add chain {chain} {{ type filter hook output priority -5; policy drop; }}",
        f'add rule {chain} oifname "lo" accept',
        f"add rule {chain} meta oif {ifindex} accept",
        f"add rule {chain} meta skuid {uid} {family} daddr {address} "
        f"meta l4proto {{ tcp, udp }} th dport {port} accept",
        f"add rule {chain} ip protocol udp udp sport 68 udp dport 67 accept",
        f"add rule {chain} ip6 nexthdr udp udp sport 546 udp dport 547 accept",
        f"add rule {chain} ip6 hoplimit 255 icmpv6 type {{ "
        "nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept",
    ]
    for net in bypass:
        prefix = "ip" if net.version == IPV4 else "ip6"
        commands.append(f"add rule {chain} {prefix} daddr {net} accept")
    return "\n".join(commands) + "\n"


def _apply(script: str) -> None:
    try:
        subprocess.run(
            [NFT, "-f", "-"],
            input=script,
            text=True,
            capture_output=True,
            check=True,
            timeout=5,
            env={"PATH": "/usr/sbin:/usr/bin"},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RoutingError(
            "cannot change nm_vless_guard, check nftables and any existing kill switch"
        ) from exc


def unlock() -> None:
    """Remove only the reserved table, never flush the system ruleset."""
    _apply(f"delete table inet {TABLE}\n")


def lock(ifindex: int, uid: int, gateway: str, port: int, bypass: Iterable[Network]) -> None:
    _apply(rules(ifindex, uid, gateway, port, bypass))
