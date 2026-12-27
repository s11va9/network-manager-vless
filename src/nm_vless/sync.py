# SPDX-License-Identifier: GPL-2.0-or-later
"""Synchronise the servers of a subscription with NetworkManager profiles."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Protocol

from nm_vless import settings
from nm_vless.link import VlessServer
from nm_vless.nmclient import (
    build_connection,
    has_legacy_user_data,
    owned_by_subscription,
    server_key,
    server_key_of,
    subscription_items,
    vpn_data,
)

__all__ = ["ConnectionStore", "SyncReport", "sync_subscription"]


class ConnectionStore(Protocol):
    """The subset of :class:`nm_vless.nmclient.NMSession` used for synchronisation."""

    def vless_connections(self) -> list[Any]: ...
    def active_uuids(self) -> set[str]: ...
    def add(self, connection: Any) -> Any: ...
    def update(self, remote: Any, connection: Any) -> None: ...
    def delete(self, remote: Any) -> None: ...
    def secrets(self, remote: Any) -> dict[str, str]: ...


@dataclass(slots=True, repr=False)
class SyncReport:
    added: list[str] = field(default_factory=list)
    updated: list[str] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    pending: list[str] = field(default_factory=list)
    kept_active: list[str] = field(default_factory=list)

    def summary(self) -> str:
        parts = [
            f"{len(self.added)} added",
            f"{len(self.updated)} updated",
            f"{len(self.unchanged)} unchanged",
            f"{len(self.removed)} removed",
        ]
        if self.pending:
            parts.append(f"{len(self.pending)} awaiting a second update before removal")
        if self.kept_active:
            parts.append(f"{len(self.kept_active)} kept because active")
        return ", ".join(parts)


def _match(
    servers: Sequence[VlessServer], existing: dict[str, Any]
) -> list[tuple[str, VlessServer]]:
    """Reserve matching identities before assigning keys to new or renamed siblings."""
    groups: dict[str, list[str]] = {}
    for key in existing:
        groups.setdefault(key.split("-")[0], []).append(key)
    remaining = set(range(len(servers)))
    keys: dict[int, str] = {}
    bases = [server_key(s) for s in servers]
    profiles = {key: vpn_data(remote) for key, remote in existing.items()}
    for level in range(3):
        for i in sorted(remaining):
            server = servers[i]
            candidates = groups.get(bases[i], [])
            for key in candidates:
                data = profiles[key]
                if level < 2 and (  # noqa: PLR2004 - final pass handles provider renames
                    data.get("sni", ""),
                    data.get("host", ""),
                    data.get("security", "none"),
                    data.get("method", ""),
                ) != (server.sni, server.host, server.security, server.method):
                    continue
                if level == 0 and existing[key].get_id() != server.name:
                    continue
                keys[i] = key
                remaining.remove(i)
                candidates.remove(key)
                break
    used = set(existing)
    for i in sorted(remaining):
        base = bases[i]
        key = base
        n = 0
        while key in used:
            n += 1
            key = f"{base}-{n}"
        keys[i] = key
        used.add(key)
    return [(keys[i], server) for i, server in enumerate(servers)]


def _is_current(
    store: ConnectionStore, remote: Any, server: VlessServer, subscription_id: str, key: str
) -> bool:
    data, secrets = settings.server_to_items(server)
    data.update(subscription_items(subscription_id, key))
    current = {
        k: v
        for k, v in vpn_data(remote).items()
        if k in settings.KNOWN_DATA_KEYS - settings.TUNNEL_KEYS
    }
    if current != data or has_legacy_user_data(remote):
        return False
    if any(
        s is None or not s.get_dns_priority()
        for s in (remote.get_setting_ip4_config(), remote.get_setting_ip6_config())
    ):
        return False
    credential = settings.secret_key(data)
    return store.secrets(remote).get(credential) == secrets[credential]


def sync_subscription(
    store: ConnectionStore,
    subscription_id: str,
    servers: Sequence[VlessServer],
    *,
    owner: str | None,
    pending: Sequence[str] = (),
    dry_run: bool = False,
) -> SyncReport:
    """Make the profiles of *subscription_id* match *servers*.

    Profiles are matched by server key, so user changes to autoconnect, tunnel
    options and IP settings survive updates. Active profiles are never deleted.

    Never infer ownership from a name or endpoint. Validate the entire plan
    before writing, and require two complete snapshots before pruning. With
    dry_run, validate the same plan but perform no NetworkManager writes.
    """
    if not servers:
        raise ValueError("subscription contains no supported servers; nothing was changed")
    report = SyncReport()
    existing: dict[str, Any] = {}
    stale = []
    for remote in owned_by_subscription(store.vless_connections(), subscription_id):
        key = server_key_of(remote)
        if not key:
            continue
        data = vpn_data(remote)
        if data.get(settings.secret_key(data) + "-flags", "0") != "0":
            raise ValueError("user-managed secret, automatic changes require manual review")
        if key in existing:
            stale.append(remote)
        else:
            existing[key] = remote

    changes = []
    for key, incoming in _match(servers, existing):
        server = incoming
        settings.check_protection(server, settings.TunnelOptions())
        remote = existing.pop(key, None)
        if remote is not None:
            previous = vpn_data(remote)
            # The profile name is local after import. A refresh never resets a rename.
            server = replace(server, name=remote.get_id())
            if (
                previous.get("security") in ("tls", "reality")
                and server.security != previous["security"]
            ):
                raise ValueError("TLS/REALITY change requires manual review")
            if _is_current(store, remote, server, subscription_id, key):
                report.unchanged.append(server.name)
                continue
        connection = build_connection(
            server, owner=owner, subscription_id=subscription_id, key=key, base=remote
        )
        changes.append((remote, connection))
    for remote, connection in changes:
        if remote is None:
            if not dry_run:
                store.add(connection)
            report.added.append(connection.get_id())
        else:
            if not dry_run:
                store.update(remote, connection)
            report.updated.append(connection.get_id())

    for remote in [*stale, *existing.values()]:
        uid = remote.get_uuid()
        if uid in store.active_uuids():
            report.kept_active.append(remote.get_id())
        elif uid not in pending:
            report.pending.append(uid)
        else:
            if not dry_run:
                store.delete(remote)
            report.removed.append(remote.get_id())
    return report
