# SPDX-License-Identifier: GPL-2.0-or-later
"""The ``nm-vless`` command: import links and manage subscriptions.

Links and subscription URLs are credentials. Pass ``-`` instead of the value to
read it from standard input (hidden when typed in a terminal), which keeps it
out of the shell history and the process list.
"""

from __future__ import annotations

import argparse
import dataclasses
import getpass
import logging
import math
import os
import pwd
import shutil
import socket
import subprocess
import sys
import warnings
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import gi

gi.require_version("NM", "1.0")
from gi.repository import NM, Gio, GLib

from nm_vless import SERVICE_TYPE, __version__, diagnostics, probe, routing, settings, xray
from nm_vless.link import LinkError, format_link, parse_link
from nm_vless.nmclient import (
    TUNNEL_DNS_PRIORITY,
    NMError,
    NMSession,
    build_connection,
    leaks_dns,
    owned_by_subscription,
    server_key_of,
    subscription_of,
    vpn_data,
)
from nm_vless.subscription import (
    DEFAULT_USER_AGENT,
    ParsedSubscription,
    Subscription,
    SubscriptionError,
    SubscriptionStore,
    fetch,
    parse_subscription,
    safe_update_error,
    validate_url,
)
from nm_vless.sync import SyncReport, sync_subscription

_ERRORS = (LinkError, NMError, SubscriptionError, settings.SettingsError, xray.XrayError)


class CliError(RuntimeError):
    """An error reported to the user without a traceback."""


def _current_user() -> str:
    return pwd.getpwuid(os.getuid()).pw_name


def _read_secret(value: str, prompt: str) -> str:
    if value != "-":
        return value
    if sys.stdin.isatty():
        # getpass normally falls back to echoing input if the terminal cannot
        # disable echo. Refuse that fallback for subscription URLs and links.
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                return getpass.getpass(f"{prompt}: ").strip()
            except (getpass.GetPassWarning, EOFError):
                raise CliError(
                    "cannot read hidden input, use a private input file or pipe"
                ) from None
    line = sys.stdin.readline(65537)
    if len(line) > 65536:  # noqa: PLR2004 - link limit plus line ending
        raise CliError("input too long")
    return line.strip()


def _format_bytes(value: int | None) -> str:
    if value is None:
        return "?"
    size = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":  # noqa: PLR2004
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024
    return f"{value} B"  # pragma: no cover


def _table(rows: Sequence[Sequence[str]], header: Sequence[str]) -> str:
    widths = [max(len(str(r[i])) for r in [header, *rows]) for i in range(len(header))]
    lines = [
        "  ".join(str(c).ljust(w) for c, w in zip(row, widths, strict=True)).rstrip()
        for row in [header, *rows]
    ]
    return "\n".join(lines)


# --- commands ---------------------------------------------------------------------------------


def cmd_import(args: argparse.Namespace) -> int:
    server = parse_link(_read_secret(args.link, "server link"))
    if args.name:
        server = dataclasses.replace(server, name=args.name)
    tunnel = settings.tunnel_from_items(
        {
            "ipv6": "no" if args.no_ipv6 else "yes",
            "kill-switch": "yes" if args.kill_switch else "no",
            "bypass": args.bypass,
            "allow-unencrypted": "yes" if args.allow_unencrypted else "no",
        }
    )
    settings.check_protection(server, tunnel)
    owner = None if args.shared else _current_user()
    remote = NMSession().add(build_connection(server, owner=owner, tunnel=tunnel))
    print(f"Created connection {server.name!r} ({remote.get_uuid()})")
    print(f"Connect with: nmcli connection up uuid {remote.get_uuid()}")
    return 0


def link_to_keyfile(link: str, *, require_protection: bool = False) -> str:
    """Return the connection settings for *link* in GKeyFile format.

    Used by the GNOME editor plugin, which keeps all link parsing in one place.
    Groups: ``[connection]`` (``id``), ``[vpn]`` (vpn.data) and ``[vpn-secrets]``.
    """
    server = parse_link(link)
    if require_protection:
        settings.check_protection(server, settings.TunnelOptions())
    data, secrets = settings.server_to_items(server)
    keyfile = GLib.KeyFile()
    keyfile.set_string("connection", "id", server.name)
    for key, value in data.items():
        keyfile.set_string("vpn", key, value)
    for key, value in secrets.items():
        keyfile.set_string("vpn-secrets", key, value)
    text, _length = keyfile.to_data()
    return str(text)


def cmd_validate_profile(_args: argparse.Namespace) -> int:
    text = sys.stdin.read(131072)
    keyfile = GLib.KeyFile()
    try:
        keyfile.load_from_data(text, len(text.encode()), GLib.KeyFileFlags.NONE)
        data = {k: keyfile.get_string("vpn", k) for k in keyfile.get_keys("vpn")[0]}
        key = settings.secret_key(data)
        secrets = {key: keyfile.get_string("vpn-secrets", key)}
    except GLib.Error:
        raise CliError("invalid connection settings") from None
    settings.check_protection(
        settings.server_from_items("VPN", data, secrets), settings.tunnel_from_items(data)
    )
    print("ok")
    return 0


def cmd_parse_link(args: argparse.Namespace) -> int:
    if sys.stdout.isatty():
        raise CliError("parse-link requires a private output pipe")
    sys.stdout.write(
        link_to_keyfile(sys.stdin.read(65537).strip(), require_protection=args.require_protection)
    )
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    nm = NMSession()
    remote = nm.find(args.connection)
    server = settings.server_from_items(remote.get_id(), vpn_data(remote), nm.secrets(remote))
    print(format_link(server))
    return 0


def cmd_test(args: argparse.Namespace) -> int:
    """Fetch URLs through a server without connecting the VPN."""
    for url in args.urls:
        try:
            validate_url(url)
        except SubscriptionError:
            raise CliError("only https:// URLs can be tested") from None
    if os.geteuid() == 0:
        raise CliError("run nm-vless test as the desktop user without sudo")
    if not math.isfinite(args.timeout) or args.timeout <= 0 or args.timeout > 300:  # noqa: PLR2004
        raise CliError("--timeout must be positive and at most 300 seconds")
    if args.only and not args.urls:
        raise CliError("--only requires an HTTPS URL")
    nm = NMSession()
    remote = nm.find(args.connection)
    server = settings.server_from_items(remote.get_id(), vpn_data(remote), nm.secrets(remote))
    settings.check_protection(server, settings.tunnel_from_items(vpn_data(remote)))
    name = "VPN" if args.redact else repr(server.name)
    print(f"Testing {name} via an isolated Xray probe ({server.protocol})...")
    targets = args.urls if args.only else [*probe.DEFAULT_URLS, *args.urls]
    report = probe.run_probe(
        server, targets, timeout=args.timeout, trace=not args.only and not args.redact
    )
    for index, result in enumerate(report.results, 1):
        mark = "ok" if result.ok else "FAIL"
        destination = f"target {index}" if args.redact else urlsplit(result.url).hostname
        print(f"[{mark}] {destination}: {result.detail} ({result.seconds:.2f} s)")
    if report.exit_ip and not args.redact:
        print(f"Traffic leaves from {report.exit_ip} ({report.exit_country or 'unknown country'})")
    if report.xray_messages:
        print("xray messages:")
        for line in report.xray_messages[-20:]:
            print(f"  {line}")
    failed = [r for r in report.results if not r.ok]
    if failed and len(failed) < len(report.results):
        print(
            "Some sites work and others do not: the server (or its hosting provider) does not "
            "forward traffic to them. Try another server; browsers show this as "
            "'connection closed' (ERR_CONNECTION_CLOSED)."
        )
    elif failed:
        print("Nothing opens through this server: check its settings or try another server.")
    return 0 if not failed else 1


def cmd_list(_args: argparse.Namespace) -> int:
    nm = NMSession()
    active = nm.active_uuids()
    subs = {s.id: s.name for s in SubscriptionStore().load()}
    rows = []
    for remote in sorted(nm.vless_connections(), key=lambda c: c.get_id().lower()):
        data = vpn_data(remote)
        sub_id = subscription_of(remote)
        rows.append(
            (
                "*" if remote.get_uuid() in active else "",
                remote.get_id(),
                data.get("protocol", "vless"),
                f"{data.get('address', '?')}:{data.get('port', '?')}",
                f"{data.get('network', 'tcp')}/{data.get('security', 'none')}",
                subs.get(sub_id, sub_id or "") if sub_id else "",
                remote.get_uuid(),
            )
        )
    if not rows:
        print("No Xray VPN connections. Add one with: nm-vless import -")
        return 0
    print(_table(rows, ("", "NAME", "PROTOCOL", "SERVER", "TRANSPORT", "SUBSCRIPTION", "UUID")))
    return 0


def _download(url: str, user_agent: str) -> ParsedSubscription:
    result = fetch(url, user_agent=user_agent or DEFAULT_USER_AGENT)
    return parse_subscription(result.body, result.headers)


def _update_subscription(
    nm: NMSession,
    sub: Subscription,
    *,
    quiet: bool,
    parsed: ParsedSubscription | SubscriptionError,
    dry_run: bool = False,
) -> SyncReport | None:
    """Apply a downloaded snapshot once the store revision has been checked."""
    if dry_run:
        # Keep attempt counters, removal confirmations and errors untouched.
        sub = dataclasses.replace(sub)
    sub.mark_attempted()
    try:
        if isinstance(parsed, SubscriptionError):
            raise parsed
        if parsed.errors:
            raise SubscriptionError("incomplete subscription, profiles left unchanged")
        if parsed.unsupported and not quiet:
            kinds = ", ".join(f"{k}: {n}" for k, n in sorted(parsed.unsupported.items()))
            print(f"{sub.name}: skipped unsupported links: {kinds}", file=sys.stderr)
        report = sync_subscription(
            nm,
            sub.id,
            parsed.servers,
            owner=_current_user(),
            pending=sub.pending_removal,
            dry_run=dry_run,
        )
        sub.pending_removal = report.pending
    except (*_ERRORS, ValueError) as exc:
        sub.pending_removal = []
        sub.last_error = safe_update_error(str(exc))
        print(f"nm-vless: {sub.last_error}", file=sys.stderr)
        return None
    sub.mark_updated(parsed)
    if not quiet:
        prefix = "Dry run — " if dry_run else ""
        print(f"{prefix}{sub.name}: {report.summary()}")
    return report


TIMER_UNIT = "nm-vless-subscriptions.timer"
PROXY_GUARD_UNIT = "nm-vless-proxy-guard.service"


def _ensure_update_timer() -> str | None:
    """Start the user timer that updates subscriptions; return a problem, if any.

    Packages enable the timer globally, but a running session only picks it up at
    the next login, so it is started here as soon as the first subscription exists.
    """
    systemctl = shutil.which("systemctl")
    if systemctl is None:
        return "systemctl not found; run 'nm-vless subscription update' periodically"
    completed = subprocess.run(
        [systemctl, "--user", "enable", "--now", TIMER_UNIT],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if completed.returncode != 0:
        return f"cannot start {TIMER_UNIT}"
    if subprocess.run(
        [systemctl, "--user", "--quiet", "is-active", TIMER_UNIT], timeout=5, check=False
    ).returncode:
        return f"{TIMER_UNIT} is inactive"
    return None


def report_to_keyfile(sub: Subscription, report: SyncReport, *, timer_active: bool = True) -> str:
    """Summary of an added subscription in GKeyFile format (read by the editor)."""
    keyfile = GLib.KeyFile()
    keyfile.set_boolean("subscription", "timer-active", timer_active)
    keyfile.set_string("subscription", "id", sub.id)
    keyfile.set_string("subscription", "name", sub.name)
    keyfile.set_integer("subscription", "update-interval-hours", sub.update_interval_hours)
    for field in ("added", "updated", "unchanged", "removed", "kept_active"):
        keyfile.set_integer("subscription", field.replace("_", "-"), len(getattr(report, field)))
    text, _length = keyfile.to_data()
    return str(text)


def cmd_sub_add(args: argparse.Namespace) -> int:
    url = validate_url(_read_secret(args.url, "Subscription URL"))
    store = SubscriptionStore()
    subs = store.load()
    if any(s.url == url for s in subs):
        raise CliError("this subscription is already added")

    user_agent = args.user_agent or ""
    parsed = _download(url, user_agent)
    with store.locked():
        subs = store.load()
        if any(s.url == url for s in subs):
            raise CliError("this subscription is already added")
        name = args.name or parsed.title or f"subscription-{len(subs) + 1}"
        if any(name in (s.name, s.id) for s in subs):
            raise CliError("this subscription name already exists, use --name")

        sub = Subscription(id=Subscription.new_id(), url=url, name=name, user_agent=user_agent)
        if parsed.errors or not parsed.servers:
            raise SubscriptionError("subscription contains invalid links or no supported servers")
        for server in parsed.servers:
            settings.check_protection(server, settings.TunnelOptions())
        nm = NMSession()
        subs.append(sub)
        sub.last_error = "incomplete import, retry update"
        store.save(subs)  # persist the owner before the first NetworkManager write
        report = _update_subscription(nm, sub, quiet=args.keyfile, parsed=parsed)
        store.save(subs)
    if report is None:
        return 1
    try:
        timer_problem = _ensure_update_timer()
    except (OSError, subprocess.TimeoutExpired):
        timer_problem = "cannot start automatic updates"
    if args.keyfile:
        sys.stdout.write(report_to_keyfile(sub, report, timer_active=timer_problem is None))
    elif timer_problem:
        print(f"Added subscription {name!r} (id {sub.id})")
    else:
        print(
            f"Added subscription {name!r} (id {sub.id}), updated every "
            f"{sub.update_interval_hours} h"
        )
    if timer_problem:
        print(f"nm-vless: warning: {timer_problem}", file=sys.stderr)
    return 0


def cmd_sub_update(args: argparse.Namespace) -> int:
    store = SubscriptionStore()
    with store.locked():
        subs = store.load()
    selected = [store.get(subs, ident) for ident in dict.fromkeys(args.ids)] if args.ids else subs
    if args.due:
        selected = [sub for sub in selected if sub.is_due()]
    if not selected:
        if not args.quiet and not args.due:
            print("No subscriptions. Add one with: nm-vless subscription add -")
        return 0
    success = True
    for snapshot in selected:
        response: ParsedSubscription | SubscriptionError
        try:
            response = _download(snapshot.url, snapshot.user_agent)
        except SubscriptionError as exc:
            response = exc
        with store.locked():
            subs = store.load()
            sub = next((item for item in subs if item.id == snapshot.id), None)
            if sub is None or sub != snapshot:
                print(
                    "subscription changed while downloading, ignoring stale response",
                    file=sys.stderr,
                )
                success = False
                continue
            result = _update_subscription(
                NMSession(), sub, quiet=args.quiet, parsed=response, dry_run=args.dry_run
            )
            success &= result is not None
            if not args.dry_run:
                store.save(subs)
    return 0 if success else 1


def cmd_sub_list(args: argparse.Namespace) -> int:
    subs = SubscriptionStore().load()
    if not subs:
        print("No subscriptions. Add one with: nm-vless subscription add -")
        return 0
    nm = NMSession()
    connections = nm.vless_connections()
    rows = []
    for sub in subs:
        traffic = sub.traffic
        used = (traffic.get("upload") or 0) + (traffic.get("download") or 0)
        usage = (
            f"{_format_bytes(used)} / {_format_bytes(traffic.get('total'))}"
            if traffic.get("total")
            else ""
        )
        expire = traffic.get("expire")
        rows.append(
            (
                sub.id,
                sub.name,
                str(len(owned_by_subscription(connections, sub.id))),
                sub.last_update or "never",
                usage,
                datetime.fromtimestamp(expire, UTC).date().isoformat() if expire else "",
                "error: " + sub.display_error if sub.last_error else "",
            )
        )
    print(_table(rows, ("ID", "NAME", "SERVERS", "UPDATED", "TRAFFIC", "EXPIRES", "STATUS")))
    if args.show_urls:
        for sub in subs:
            print(f"{sub.id}: {sub.url}")
    return 0


def cmd_sub_remove(args: argparse.Namespace) -> int:
    store = SubscriptionStore()
    subs = store.load()
    sub = store.get(subs, args.id)
    nm = NMSession()
    owned = owned_by_subscription(nm.vless_connections(), sub.id)
    if not args.keep_connections and nm.active_uuids().intersection(r.get_uuid() for r in owned):
        raise CliError("disconnect active servers first or use --keep-connections")
    for remote in owned:
        if args.keep_connections:
            nm.detach(remote)
        else:
            nm.delete(remote)
            print(f"Deleted connection {remote.get_id()!r}")
    subs.remove(sub)
    store.save(subs)
    print(f"Removed subscription {sub.name!r}")
    return 0


def cmd_proxy_guard(_args: argparse.Namespace) -> int:
    from nm_vless import proxyguard  # noqa: PLC0415 - desktop only

    logging.basicConfig(level=logging.INFO, format="%(message)s")
    return proxyguard.run()


def cmd_policy(args: argparse.Namespace) -> int:
    with SubscriptionStore().locked():
        nm = NMSession()
        remote = nm.find(args.connection)
        if remote.get_uuid() in nm.active_uuids():
            raise CliError("disconnect before changing the routing policy")
        data = vpn_data(remote)
        if args.kill_switch is not None:
            data["kill-switch"] = args.kill_switch
        if args.bypass is not None:
            data["bypass"] = args.bypass
        policy = settings.tunnel_from_items(data)
        server = settings.server_from_items(remote.get_id(), data, nm.secrets(remote))
        settings.check_protection(server, policy)
        profile = build_connection(
            server,
            owner=None,
            base=remote,
            tunnel=policy,
            subscription_id=subscription_of(remote),
            key=server_key_of(remote),
        )
        nm.update(remote, profile)
    print("Saved VPN policy")
    return 0


def cmd_manage(_args: argparse.Namespace) -> int:
    from nm_vless.manager import run  # noqa: PLC0415 - load GTK only in the desktop app

    return run()


def cmd_unlock(_args: argparse.Namespace) -> int:
    if os.geteuid() != 0:
        raise CliError("run sudo nm-vless unlock after disconnecting the VPN")
    if any(
        path.name.startswith(diagnostics.TUN_PREFIX) and diagnostics.is_tun_device(path.name)
        for path in Path("/sys/class/net").iterdir()
    ):
        raise CliError("disconnect the VPN before removing the kill switch")
    try:
        routing.unlock()
    except routing.RoutingError as exc:
        raise CliError(str(exc)) from exc
    print("Removed nm_vless_guard")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    """Verify that the plugin and its dependencies are installed correctly."""
    ok = True

    def report(passed: bool, message: str) -> None:
        nonlocal ok
        ok &= passed
        if args.redact and ":" in message:
            message = message.partition(":")[0]
        print(f"[{'ok' if passed else 'FAIL'}] {message}")

    def warn(message: str) -> None:
        print(f"[warn] {message}")

    plugins = [p for p in NM.VpnPluginInfo.list_load() if p.get_service() == SERVICE_TYPE]
    report(
        bool(plugins),
        f"plugin registered: {plugins[0].get_filename()}"
        if plugins
        else "plugin not registered with NetworkManager (is nm-vless-service.name installed?)",
    )
    if plugins:
        program = plugins[0].get_program()
        report(
            bool(program) and os.access(program, os.X_OK),
            f"service program: {program or 'missing'}",
        )
    from nm_vless.service import _privilege_drop_prefix  # noqa: PLC0415

    try:
        path = xray.find_xray()
        version = xray.ensure_supported(path, prefix=_privilege_drop_prefix())
        report(True, f"xray: {path} ({version})")
    except xray.XrayError as exc:
        report(False, f"xray: {exc}")
    try:
        account = pwd.getpwnam("nm-vless")
        report(bool(account.pw_uid and account.pw_gid), "nm-vless non-root UID and GID")
    except KeyError:
        report(False, "user nm-vless is missing: run 'sudo systemd-sysusers'")
    report(
        bool(shutil.which("setpriv", path="/usr/sbin:/usr/bin:/sbin:/bin")),
        "setpriv for Xray privilege drop",
    )
    if not os.access(routing.NFT, os.X_OK):
        warn("nftables is unavailable, kill switch profiles cannot connect")
    report(Path("/dev/net/tun").exists(), "TUN support (/dev/net/tun)")
    try:
        nm = NMSession()
        report(
            True,
            "NetworkManager is running"
            if args.redact
            else f"NetworkManager {nm.client.get_version()} is running",
        )
    except NMError as exc:
        report(False, str(exc))
        return 1

    for label, problems in (("routing or proxy", bypass_problems()), ("DNS", dns_problems(nm))):
        if problems and args.redact:
            warn(f"{len(problems)} {label} issue(s), run locally without --redact for details")
        else:
            for problem in problems:
                warn(problem)
    return 0 if ok else 1


def _resolved_root_domains(client: NM.Client) -> set[int] | None:
    """Return link indices handling the DNS root, or None if the state is unavailable."""
    bus = client.get_dbus_connection()
    if bus is None:
        return None
    try:
        reply = bus.call_sync(
            "org.freedesktop.resolve1",
            "/org/freedesktop/resolve1",
            "org.freedesktop.DBus.Properties",
            "Get",
            GLib.Variant("(ss)", ("org.freedesktop.resolve1.Manager", "Domains")),
            GLib.VariantType.new("(v)"),
            Gio.DBusCallFlags.NO_AUTO_START,
            1000,
            None,
        )
    except GLib.Error:
        return None
    domains = reply.get_child_value(0).get_variant()
    if not domains.is_of_type(GLib.VariantType.new("a(isb)")):
        return None
    return {index for index, name, _route_only in domains.unpack() if name == "."}


def dns_problems(nm: NMSession) -> list[str]:
    """Report profile settings separately from actual active resolver selection."""
    problems = [
        f"{remote.get_id()!r} may send DNS queries outside the tunnel; fix it with: "
        f"nmcli connection modify uuid {remote.get_uuid()} "
        f"ipv4.dns-priority {TUNNEL_DNS_PRIORITY} ipv6.dns-priority {TUNNEL_DNS_PRIORITY}"
        for remote in nm.vless_connections()
        if leaks_dns(remote)
    ]
    entries = nm.client.get_dns_configuration() or []
    tunnel = [e for e in entries if (e.get_interface() or "").startswith(diagnostics.TUN_PREFIX)]
    if not tunnel:
        if nm.active_uuids().intersection(c.get_uuid() for c in nm.vless_connections()):
            problems.append("VPN is active but no tunnel DNS entry is visible in NetworkManager")
        return problems
    priority = min(e.get_priority() for e in tunnel)
    for entry in entries:
        if entry not in tunnel and entry.get_priority() <= priority:
            problems.append(
                f"competing DNS priority on {entry.get_interface()} ({entry.get_priority()})"
            )
    # libnm can omit routing-only domains from its DNS configuration. When NM
    # uses resolved, check the routes that the resolver actually accepted.
    if nm.client.get_dns_mode() == "systemd-resolved":
        roots = _resolved_root_domains(nm.client)
        try:
            indices = {socket.if_nametoindex(e.get_interface()) for e in tunnel}
        except OSError:
            roots = None  # The device disappeared during the check.
        if roots is None:
            problems.append("cannot verify VPN DNS routing, check resolvectl status")
        elif not roots.intersection(indices):
            problems.append("no catch-all DNS domain for this VPN, check resolvectl status")
        elif len(roots) > 1:
            problems.append("multiple catch-all DNS routes, check resolvectl status")
    elif not any("~." in (e.get_domains() or []) for e in tunnel):
        problems.append("no catch-all DNS domain reported for this VPN, check resolvectl status")
    return problems


def _proxy_guard_running() -> bool:
    systemctl = shutil.which("systemctl")
    if systemctl is None:
        return False
    try:
        return (
            subprocess.run(
                [systemctl, "--user", "--quiet", "is-active", PROXY_GUARD_UNIT],
                check=False,
                timeout=5,
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        return False


def bypass_problems() -> list[str]:
    """Explain configurations that make traffic bypass the Xray VPN tunnel."""
    issues: list[str] = []
    routes = diagnostics.default_routes(issues)
    problems = issues + [
        f"tunnel {route.dev} (another VPN client?) has the route {route.destination} "
        f"with metric {route.metric}; it may take precedence over this VPN. "
        "Disconnect the other client."
        for route in diagnostics.competing_tunnels(routes, diagnostics.own_devices(routes))
    ]
    proxy = diagnostics.gnome_proxy_settings()
    local = diagnostics.local_proxy(proxy) if proxy else None
    if local and proxy and diagnostics.has_remote_proxy(proxy):
        problems.append("mixed local and remote system proxy settings, automatic override disabled")
    elif local and not _proxy_guard_running():
        problems.append(
            f"the system proxy points to {local} (another VPN client's local proxy); "
            "browsers and other applications that use it bypass this VPN. "
            f"{PROXY_GUARD_UNIT} turns it off while this VPN is connected; enable it "
            f"with: systemctl --user enable --now {PROXY_GUARD_UNIT}"
        )
    variables = diagnostics.env_local_proxies(os.environ)
    if variables:
        problems.append(
            f"{', '.join(variables)} in this session point to a local proxy; programs "
            "started with these variables bypass this VPN and fail once that proxy stops. "
            "Remove them and restart the programs (or log out and back in)."
        )
    return problems


# --- argument parsing ------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nm-vless",
        description="Manage VLESS, Trojan and Shadowsocks connections for NetworkManager.",
        epilog="Pass '-' instead of a link or URL to enter it without exposing it in "
        "the shell history.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    def add(
        name: str,
        func: Callable[[argparse.Namespace], int],
        help_text: str,
        aliases: Sequence[str] = (),
    ) -> argparse.ArgumentParser:
        sub = commands.add_parser(
            name, help=help_text, description=help_text, aliases=list(aliases)
        )
        sub.set_defaults(func=func)
        return sub

    p = add("import", cmd_import, "create a connection from a server link")
    p.add_argument("link", help="server link, or '-' to read it from stdin")
    p.add_argument("--name", help="connection name (default: name from the link)")
    p.add_argument(
        "--shared", action="store_true", help="make the connection available to all users"
    )
    p.add_argument(
        "--kill-switch",
        action="store_true",
        help="block traffic outside the tunnel until manual disconnect",
    )
    p.add_argument("--bypass", default="", help="comma-separated direct CIDRs and exact host names")
    p.add_argument(
        "--allow-unencrypted", action="store_true", help="allow plain VLESS on a trusted network"
    )
    p.add_argument("--no-ipv6", action="store_true", help="do not route IPv6 through the tunnel")

    p = add(
        "parse-link",
        cmd_parse_link,
        "read a server link from stdin and print its settings (GKeyFile, for the editor)",
    )

    p.add_argument(
        "--require-protection", action="store_true", help="reject plaintext file imports"
    )

    p = add("export", cmd_export, "print the server link of a connection")
    p.add_argument("connection", help="connection name or UUID")

    add("list", cmd_list, "list Xray connections", aliases=["ls"])

    p = add("test", cmd_test, "check that sites open through a server, without connecting")
    p.add_argument(
        "--redact", action="store_true", help="omit names and destinations, skip exit IP lookup"
    )
    p.add_argument("connection", help="connection name or UUID")
    p.add_argument(
        "--only",
        action="store_true",
        help="test only supplied URLs, skip external defaults and exit IP lookup",
    )
    p.add_argument("urls", nargs="*", metavar="URL", help="additional https:// URLs to fetch")
    p.add_argument(
        "--timeout", type=float, default=15.0, help="seconds per URL (default: %(default)s)"
    )
    p = add("policy", cmd_policy, "change kill switch and direct routes on an inactive profile")
    p.add_argument("connection", help="connection name or UUID")
    p.add_argument("--kill-switch", choices=("yes", "no"))
    p.add_argument("--bypass", help="comma-separated direct CIDRs and exact host names")
    add("manage", cmd_manage, "open the GTK server and subscription manager")
    add("unlock", cmd_unlock, "remove the kill switch after a VPN failure (requires root)")
    add("validate-profile", cmd_validate_profile, "validate a profile from stdin (editor)")
    p = add("check", cmd_check, "check the installation")
    p.add_argument("--redact", action="store_true", help="omit paths, profiles and network details")
    add(
        "proxy-guard",
        cmd_proxy_guard,
        "turn off another client's local system proxy while this VPN is connected "
        "(run by nm-vless-proxy-guard.service)",
    )

    p = add("subscription", lambda _a: 2, "manage subscriptions", aliases=["sub"])
    subs = p.add_subparsers(dest="sub_command", required=True, metavar="ACTION")

    s = subs.add_parser("add", help="add a subscription and import its servers")
    s.add_argument("url", help="https:// URL, or '-' to read it from stdin")
    s.add_argument("--name", help="subscription name (default: title sent by the provider)")
    s.add_argument("--user-agent", help=f"HTTP User-Agent (default: {DEFAULT_USER_AGENT})")
    s.add_argument("--keyfile", action="store_true", help=argparse.SUPPRESS)  # for the editor
    s.set_defaults(func=cmd_sub_add)

    s = subs.add_parser("update", help="download subscriptions and update connections")
    s.add_argument("ids", nargs="*", metavar="ID", help="subscriptions to update (default: all)")
    s.add_argument("-q", "--quiet", action="store_true", help="only print errors")
    s.add_argument(
        "--dry-run",
        action="store_true",
        help="preview changes without saving profiles or subscriptions",
    )
    s.add_argument(
        "--due",
        action="store_true",
        help="only subscriptions whose update interval has passed (used by the timer)",
    )
    s.set_defaults(func=cmd_sub_update)

    s = subs.add_parser("list", aliases=["ls"], help="list subscriptions")
    s.add_argument("--show-urls", action="store_true", help="also print the URLs (secret!)")
    s.set_defaults(func=cmd_sub_list)

    s = subs.add_parser("remove", aliases=["rm"], help="remove a subscription")
    s.add_argument("id", help="subscription id or name")
    s.add_argument(
        "--keep-connections", action="store_true", help="keep the connections created from it"
    )
    s.set_defaults(func=cmd_sub_remove)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.func is cmd_sub_remove:
            with SubscriptionStore().locked():
                return int(args.func(args))
        result: int = args.func(args)
    except OSError:
        print("nm-vless: local I/O error", file=sys.stderr)
        return 1
    except (*_ERRORS, CliError) as exc:
        message = (
            "Xray check failed"
            if isinstance(exc, xray.XrayError) and getattr(args, "redact", False)
            else str(exc)
        )
        print(f"nm-vless: {message}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return result
