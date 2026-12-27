# SPDX-License-Identifier: GPL-2.0-or-later
"""Regression coverage for admission, provider ownership and optional routing."""

from __future__ import annotations

import base64
import dataclasses
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest
from gi.repository import Gio, GLib

from nm_vless import (
    auth_dialog,
    cli,
    link,
    routing,
    service,
    settings,
    subscription,
    vpnconfig,
    xray,
)
from nm_vless.nmclient import leaks_dns, vpn_data
from nm_vless.sync import sync_subscription

from .conftest import REALITY_LINK, XHTTP_LINK
from .test_nm import FakeStore


@pytest.mark.parametrize("account", [None, (0, 100), (100, 0), (100, 100)])
def test_privilege_drop_mandatory(
    monkeypatch: pytest.MonkeyPatch, account: tuple[int, int] | None
) -> None:
    def lookup(_name: str) -> Any:
        if not account:
            raise KeyError
        return SimpleNamespace(pw_uid=account[0], pw_gid=account[1])

    monkeypatch.setattr("nm_vless.service.os.geteuid", lambda: 0)
    monkeypatch.setattr("nm_vless.service.pwd.getpwnam", lookup)
    monkeypatch.setattr("nm_vless.service.shutil.which", lambda *_a, **_k: None)
    with pytest.raises(xray.XrayError):
        service._privilege_drop_prefix()


@pytest.mark.parametrize("method", ["trojan", *link.SS_METHODS])
def test_protocol_roundtrip_and_core(method: str) -> None:
    password = base64.b64encode(bytes(range(link.SS_KEYS.get(method, 16)))).decode()
    url = (
        "trojan://a%40b%3Ac@example.net:443?type=ws&path=%2Fx#server"
        if method == "trojan"
        else f"ss://{method}:{password}@[2001:db8::1]:443#server"
    )
    server = link.parse_link(url)
    assert link.parse_link(link.format_link(server)) == server
    data, secrets = settings.server_to_items(server)
    assert settings.server_from_items(server.name, data, secrets) == server
    assert secrets == {"password": server.password}
    assert server.password not in repr(data) + repr(server)
    assert auth_dialog.must_ask({**data, "password-flags": "2"}, {}, reprompt=False)
    assert "[password]" in auth_dialog.external_ui("test", "", "password")
    config = xray.build_config(server, connect_address="192.0.2.10", tun_name="test", mtu=1500)
    outbound = config["outbounds"][0]
    assert outbound["protocol"] == server.protocol
    assert outbound["settings"] == {
        "address": "192.0.2.10",
        "port": 443,
        "password": server.password,
        **({} if method == "trojan" else {"method": method}),
    }
    if binary := os.environ.get("NM_VLESS_TEST_XRAY"):
        subprocess.run(
            [binary, "run", "-test", "-config", "stdin:"],
            input=json.dumps(config),
            text=True,
            check=True,
            timeout=10,
            capture_output=True,
        )


@pytest.mark.parametrize(
    "url",
    [
        "trojan://p@example.org:443?security=none",
        "trojan://p@example.org:443?allowInsecure=true",
        "ss://2022-blake3-aes-128-gcm:short@example.org:443",
        "ss://none:pass@example.org:443",
        "ss://aes-128-gcm:pass@example.org:443?plugin=bad",
        "vless://a@example.org:443?type=xhttp&extra=%7B%22headers%22:%7B%22Authorization%22:%22private%22%7D%7D",
        "vless://a@example.org:443?type=xhttp&extra=" + ("[" * 2000) + ("]" * 2000),
        "vless://a@example.org:443?security=tls&security=none",
        "vless://a@example.org:443?security=none&encryption=unknown",
    ],
)
def test_forbidden_links(url: str) -> None:
    with pytest.raises(link.LinkError):
        link.parse_link(url)


def test_no_provider_override_or_downgrade() -> None:
    store = FakeStore()
    current = link.parse_link(XHTTP_LINK)
    sync_subscription(store, "sub", [current], owner=None)
    plain = link.parse_link("vless://a@cdn.example.org:443?allow-unencrypted=yes")
    settings.check_protection(plain, settings.TunnelOptions(allow_unencrypted=True))
    with pytest.raises(settings.SettingsError, match="explicit"):
        sync_subscription(store, "sub", [link.parse_link(REALITY_LINK), plain], owner=None)
    assert store.calls == ["add"]


@pytest.mark.parametrize("flags", ["1", "2", "3", "unknown"])
def test_agent_owned_is_not_reset(flags: str) -> None:
    store = FakeStore()
    current = link.parse_link(XHTTP_LINK)
    sync_subscription(store, "sub", [current], owner=None)
    store.remotes[0].get_setting_vpn().add_data_item("uuid-flags", flags)
    with pytest.raises(ValueError, match="user-managed"):
        sync_subscription(store, "sub", [current], owner=None)
    assert store.calls == ["add"]
    assert vpn_data(store.remotes[0])["uuid-flags"] == flags


def test_reorder_local_options_and_ipv6_dns() -> None:
    store = FakeStore()
    a = link.parse_link(XHTTP_LINK)
    b = dataclasses.replace(a, sni="another.example")
    sync_subscription(store, "sub", [a, b], owner=None)
    base = store.remotes[0]
    base.get_setting_connection().props.id = "Favorite"
    base.get_setting_vpn().add_data_item("custom", "kept")
    base.get_setting_vpn().add_data_item("kill-switch", "yes")
    base.get_setting_ip6_config().props.dns_priority = 0
    assert leaks_dns(base)
    sync_subscription(store, "sub", [b, a], owner=None)
    assert not leaks_dns(base)
    assert base.get_id() == "Favorite"
    assert vpn_data(base)["custom"] == "kept"
    assert vpn_data(base)["kill-switch"] == "yes"
    assert vpn_data(base)["sni"] == a.sni
    assert store.calls == ["add", "add", "update"]


def test_partial_fetch_and_single_request(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    nm = FakeStore()
    monkeypatch.setattr(cli, "NMSession", lambda: nm)
    monkeypatch.setattr(cli, "_ensure_update_timer", lambda: "timer unavailable")
    fetch = Mock(return_value=subscription.FetchResult(REALITY_LINK.encode(), {}))
    monkeypatch.setattr(cli, "fetch", fetch)
    assert cli.main(["sub", "add", "https://example.net/private", "--keyfile"]) == 0
    assert "timer-active=false" in capsys.readouterr().out
    fetch.assert_called_once()
    fetch.return_value = subscription.FetchResult((XHTTP_LINK + "\ninvalid").encode(), {})
    assert cli.main(["sub", "update"]) == 1
    assert nm.calls == ["add"]
    store = subscription.SubscriptionStore()
    assert "incomplete" in store.load()[0].last_error
    with store.locked():
        assert cli.main(["sub", "update"]) == 1
    assert fetch.call_count == 2
    nm.active = {nm.remotes[0].get_uuid()}
    assert cli.main(["sub", "remove", store.load()[0].id]) == 1
    assert len(store.load()) == 1


@pytest.mark.parametrize(
    "url",
    [
        "https://a.org/private token",
        "https://a.org:99999/private",
        "https://[private",
        "https://private@a.org/",
    ],
)
def test_redacted_url_errors(url: str) -> None:
    with pytest.raises(subscription.SubscriptionError) as error:
        subscription.validate_url(url)
    assert "private" not in str(error.value)
    assert "private" not in xray.safe_message("panic: private")


@pytest.mark.parametrize(
    "bypass", ["0.0.0.0/0", "::/0", "*.example.org", "bad;value", "10.0.0.1/8", "abc", "fe80::1%lo"]
)
def test_rejected_exception(bypass: str) -> None:
    with pytest.raises(settings.SettingsError):
        settings.tunnel_from_items({"bypass": bypass})


def test_optional_filter_and_split() -> None:
    assert not settings.tunnel_from_items({}).kill_switch
    policy = settings.tunnel_from_items(
        {"kill-switch": "yes", "bypass": "192.0.2.1,192.0.2.0/24, 2001:db8::/32, router.example"}
    )
    networks, hosts = routing.parse_exceptions(policy.bypass)
    assert hosts == ["router.example"]
    assert settings.tunnel_from_items(settings.tunnel_to_items(policy)) == policy
    for family, ip, other in [(4, "192.0.2.1", "192.0.3.1"), (6, "2001:db8::5", "2001:db9::1")]:
        routes = routing.tunnel_routes(family, networks)
        assert not any(ipaddress.ip_address(ip) in net for net in routes)
        assert any(ipaddress.ip_address(other) in net for net in routes)
        factory = vpnconfig.ip4_config if family == 4 else vpnconfig.ip6_config
        cfg = factory(policy, bypass=tuple(networks)).unpack()
        assert cfg["never-default"]
        assert cfg["domains"] == ["~."]
        assert len(cfg["routes"]) == len(routes)
    rules = routing.rules(2, 999, "2001:db8:1::1", 443, networks)
    assert "policy drop" in rules
    assert "meta skuid 999 ip6 daddr" in rules
    assert "flush" not in rules


@pytest.mark.parametrize("restart", [False, True], ids=["routes", "restart"])
def test_kernel_guard_in_disposable_network(restart: bool) -> None:
    if not shutil.which("unshare") or not Path(routing.NFT).exists():
        pytest.skip("missing nft or unshare")
    isolate = ["unshare", "--user", "--map-root-user", "--net"]
    if subprocess.run(
        [*isolate, routing.NFT, "list", "tables"], capture_output=True, check=False
    ).returncode:
        pytest.skip("isolated nftables unavailable")
    binary = os.environ.get("NM_VLESS_TEST_XRAY")
    if restart and (not binary or not Path("/dev/net/tun").exists()):
        pytest.skip("set NM_VLESS_TEST_XRAY and provide TUN to test guarded restart")
    args = [binary] if restart and binary else []
    result = subprocess.run(
        [*isolate, sys.executable, str(Path(__file__).with_name("netns_guard.py")), *args],
        env={
            **os.environ,
            "ORIGINAL_NET_NS": os.readlink("/proc/self/ns/net"),
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
        },
        check=False,
        timeout=30,
        text=True,
        capture_output=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    "event", ["disabled", "disconnect", "startup", "restart", "failure", "collision"]
)
def test_guard_lifecycle(monkeypatch: pytest.MonkeyPatch, event: str) -> None:
    plugin, lock, unlock, spawn = Mock(), Mock(), Mock(), Mock()
    monkeypatch.setattr(service, "_privilege_drop_prefix", list)
    monkeypatch.setattr(
        "nm_vless.service.tun.create_tun", lambda: (os.open(os.devnull, os.O_RDONLY), "vless0")
    )
    monkeypatch.setattr("nm_vless.service.socket.if_nametoindex", lambda _name: 7)
    monkeypatch.setattr("nm_vless.service.pwd.getpwnam", lambda _name: SimpleNamespace(pw_uid=999))
    monkeypatch.setattr(service.Session, "_spawn", spawn)
    monkeypatch.setattr(routing, "lock", lock)
    monkeypatch.setattr(routing, "unlock", unlock)
    session = service.Session(
        plugin,
        link.parse_link(REALITY_LINK),
        settings.TunnelOptions(kill_switch=event != "disabled"),
        Path("/unused"),
    )
    if event == "collision":
        lock.side_effect = routing.RoutingError("existing table")
    try:
        session.start()
        if event == "collision":
            spawn.assert_not_called()
            plugin.report_failure.assert_called_once()
        elif event == "startup":
            session._on_exit("startup failed")
            plugin.report_failure.assert_called_once()
        else:
            session._on_ready()
            if event == "failure":
                monkeypatch.setattr(session, "_may_restart", lambda: False)
                session._on_exit("crash loop")
                plugin.report_failure.assert_called_once()
            if event == "restart":
                session._on_exit("temporary")
                assert session._restart_source
                unlock.assert_not_called()
                plugin.report_failure.assert_not_called()
    finally:
        session.stop()
        session.stop()
    if event == "disabled":
        lock.assert_not_called()
    else:
        lock.assert_called_once_with(7, 999, "203.0.113.10", 443, [])
    assert unlock.call_count == int(event in ("startup", "disconnect", "restart"))


def test_stale_download_cannot_overwrite_newer_update(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    nm = FakeStore()
    monkeypatch.setattr(cli, "NMSession", lambda: nm)
    monkeypatch.setattr(cli, "_ensure_update_timer", lambda: "")
    monkeypatch.setattr(
        cli, "fetch", Mock(return_value=subscription.FetchResult(REALITY_LINK.encode(), {}))
    )
    assert cli.main(["sub", "add", "https://example.net/private", "--keyfile"]) == 0
    store = subscription.SubscriptionStore()
    revision = store.load()[0].revision

    def concurrent_fetch(*_args: Any, **_kwargs: Any) -> subscription.FetchResult:
        with store.locked():
            subs = store.load()
            subs[0].mark_attempted()
            store.save(subs)
        return subscription.FetchResult(XHTTP_LINK.encode(), {})

    monkeypatch.setattr(cli, "fetch", concurrent_fetch)
    assert cli.main(["sub", "update"]) == 1
    assert "ignoring stale response" in capsys.readouterr().err
    assert store.load()[0].revision == revision + 1
    assert nm.calls == ["add"]


def test_toggle_guard_without_overwriting_subscription(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    nm = FakeStore()
    monkeypatch.setattr(cli, "NMSession", lambda: nm)
    server = link.parse_link(REALITY_LINK)
    sync_subscription(nm, "abc", [server], owner="alice")
    profile = nm.remotes[0]
    uid = profile.get_uuid()
    before = vpn_data(profile)
    monkeypatch.setattr(nm, "find", lambda _uid: profile, raising=False)
    assert cli.main(["policy", uid, "--kill-switch", "yes", "--bypass", "192.0.2.0/24"]) == 0
    policy = settings.tunnel_from_items(vpn_data(profile))
    assert policy.kill_switch
    assert policy.bypass == ("192.0.2.0/24",)
    nm.active.add(uid)
    assert cli.main(["policy", uid, "--kill-switch", "no"]) == 1
    assert settings.tunnel_from_items(vpn_data(profile)) == policy
    nm.active.clear()
    rotated = dataclasses.replace(server, uuid="00000000-0000-4000-8000-000000000001")
    sync_subscription(nm, "abc", [rotated], owner="alice")
    assert settings.tunnel_from_items(vpn_data(profile)) == policy
    assert cli.main(["policy", uid, "--kill-switch", "no"]) == 0
    assert vpn_data(profile) == {**before, "bypass": "192.0.2.0/24"}
    assert cli.main(["policy", uid, "--bypass", ""]) == 0
    assert vpn_data(profile) == before
    assert nm.secrets(profile) == {"uuid": rotated.uuid}
    assert profile.get_uuid() == uid


@pytest.mark.parametrize("bypass", ["1.1.1.1", "2606:4700:4700::/48", "0.0.0.0/1,128.0.0.0/1"])
def test_cannot_save_direct_tunnel_dns_or_exclude_all(bypass: str) -> None:
    with pytest.raises(settings.SettingsError):
        settings.tunnel_from_items({"bypass": bypass})


def test_dns_diagnostics_check_effective_priority_and_catch_all() -> None:
    nm = Mock()
    nm.vless_connections.return_value = []
    nm.client.get_dns_mode.return_value = "default"
    vpn = Mock()
    vpn.get_interface.return_value = "vless0"
    vpn.get_domains.return_value = ["~."]
    vpn.get_priority.return_value = -50
    lan = Mock()
    lan.get_interface.return_value = "lan0"
    lan.get_priority.return_value = 100
    nm.client.get_dns_configuration.return_value = [vpn, lan]
    assert not cli.dns_problems(nm)
    lan.get_priority.return_value = -60
    vpn.get_domains.return_value = []
    problems = cli.dns_problems(nm)
    assert any("lan0" in p for p in problems)
    assert any("catch-all" in p for p in problems)
    nm.client.get_dbus_connection.assert_not_called()


@pytest.mark.parametrize(
    ("domains", "warning"),
    [
        ([(7, ".", True)], ""),
        ([(7, "private.test", True)], "no catch-all"),
        ([(8, ".", True)], "no catch-all"),
        ([(7, ".", True), (8, ".", True)], "multiple catch-all"),
        ([(7, ".", True), (0, ".", False)], "multiple catch-all"),
        ([], "no catch-all"),
    ],
)
def test_dns_uses_actual_resolved_routes(
    monkeypatch: pytest.MonkeyPatch, domains: list[tuple[int, str, bool]], warning: str
) -> None:
    nm = Mock()
    nm.vless_connections.return_value = []
    nm.client.get_dns_mode.return_value = "systemd-resolved"
    vpn = Mock()
    vpn.get_interface.return_value = "vless0"
    vpn.get_domains.return_value = []
    vpn.get_priority.return_value = -50
    nm.client.get_dns_configuration.return_value = [vpn, vpn]
    monkeypatch.setattr(socket, "if_nametoindex", lambda _name: 7)
    get = nm.client.get_dbus_connection.return_value.call_sync
    get.return_value = GLib.Variant("(v)", (GLib.Variant("a(isb)", domains),))
    problems = cli.dns_problems(nm)
    assert len(problems) == int(bool(warning))
    if warning:
        assert warning in problems[0]
    get.assert_called_once()
    args = get.call_args.args
    assert args[4].unpack() == ("org.freedesktop.resolve1.Manager", "Domains")
    assert args[6] == Gio.DBusCallFlags.NO_AUTO_START
    assert 0 < args[7] <= 1000


@pytest.mark.parametrize("failure", ["offline", "missing-bus", "bad-reply", "lost-device"])
def test_dns_unavailable_cannot_look_healthy(monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    nm = Mock()
    nm.vless_connections.return_value = []
    nm.client.get_dns_mode.return_value = "systemd-resolved"
    vpn = Mock()
    vpn.get_interface.return_value = "vless0"
    vpn.get_domains.return_value = ["~."]
    nm.client.get_dns_configuration.return_value = [vpn]
    get = nm.client.get_dbus_connection.return_value.call_sync
    index = Mock(return_value=7)
    monkeypatch.setattr(socket, "if_nametoindex", index)
    if failure == "offline":
        get.side_effect = GLib.Error("private text")
    elif failure == "missing-bus":
        nm.client.get_dbus_connection.return_value = None
    elif failure == "bad-reply":
        get.return_value = GLib.Variant("(v)", (GLib.Variant("s", "private text"),))
    else:
        get.return_value = GLib.Variant("(v)", (GLib.Variant("a(isb)", [(7, ".", True)]),))
        index.side_effect = OSError("private text")
    assert cli.dns_problems(nm) == ["cannot verify VPN DNS routing, check resolvectl status"]
