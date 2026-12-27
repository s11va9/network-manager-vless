# SPDX-License-Identifier: GPL-2.0-or-later
"""Privacy, read-only preview and migration of legacy subscription state."""

from __future__ import annotations

import dataclasses
import getpass
import json
import ssl
import sys
import urllib.error
import warnings
from pathlib import Path
from unittest.mock import Mock

import gi
import pytest

gi.require_version("NM", "1.0")
from gi.repository import NM, GLib

from nm_vless import cli, link, nmclient, probe, settings, subscription, xray
from nm_vless.sync import sync_subscription

from .conftest import GRPC_LINK, REALITY_LINK, XHTTP_LINK
from .test_nm import FakeStore

MARKER = "private-fixture"


def test_hidden_input_refuses_echo_fallback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def unsafe_prompt(_prompt: str) -> str:
        warnings.warn(MARKER, getpass.GetPassWarning, stacklevel=2)
        pytest.fail("getpass should never fall back to echoed input")

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(getpass, "getpass", unsafe_prompt)
    assert cli.main(["import", "-"]) == 1
    result = capsys.readouterr()
    assert not result.out
    assert "cannot read hidden input" in result.err
    assert MARKER not in result.err


def test_preview_plans_add_update_and_delete_but_writes_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    nm = FakeStore()
    monkeypatch.setattr(cli, "NMSession", lambda: nm)
    store = subscription.SubscriptionStore()
    sub = subscription.Subscription("test", "https://example.net/private", "Sample")
    current = [link.parse_link(url) for url in (REALITY_LINK, XHTTP_LINK)]
    sync_subscription(nm, sub.id, current, owner=None)
    sub.pending_removal = [nm.remotes[1].get_uuid()]
    store.save([sub])
    state = store.path.read_bytes()
    original = nm.secrets(nm.remotes[0])
    changed = link.format_link(dataclasses.replace(current[0], uuid="changed"))
    payload = (changed + "\n" + GRPC_LINK).encode()
    monkeypatch.setattr(cli, "fetch", Mock(return_value=subscription.FetchResult(payload, {})))
    assert cli.main(["sub", "update", "--dry-run"]) == 0
    summary = capsys.readouterr().out
    assert "Dry run" in summary
    assert "1 added, 1 updated, 0 unchanged, 1 removed" in summary
    assert nm.calls == ["add", "add"]
    assert nm.secrets(nm.remotes[0]) == original
    assert store.path.read_bytes() == state
    assert store.load() == [sub]


def test_quiet_timer_and_legacy_errors_never_expose_provider_data(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    nm = FakeStore()
    monkeypatch.setattr(cli, "NMSession", lambda: nm)
    store = subscription.SubscriptionStore()
    sub = subscription.Subscription("x", f"https://example.net/{MARKER}", "Provider")
    sub.last_error = f"connection refused: {sub.url}"
    store.save([sub])
    assert cli.main(["sub", "list"]) == 0
    assert MARKER not in capsys.readouterr().out
    assert store.load()[0].last_error == sub.last_error
    assert MARKER not in sub.display_error
    monkeypatch.setattr(cli, "fetch", Mock(side_effect=subscription.SubscriptionError(sub.url)))
    assert cli.main(["sub", "update", "--dry-run", "--quiet"]) == 1
    assert store.load() == [sub]
    assert cli.main(["sub", "update", "--due", "--quiet"]) == 1
    output = capsys.readouterr()
    assert not output.out
    assert MARKER not in output.err
    assert sub.name not in output.err
    assert MARKER not in store.load()[0].last_error
    assert not nm.calls


@pytest.mark.parametrize("query", ["type", "security", "fp", "flow", "mode", "host"])
def test_invalid_link_fields_are_not_reflected(query: str) -> None:
    value = MARKER + "!"
    base = XHTTP_LINK.split("?", 1)[0]
    params = {"type": "tcp" if query == "flow" else "xhttp", "security": "tls", query: value}
    with pytest.raises(link.LinkError) as caught:
        link.parse_link(base + "?" + "&".join(f"{key}={param}" for key, param in params.items()))
    assert MARKER not in str(caught.value)


def test_diagnostics_hide_private_context() -> None:
    error = f"{MARKER} connection refused"
    sub = subscription.Subscription("id", "https://example.org/", MARKER, MARKER, last_error=error)
    response = subscription.FetchResult(MARKER.encode(), {"secret": MARKER})
    parsed = subscription.parse_subscription(REALITY_LINK.encode(), {"profile-title": MARKER})
    server = dataclasses.replace(parsed.servers[0], name=MARKER, spider_x=MARKER)
    result = probe.UrlResult(MARKER, False, error, 0)
    for obj in (sub, response, parsed, server, result, probe.ProbeReport([result])):
        assert MARKER not in repr(obj)
    assert xray.safe_message(error) == "connection refused"
    assert MARKER not in probe._failure(OSError(error))
    with pytest.raises(settings.SettingsError) as caught:
        settings.tunnel_from_items({"dns": MARKER})
    assert MARKER not in str(caught.value)


def test_no_raw_networkmanager_errors() -> None:
    error = GLib.Error.new_literal(
        NM.agent_manager_error_quark(), MARKER, int(NM.AgentManagerError.NOSECRETS)
    )
    nm = object.__new__(nmclient.NMSession)
    with pytest.raises(nmclient.NMError, match="retrieve") as caught:
        nm._call(lambda done: GLib.idle_add(done, None, None), Mock(side_effect=error))
    assert MARKER not in str(caught.value)


@pytest.mark.parametrize("exception", [TimeoutError, ssl.SSLCertVerificationError])
def test_download_failures_use_fixed_categories(
    exception: type[OSError], monkeypatch: pytest.MonkeyPatch
) -> None:
    opener = Mock()
    opener.open.side_effect = urllib.error.URLError(exception(MARKER))
    monkeypatch.setattr("urllib.request.build_opener", lambda *_args: opener)
    with pytest.raises(subscription.SubscriptionError, match=r"certificate|timed out") as caught:
        subscription.fetch("https://example.org/")
    assert MARKER not in str(caught.value)


@pytest.mark.parametrize(
    "bad", [{"revision": []}, {"last_error": 1}, {"traffic": {"expire": 2**62}}]
)
def test_invalid_store_is_rejected_without_overwriting(
    tmp_path: Path, bad: dict[str, object]
) -> None:
    store = subscription.SubscriptionStore(tmp_path / "store")
    item = {"name": MARKER, "id": "x", "url": "https://example.org/", **bad}
    original = json.dumps({"version": 1, "subscriptions": [item]})
    store.path.write_text(original)
    with pytest.raises(subscription.SubscriptionError) as caught:
        store.load()
    assert MARKER not in str(caught.value)
    assert store.path.read_text() == original


def test_redacted_check(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "NMSession", Mock())
    monkeypatch.setattr(cli, "bypass_problems", lambda: [MARKER])
    monkeypatch.setattr(cli, "dns_problems", lambda _nm: [MARKER])
    monkeypatch.setattr(xray, "find_xray", Mock(side_effect=xray.XrayError(MARKER)))
    assert cli.main(["check", "--redact"]) == 1
    output = capsys.readouterr().out
    assert MARKER not in output
    assert "DNS" in output
    assert "routing or proxy" in output


def test_redacted_probe_skips_trace(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    nm = FakeStore()
    server = dataclasses.replace(link.parse_link(REALITY_LINK), name=MARKER)
    sync_subscription(nm, "id", [server], owner=None)
    monkeypatch.setattr(nm, "find", lambda _id: nm.remotes[0], raising=False)
    monkeypatch.setattr(cli, "NMSession", lambda: nm)
    monkeypatch.setattr("nm_vless.cli.os.geteuid", lambda: 1000)
    target = f"https://{MARKER}.example.org/"
    report = probe.ProbeReport([probe.UrlResult(target, True, "HTTP 204", 0)], MARKER)
    run = Mock(return_value=report)
    monkeypatch.setattr(probe, "run_probe", run)
    assert cli.main(["test", "--redact", "--only", "id", target]) == 0
    assert not run.call_args.kwargs["trace"]
    output = capsys.readouterr().out
    assert MARKER not in output
    assert "target 1: HTTP 204" in output
