# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the GLib signal APIs shipped across supported distributions."""

from __future__ import annotations

import signal
from collections.abc import Callable
from types import SimpleNamespace

import pytest
from gi.repository import GLib

from nm_vless import glibcompat


@pytest.mark.parametrize("api", ["signal_add", "signal_add_full", "legacy"])
def test_signal_api_selection(monkeypatch: pytest.MonkeyPatch, api: str) -> None:
    calls: list[tuple[int, int, Callable[[], bool]]] = []

    def register(priority: int, signum: int, callback: Callable[[], bool]) -> int:
        calls.append((priority, signum, callback))
        return 42

    def unexpected(*_args: object) -> None:
        pytest.fail("wrong signal namespace")

    namespace = None
    if api == "signal_add":
        namespace = SimpleNamespace(signal_add=register, signal_add_full=unexpected)
    elif api == "signal_add_full":
        namespace = SimpleNamespace(signal_add_full=register)
    monkeypatch.setattr(glibcompat, "GLibUnix", namespace)
    monkeypatch.setattr(
        glibcompat,
        "GLib",
        SimpleNamespace(unix_signal_add=register if api == "legacy" else unexpected),
    )

    def callback() -> bool:
        return False

    assert glibcompat.unix_signal_add(-100, 15, callback) == 42
    assert calls == [(-100, 15, callback)]


def test_register_signal_with_installed_glib() -> None:
    """Run even in build containers without network namespaces or a system bus."""
    source = glibcompat.unix_signal_add(GLib.PRIORITY_HIGH, signal.SIGUSR1, lambda: False)
    assert source > 0
    assert GLib.source_remove(source)
