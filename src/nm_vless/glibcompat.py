# SPDX-License-Identifier: GPL-2.0-or-later
"""Unix signals on both older GLib and the newer GLibUnix namespace."""

from __future__ import annotations

import importlib
from collections.abc import Callable
from typing import Any

import gi

gi.require_version("GLib", "2.0")
from gi.repository import GLib

GLibUnix: Any = None
try:
    gi.require_version("GLibUnix", "2.0")
except ValueError:
    pass
else:
    GLibUnix = importlib.import_module("gi.repository.GLibUnix")


def unix_signal_add(priority: int, signum: int, handler: Callable[[], bool]) -> int:
    """Watch a Unix signal without using deprecated aliases on newer GLib."""
    # Ubuntu 24.04 exposes GLibUnix, but only has signal_add_full. Look up
    # older aliases lazily because accessing them can itself emit a warning.
    register = getattr(GLibUnix, "signal_add", None) or getattr(GLibUnix, "signal_add_full", None)
    if register is None:
        register = GLib.unix_signal_add
    return int(register(priority, signum, handler))
