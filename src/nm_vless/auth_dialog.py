# SPDX-License-Identifier: GPL-2.0-or-later
"""Authentication helper that secret agents run for Xray VPN connections.

GNOME Shell and other secret agents start the helper named in the ``[GNOME]
auth-dialog`` key of the plugin's .name file whenever NetworkManager asks them for
VPN secrets, for example when GNOME Settings opens a connection. Without a helper,
GNOME Shell never answers and every request waits for NetworkManager's 25-second
timeout.

Only return the credential supplied by the calling agent for this protocol.
GNOME Shell needs a non-empty VPN result for a stored secret. An empty response
can make NetworkManager reject GetSecrets with NO_SECRETS even for flags 0.

Protocols (see ``VPNRequestHandler`` in GNOME Shell's networkAgent.js):

* input on stdin (see :func:`read_request`): ``DATA_KEY=``/``DATA_VAL=`` and
  ``SECRET_KEY=``/``SECRET_VAL=`` pairs, terminated by ``DONE``;
* ``--external-ui-mode``: send a GKeyFile over the agent's private pipe. Return a
  supplied value with ShouldAsk=false or ask interactively for a missing one;
* otherwise: print ``key``/``value`` line pairs, then an empty line, and wait for
  ``QUIT`` on stdin.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Iterable, Mapping
from typing import Final

import gi

gi.require_version("NM", "1.0")
from gi.repository import NM, GLib

from nm_vless import settings
from nm_vless.buildinfo import translation

UI_GROUP: Final = "VPN Plugin UI"
_ASK_FLAGS: Final = int(NM.SettingSecretFlags.AGENT_OWNED | NM.SettingSecretFlags.NOT_SAVED)


_ = translation().gettext


def read_request(lines: Iterable[str]) -> tuple[dict[str, str], dict[str, str]]:
    """Parse the connection details sent by the agent, up to ``DONE``.

    Implemented here because PyGObject cannot convert the hash tables returned by
    libnm's ``nm_vpn_service_plugin_read_vpn_details()``. As there, a value continues
    until the next empty line.
    """
    data: dict[str, str] = {}
    secrets: dict[str, str] = {}
    key: str | None = None
    target = data
    value: list[str] | None = None

    def finish() -> None:
        nonlocal value
        if key is not None and value is not None:
            target[key] = "\n".join(value)
        value = None

    for raw in lines:
        line = raw.rstrip("\n")
        if value is not None:
            if line:
                value.append(line)
                continue
            finish()
            continue
        if line == "DONE":
            break
        if line.startswith("DATA_KEY="):
            key, target = line[len("DATA_KEY=") :], data
        elif line.startswith("SECRET_KEY="):
            key, target = line[len("SECRET_KEY=") :], secrets
        elif line.startswith(("DATA_VAL=", "SECRET_VAL=")):
            value = [line.split("=", 1)[1]]
    finish()
    return data, secrets


def must_ask(data: Mapping[str, str], secrets: Mapping[str, str], *, reprompt: bool) -> bool:
    """Whether the user has to enter the user id."""
    key = settings.secret_key(data)
    try:
        flags = int(data.get(f"{key}-flags", "0") or 0)
    except ValueError:
        flags = 0
    if not flags & _ASK_FLAGS:
        return False  # stored by NetworkManager, never asked for
    return reprompt or not secrets.get(key)


def external_ui(
    name: str, current: str, key: str = settings.SECRET_UUID, *, ask: bool = True
) -> str:
    """Return one protocol-specific credential to GNOME Shell over the helper pipe."""
    keyfile = GLib.KeyFile()
    keyfile.set_integer(UI_GROUP, "Version", 2)
    keyfile.set_string(UI_GROUP, "Title", _("Authenticate VPN"))
    keyfile.set_string(
        UI_GROUP,
        "Description",
        (
            _("Enter the VLESS user ID for “{name}”.")
            if key == settings.SECRET_UUID
            else _("Enter the password for “{name}”.")
        ).format(name=name),
    )
    keyfile.set_string(key, "Value", current)
    keyfile.set_string(key, "Label", _("User ID") if key == settings.SECRET_UUID else _("Password"))
    keyfile.set_boolean(key, "IsSecret", True)
    keyfile.set_boolean(key, "ShouldAsk", ask)
    text, _length = keyfile.to_data()
    return str(text)


def _wait_for_quit() -> None:
    for line in sys.stdin:
        if line.strip() == "QUIT":
            return


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Xray VPN authentication helper")
    parser.add_argument("-u", "--uuid", required=True, help="connection UUID")
    parser.add_argument("-n", "--name", required=True, help="connection name")
    parser.add_argument("-s", "--service", required=True, help="VPN service type")
    parser.add_argument("-i", "--allow-interaction", action="store_true")
    parser.add_argument("-r", "--reprompt", action="store_true")
    parser.add_argument("-t", "--hint", action="append", default=[])
    parser.add_argument("--external-ui-mode", action="store_true")
    args = parser.parse_args(argv)

    # Read the whole request first: the agent treats an early exit as an error.
    data, secrets = read_request(sys.stdin)
    try:
        key = settings.secret_key(data)
        ask = must_ask(data, secrets, reprompt=args.reprompt)
    except settings.SettingsError:
        print("nm-vless-auth-dialog: unsupported VPN protocol", file=sys.stderr)
        return 1

    current = secrets.get(key, "")
    if current and (sys.stdout.isatty() or any(ch in current for ch in "\r\n\0")):
        return 1
    if args.external_ui_mode:
        if ask and args.allow_interaction:
            sys.stdout.write(external_ui(args.name, "", key))
        elif current and not ask:
            sys.stdout.write(external_ui(args.name, current, key, ask=False))
        return 0

    # Old-style agents (nm-applet) expect the helper to show its own window; the id
    # is stored by NetworkManager in every configuration this plugin creates.
    if ask:
        print("nm-vless-auth-dialog: interactive input needs --external-ui-mode", file=sys.stderr)
        return 1
    if current:
        sys.stdout.write(f"{key}\n{current}\n")
    sys.stdout.write("\n\n")
    sys.stdout.flush()
    _wait_for_quit()
    return 0


if __name__ == "__main__":
    sys.exit(main())
