# SPDX-License-Identifier: GPL-2.0-or-later
"""Native GTK 4 subscription and server browser. All writes go through the CLI."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from typing import Any

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gio, GLib, Gtk, Pango

from nm_vless.buildinfo import build_value, translation
from nm_vless.nmclient import NMError, NMSession, subscription_of, vpn_data
from nm_vless.settings import SettingsError, TunnelOptions, tunnel_from_items
from nm_vless.subscription import Subscription, SubscriptionError, SubscriptionStore

_ = translation().gettext


def _button(text: str, callback: Callable[[], None], *, icon: str = "") -> Gtk.Button:
    button = Gtk.Button()
    if icon:
        button.set_icon_name(icon)
        button.set_tooltip_text(text)
        button.update_property([Gtk.AccessibleProperty.LABEL], [text])
        button.add_css_class("flat")
    else:
        button.set_label(text)
    button.connect("clicked", lambda *_: callback())
    button.set_valign(Gtk.Align.CENTER)
    return button


def _label(text: str) -> Gtk.Label:
    label = Gtk.Label(label=text, xalign=0, hexpand=True)
    label.set_ellipsize(Pango.EllipsizeMode.END)
    label.set_max_width_chars(42)
    label.set_tooltip_text(text)
    return label


def _row(title: str, detail: str, *actions: Gtk.Widget) -> Gtk.Box:
    box = Gtk.Box(spacing=6, margin_start=12, margin_end=12, margin_top=10, margin_bottom=10)
    caption = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4, hexpand=True)
    name = _label(title)
    name.add_css_class("heading")
    caption.append(name)
    subtitle = _label(detail)
    subtitle.add_css_class("dim-label")
    caption.append(subtitle)
    box.append(caption)
    for action in actions:
        box.append(action)
    return box


def subscription_detail(sub: Subscription, count: int) -> str:
    fields = [_("Servers: {n}").format(n=count)]
    if sub.last_update:
        updated = datetime.fromisoformat(sub.last_update).astimezone()
        fields.append(_("Updated {date}").format(date=updated.strftime("%d.%m %H:%M")))
    fields.append(_("{hours} h").format(hours=sub.update_interval_hours))
    if sub.traffic.get("total"):
        used = (sub.traffic.get("upload") or 0) + (sub.traffic.get("download") or 0)
        total = sub.traffic.get("total") or 0
        fields.append(f"{used / 2**30:.1f} / {total / 2**30:.1f} GiB")
    expiry = sub.traffic.get("expire")
    if expiry:
        try:
            expires = datetime.fromtimestamp(expiry).date()
        except (OverflowError, OSError, ValueError):
            pass
        else:
            fields.append(_("Expires {date}").format(date=expires))
    if sub.pending_removal:
        fields.append(_("Pending removal: {n}").format(n=len(sub.pending_removal)))
    return "  ·  ".join(fields)


class Manager:
    def __init__(self, app: Gtk.Application) -> None:
        self.window = Gtk.ApplicationWindow(
            application=app, title=_("Xray VPN"), default_width=780, default_height=575
        )
        self.nm: NMSession | None = None
        self.busy = False
        self.pending = 0
        self.favorites_path = (
            Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
            / "nm-vless"
            / "favorites"
        )
        self.favorites: set[str] = set()
        try:
            self.favorites = set(self.favorites_path.read_text().splitlines())
        except (OSError, ValueError):
            self.favorites = set()
        header = Gtk.HeaderBar()
        self.window.set_titlebar(header)
        header.pack_start(_button(_("Refresh list"), self.refresh, icon="view-refresh-symbolic"))
        self.spinner = Gtk.Spinner()
        header.pack_end(self.spinner)
        root = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL,
            spacing=12,
            margin_start=18,
            margin_end=18,
            margin_top=16,
            margin_bottom=16,
        )
        self.window.set_child(root)
        form = Gtk.Box(spacing=8)
        self.link = Gtk.PasswordEntry(
            hexpand=True,
            show_peek_icon=True,
            placeholder_text=_("VLESS, Trojan, Shadowsocks or HTTPS subscription"),
        )
        form.append(self.link)
        self.add = _button(_("Add"), self._add)
        self.add.add_css_class("suggested-action")
        self.add.set_sensitive(False)
        self.link.connect(
            "changed", lambda *_: self.add.set_sensitive(bool(self.link.get_text().strip()))
        )
        self.link.connect("activate", lambda *_: self._add())
        form.append(self.add)
        root.append(form)
        self.form = form
        self.status = Gtk.Label(
            xalign=0, wrap=True, selectable=True, max_width_chars=75, visible=False
        )
        root.append(self.status)
        self.search = Gtk.SearchEntry(
            hexpand=True, placeholder_text=_("Find a server or subscription")
        )
        self.search.connect("search-changed", lambda *_: self.refresh())
        root.append(self.search)
        scroll = Gtk.ScrolledWindow(vexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
        root.append(scroll)
        self.body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        scroll.set_child(self.body)
        self.window.connect("close-request", self._close)
        self.handlers: list[int] = []
        self.refresh()

    def _close(self, *_args: object) -> bool:
        if self.busy:
            self._message(_("Wait for the current operation to finish."), True)
            return True
        if self.pending:
            GLib.source_remove(self.pending)
        if self.nm:
            for handler in self.handlers:
                self.nm.client.disconnect(handler)
        return False

    def _message(self, text: str, error: bool = False) -> None:
        self.status.set_text(text[:1024])
        self.status.set_visible(bool(text))
        if error:
            self.status.add_css_class("error")
        else:
            self.status.remove_css_class("error")

    def _later(self, *_args: object) -> None:
        if not self.pending:
            self.pending = GLib.timeout_add(200, self._reload)

    def _reload(self) -> bool:
        self.pending = 0
        self.refresh()
        return False

    def _add(self) -> None:
        value = self.link.get_text().strip()
        if not value or self.busy:
            return
        if value.lower().startswith("https://"):
            self._run(["subscription", "add", "-"], value)
        elif value.lower().startswith(("vless://", "trojan://", "ss://")):
            self._run(["import", "-"], value)
        else:
            self._message(_("Enter a supported server link or HTTPS URL."), True)

    def _run(self, args: list[str], secret: str = "", *, nmcli: bool = False) -> None:
        if self.busy:
            return
        self.busy = True
        self.form.set_sensitive(False)
        self.body.set_sensitive(False)
        self.spinner.start()
        self._message(_("Working…"))
        prefix = [build_value("CLI")] if build_value("CLI") else [sys.executable, "-m", "nm_vless"]
        if nmcli:
            prefix = ["/usr/bin/nmcli", "--wait", "45", "connection"]
        flags = Gio.SubprocessFlags

        def finish(message: str, error: bool, warning: bool = False) -> None:
            self.busy = False
            self.form.set_sensitive(True)
            self.body.set_sensitive(True)
            self.spinner.stop()
            if secret and not error:
                self.link.set_text("")
            self.refresh()
            self._message(message, error or warning)

        def done(proc: Gio.Subprocess, result: Gio.AsyncResult) -> None:
            try:
                _, out, err = proc.communicate_utf8_finish(result)
                failed = not proc.get_successful()
                message = (err or out or "").strip()
                if secret:
                    message = message.replace(secret, "…")
                if secret and not failed and not err:
                    message = _("Added successfully.")
                finish(message, failed, bool(err))
            except GLib.Error as exc:
                finish(exc.message, True)

        try:
            proc = Gio.Subprocess.new(
                [*prefix, *args], flags.STDIN_PIPE | flags.STDOUT_PIPE | flags.STDERR_PIPE
            )
            proc.communicate_utf8_async(secret + "\n", None, done)
        except GLib.Error as exc:
            finish(exc.message, True)

    def _favorite(self, uid: str) -> None:
        updated = self.favorites.symmetric_difference({uid})
        try:
            self.favorites_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            GLib.file_set_contents(str(self.favorites_path), "\n".join(sorted(updated)).encode())
        except (OSError, GLib.Error) as exc:
            self._message(str(exc), True)
            return
        self.favorites = updated
        self.refresh()

    def _remove(self, sub: Subscription) -> None:
        dialog = Gtk.Window(
            transient_for=self.window, modal=True, title=_("Remove “{name}”?").format(name=sub.name)
        )
        box = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL,
            spacing=12,
            margin_start=18,
            margin_end=18,
            margin_top=18,
            margin_bottom=18,
        )
        dialog.set_child(box)
        box.append(
            Gtk.Label(label=_("You can keep its servers as independent VPN profiles."), wrap=True)
        )

        def remove(keep: bool) -> None:
            dialog.destroy()
            args = ["subscription", "remove", sub.id]
            if keep:
                args.append("--keep-connections")
            self._run(args)

        buttons = Gtk.Box(spacing=8, halign=Gtk.Align.END)
        buttons.append(_button(_("Cancel"), dialog.destroy))
        buttons.append(_button(_("Keep servers"), lambda: remove(True)))
        delete = _button(_("Delete servers"), lambda: remove(False))
        delete.add_css_class("destructive-action")
        buttons.append(delete)
        box.append(buttons)
        dialog.present()

    def _policy(self, uid: str, policy: TunnelOptions) -> None:
        dialog = Gtk.Window(transient_for=self.window, modal=True, title=_("Connection protection"))

        def save() -> None:
            self._run(
                [
                    "policy",
                    uid,
                    "--kill-switch",
                    "yes" if guard.get_active() else "no",
                    "--bypass",
                    direct.get_text().strip(),
                ]
            )
            dialog.destroy()

        apply = _button(_("Save"), save)
        apply.add_css_class("suggested-action")
        box = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL,
            spacing=12,
            margin_top=16,
            margin_bottom=16,
            margin_start=18,
            margin_end=18,
        )
        dialog.set_child(box)
        guard = Gtk.CheckButton(
            label=_("Kill switch · Block traffic outside this VPN"), active=policy.kill_switch
        )
        box.append(guard)
        box.append(
            Gtk.Label(
                label=_(
                    "Applies to all users. If Xray fails, run sudo nm-vless "
                    "unlock to restore access."
                ),
                wrap=True,
                xalign=0,
                max_width_chars=48,
            )
        )
        box.append(Gtk.Label(label=_("Direct connections outside VPN and kill switch"), xalign=0))
        direct = Gtk.Entry(
            text=", ".join(policy.bypass), placeholder_text="192.168.1.0/24, intranet.example.org"
        )
        box.append(direct)
        help_label = Gtk.Label(
            label=_(
                "Names are resolved before connecting. All sites sharing those IPs bypass the VPN."
            ),
            wrap=True,
            xalign=0,
            max_width_chars=48,
        )
        box.append(help_label)

        def validate(*_args: object) -> None:
            try:
                value = direct.get_text().strip()
                replace(policy, bypass=tuple(v.strip() for v in value.split(",")) if value else ())
                direct.remove_css_class("error")
                apply.set_sensitive(True)
                help_label.set_text(
                    _(
                        "Names are resolved before connecting. All sites sharing "
                        "those IPs bypass the VPN."
                    )
                )
            except SettingsError:
                direct.add_css_class("error")
                apply.set_sensitive(False)
                help_label.set_text(
                    _("Enter IPs, canonical networks or exact host names separated by commas.")
                )

        direct.connect("changed", validate)

        buttons = Gtk.Box(spacing=8, halign=Gtk.Align.END)
        buttons.append(_button(_("Cancel"), dialog.destroy))
        buttons.append(apply)
        box.append(buttons)
        dialog.present()

    def _server(self, remote: Any, active: bool, provider: str) -> Gtk.Box:
        data = vpn_data(remote)
        uid = remote.get_uuid()
        policy = tunnel_from_items(data)
        detail = [data.get("protocol", "vless").upper(), data.get("address", ""), provider]
        if policy.kill_switch:
            detail.append(_("Kill switch on"))
        if active:
            detail.insert(0, _("Active"))
        policy_button = _button(
            _("Edit protection and direct connections"),
            lambda: self._policy(uid, policy),
            icon="preferences-system-symbolic",
        )
        policy_button.set_sensitive(not active)
        star = _button(
            _("Toggle favorite"),
            lambda: self._favorite(uid),
            icon="starred-symbolic" if uid in self.favorites else "non-starred-symbolic",
        )
        check = _button(
            _("Test via the server (external sites)"),
            lambda: self._run(["test", uid]),
            icon="network-transmit-receive-symbolic",
        )
        toggle = _button(
            _("Disconnect") if active else _("Connect"),
            lambda: self._run(["down" if active else "up", "uuid", uid], nmcli=True),
        )
        if active:
            toggle.add_css_class("suggested-action")
        return _row(
            remote.get_id(), "  ·  ".join(filter(None, detail)), star, policy_button, check, toggle
        )

    def _subscription(self, sub: Subscription, count: int) -> Gtk.Box:
        refresh = _button(_("Update"), lambda: self._run(["subscription", "update", sub.id]))
        remove = _button(
            _("Remove subscription"), lambda: self._remove(sub), icon="user-trash-symbolic"
        )
        row = _row(sub.name, subscription_detail(sub, count), refresh, remove)
        if sub.last_error:
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
            box.append(row)
            error = Gtk.Label(
                label=sub.display_error,
                xalign=0,
                wrap=True,
                max_width_chars=65,
                margin_start=12,
                margin_end=12,
                margin_bottom=8,
            )
            error.add_css_class("error")
            box.append(error)
            return box
        return row

    def _section(self, title: str, rows: list[Gtk.Box]) -> None:
        if not rows:
            return
        label = _label(title)
        label.add_css_class("title-4")
        self.body.append(label)
        group = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, show_separators=True)
        group.add_css_class("boxed-list")
        for row in rows:
            group.append(row)
        self.body.append(group)

    def refresh(self) -> None:
        while child := self.body.get_first_child():
            self.body.remove(child)
        try:
            if self.nm is None:
                self.nm = NMSession()
                for signal in (
                    "notify::active-connections",
                    "connection-added",
                    "connection-removed",
                ):
                    self.handlers.append(self.nm.client.connect(signal, self._later))
            active = self.nm.active_uuids()
            connections = self.nm.vless_connections()
            subs = SubscriptionStore().load()
            names = {s.id: s.name for s in subs}
            query = self.search.get_text().strip().casefold()
            self._section(
                _("Subscriptions"),
                [
                    self._subscription(s, sum(subscription_of(c) == s.id for c in connections))
                    for s in subs
                    if query in s.name.casefold()
                ],
            )
            connections.sort(
                key=lambda c: (
                    c.get_uuid() not in active,
                    c.get_uuid() not in self.favorites,
                    c.get_id().casefold(),
                )
            )
            rows = []
            for remote in connections:
                provider = names.get(subscription_of(remote) or "", "")
                data = vpn_data(remote)
                if (
                    query
                    in " ".join(
                        (
                            remote.get_id(),
                            provider,
                            data.get("protocol", "vless"),
                            data.get("address", ""),
                        )
                    ).casefold()
                ):
                    try:
                        rows.append(self._server(remote, remote.get_uuid() in active, provider))
                    except SettingsError as exc:
                        rows.append(_row(remote.get_id(), str(exc)))
            self._section(_("Servers"), rows)
            if not self.body.get_first_child():
                self.body.append(
                    Gtk.Label(
                        label=_("No matches") if query else _("Add your first VPN link above."),
                        margin_top=32,
                    )
                )
        except (NMError, SubscriptionError, SettingsError, OSError, ValueError) as exc:
            self._message(str(exc), True)


def run() -> int:
    app = Gtk.Application(application_id="org.freedesktop.NetworkManager.vless.Manager")

    def activate(application: Gtk.Application) -> None:
        window = application.get_active_window()
        if window is None:
            window = Manager(application).window
        window.present()

    app.connect("activate", activate)
    return int(app.run([]))
