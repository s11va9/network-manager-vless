# Development

## Setup

```sh
sudo apt build-dep ./                 # build dependencies from debian/control
sudo apt install python3-venv libgtk-4-bin openssl nftables dbus iproute2 gsettings-desktop-schemas
make venv                             # .venv with --system-site-packages, plus dev tools
make check                            # ruff, ruff format --check, mypy --strict, pytest
```

Build and try the plugin:

```sh
.venv/bin/meson setup build --prefix=/usr
.venv/bin/meson compile -C build
build-aux/build-deb.sh                # dist/network-manager-vless_<version>+<distro>_<arch>.deb
sudo apt install ./dist/network-manager-vless_0.9.0+ubuntu24.04_amd64.deb  # select one matching build
```

Installing the package is the recommended way to test on a desktop: it puts every file
where NetworkManager, D-Bus and GNOME Settings look for it. `build-deb.sh` downloads
the Xray-core release pinned in `build-aux/xray.lock` and refuses it if the checksum
does not match; set `XRAY_ZIP=/path/to/Xray-linux-64.zip` to build offline.

For Fedora RPM builds and the Debian 13/Ubuntu/Fedora CI matrix, see
[native packages](packaging.md). Fedora's enforcing-SELinux VM check is documented
there separately from container build and installation tests.

## Before pushing

- Run `make secrets` in the checkout to check tracked and unignored new files and
  the index. Use `python3 -I build-aux/check_secrets.py --history` to include all
  locally reachable Git objects. CI checks the checkout and index at the tested commit.
  A finding identifies a category and an entry number, never a secret or file name.
  For worktree entries, the numbering follows `git ls-files -co --exclude-standard`.
- These checks are heuristic. Review diffs, images and release files manually.
  Never put a real profile, subscription export, journal or provider URL in an issue.
  If a credential was published, revoke it with the provider before cleaning history.
- Local DEB, RPM and CI builds use the same explicit `build-aux/package-files`
  manifest. Keep it up to date with new source files and tests. Add Python modules
  to the install list in `meson.build` too. Re-run the packaging tests.

## Tests

The tests need no running NetworkManager and no root. Optional parts are enabled by
the environment:

```sh
build-aux/fetch-xray.sh amd64 /tmp/xray         # pinned, verified Xray-core
gtk4-broadwayd --address 127.0.0.1 :5 &         # headless display for GTK 4
display_pid=$!
GDK_BACKEND=broadway BROADWAY_DISPLAY=:5 NM_VLESS_TEST_XRAY=/tmp/xray/xray \
    NM_VLESS_BUILD_DIR=build NM_VLESS_REQUIRE_EDITOR=1 .venv/bin/pytest
kill "$display_pid"
```

- `tests/test_editor.py` loads the built editor plugins through libnm, as GNOME
  Settings does, and checks that loading and saving a connection keeps every setting,
  that validation works and that files with links can be imported. The GTK part needs
  a display; with Broadway you can also open <http://127.0.0.1:8085> in a browser to
  see the windows.
- `tests/test_service.py` uses an unprivileged user and network namespace
  (`unshare --user --map-root-user --net`), which allows creating TUN devices without
  root, and a private D-Bus daemon standing in for the system bus. It runs a real
  `Session` with xray, checks error reporting and drives `nm-vless-service` over D-Bus
  exactly like NetworkManager: `NeedSecrets`, rejected `Connect` calls, a successful
  `Connect` with `Config`/`Ip4Config`/`Ip6Config` signals, and `Disconnect`.

- `tests/test_probe.py` sends requests to a loopback listener via Xray. OpenSSL
  creates an ephemeral certificate for the Trojan fixture.
- `tests/test_protection.py` exercises policy changes and service shutdown. Its
  kernel test starts `tests/netns_guard.py` inside a new network namespace and
  checks filtering, explicit exceptions, exclusive ownership and cleanup. With
  `NM_VLESS_TEST_XRAY` set, it also stops the private Xray child and checks
  direct UDP blocking before, during and after recovery on the same TUN.

Both CI paths set `NM_VLESS_REQUIRE_EDITOR=1` to fail on a missing editor build
or display. The main Ubuntu CI job also installs GNOME's proxy schemas and fails
if the pytest report contains any skipped test. On Ubuntu 24.04 runners that
restrict user namespaces, a temporary AppArmor profile permits them for a private
copy of `unshare`. The job removes that profile on exit. Local runs and package
containers may skip tests if prerequisites are missing. Check the skip summary.

## Layout

```text
src/editor/         GNOME Settings plugins (C, GTK 4)
  nm-vless-editor-plugin.c   NMVpnEditorPlugin: name, import, loads the editor
  nm-vless-editor.c          NMVpnEditor: the settings page
  nm-vless-dialog.ui         its layout (GtkBuilder, compiled into GResource)
  nm-vless-common.[ch]       keys and "nm-vless parse-link" helper
po/                 translations of the editor
debian/             Debian/Ubuntu packaging
build-aux/          fetch-xray.sh, xray.lock, build-deb.sh, release-notes.sh
src/nm_vless/
  link.py          share links and validated multi-protocol Server
  manager.py       native GTK 4 server and subscription manager
  routing.py       split routes and optional nftables filter
  settings.py      VlessServer <-> vpn.data / vpn.secrets, tunnel options
  xray.py          locating and checking xray, building its JSON configuration
  glibcompat.py    Unix signals on older GLib and the newer GLibUnix namespace
  tun.py           creating TUN devices
  vpnconfig.py     Config / Ip4Config / Ip6Config dictionaries for NetworkManager
  service.py       nm-vless-service: the NetworkManager VPN plugin (root)
  nmclient.py      libnm helpers for creating and updating profiles
  subscription.py  downloading, decoding and storing subscriptions
  sync.py          reconciling subscription servers with profiles
  cli.py           the nm-vless command
data/              NetworkManager, D-Bus, sysusers and systemd files
tests/             pytest suite
```

## Conventions

- Python 3.11+, fully typed; `mypy --strict` and `ruff` must pass.
- C: GLib/GObject style, no warnings with `warning_level=2`, only the factory
  functions exported (`gnu_symbol_visibility: hidden`).
- Link parsing lives only in Python; the editor calls `nm-vless parse-link`.
- New user-visible strings in the editor need a translation in `po/ru.po`
  (`xgettext` + `msgmerge`, see `po/POTFILES.in`).
- Every file starts with `SPDX-License-Identifier: GPL-2.0-or-later` (checked by tests).
- Pure logic lives in modules without GObject imports and is unit-tested.
- Never log, print or put in exception messages: user ids, links, subscription URLs.
- Keys in `vpn.data` are a public interface: add new keys, do not rename existing ones,
  and document them in [connection-settings.md](connection-settings.md).
- User-visible changes go to `CHANGELOG.md` under *Unreleased*.

## Testing the service end to end

The service must run as root and is started by NetworkManager, so end-to-end tests are
manual. Install into the system as described in the README, then:

```sh
nm-vless check
nm-vless import -                          # a test server
nmcli connection up "Test"
ip -brief address show | grep vless        # vless0 with 198.18.0.1/30
ip route get 1.1.1.1                       # dev vless0
ip route get <server IP>                   # dev wlan0/eth0, not vless0
resolvectl status                          # DNS on vless0
ps -o user,cmd -C xray                     # user nm-vless
curl -s https://ifconfig.me                # the server's address
nmcli connection down "Test"
journalctl -b -t nm-vless-service
```

Use a disposable VM with a local console to exercise the restart limit. Target only
the test service's child process. Confirm it restarts on the same TUN and that four
exits within five minutes cause a connection failure. Check both guard settings.
A guarded session keeps its output filter after terminal failure. Disconnect and
run `sudo nm-vless unlock` in the VM before reconnecting. See the
[0.9.0 validation report in Russian](validation-0.9.0.ru.md).

To try changes to the service, reinstall with `sudo meson install -C build`; the next
connection attempt starts the new code. Do not point the installed `.name` file at a
user-writable source tree: that code runs as root.

## Releasing

1. Update the version in `meson.build`, `src/nm_vless/__init__.py` and
   `debian/changelog` (tests check they match) and move *Unreleased* entries in
   `CHANGELOG.md` under the new version.
2. `make check` and the manual end-to-end test above.
3. Push the release commit and a tag `vX.Y.Z` (together or separately). CI builds and
   installation-tests Ubuntu 24.04 / Debian 13 DEBs and Fedora 44/45 RPMs on x86-64
   and ARM64 in parallel on GitHub. The *Release* workflow waits for that exact
   commit's CI run and publishes its existing packages with `SHA256SUMS`; it does
   not run a second package matrix. Missing or expired artifacts cause one CI
   dispatch at the tag. See [artifact reuse and dry runs](packaging.md#ci-and-releases).
   The description comes from `build-aux/release-notes.sh X.Y.Z` (installation
   instructions and the `CHANGELOG.md` section); run it before tagging to check it.

To update the bundled Xray-core, change `version` and both checksums in
`build-aux/xray.lock` (take them from the release's `.dgst` files) and run the
integration tests with the new binary.
