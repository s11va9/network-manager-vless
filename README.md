# NetworkManager-vless — VLESS, Trojan and Shadowsocks for Linux

[![CI](https://github.com/s11va9/network-manager-vless/actions/workflows/ci.yml/badge.svg)](https://github.com/s11va9/network-manager-vless/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/s11va9/network-manager-vless)](https://github.com/s11va9/network-manager-vless/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/s11va9/network-manager-vless/total)](https://github.com/s11va9/network-manager-vless/releases)
[![License: GPL-2.0-or-later](https://img.shields.io/badge/license-GPL--2.0--or--later-blue)](LICENSE)

A **VPN client for Ubuntu, Debian 13 and Fedora Workstation**, integrated with
[NetworkManager](https://networkmanager.dev/) and **GNOME Settings**, powered by
[Xray-core](https://github.com/XTLS/Xray-core). Supports **REALITY, XTLS Vision and XHTTP**.

Servers become ordinary VPN connections. Add them in GNOME Settings, switch them
on and off in Quick Settings next to Wi-Fi and control them with `nmcli`. Routes, DNS
and reconnects are handled by NetworkManager like for any other VPN.

**[Download the latest release](../../releases/latest)** · [Installation](#installation) ·
[Русская версия](README.ru.md)

<p align="center">
  <img src="docs/images/screenshots.png" width="880"
       alt="VLESS connections in GNOME Settings → Network, VLESS (Xray) in the Add VPN dialog and the connection editor">
</p>

## Features

- VLESS, Trojan with TLS or REALITY and Shadowsocks AEAD including 2022. Existing
  protected VLESS profiles keep their NetworkManager UUIDs.
- **Xray VPN** manages subscriptions and servers. Find servers by name, address,
  provider or protocol, star favorites and test reachability before connecting.
- English and Russian GNOME Settings editor, file import and `vless://`, `trojan://`,
  `ss://` links. VLESS supports TCP with Vision, XHTTP, WebSocket, HTTPUpgrade and gRPC.
- IPv4 and IPv6 TUN, DNS priority, optional kill switch and direct IP or host exceptions.
- One package with checksum-verified Xray running as an unprivileged user.
  The service restarts the core up to three times after unexpected exits.

> Version 0.9.0 includes [Xray-core 26.12.22](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22).
> Check the installed plugin version with `nm-vless --version`. The screenshot shows the previous editor.

## Installation

Choose the package for your **distribution and architecture** from the
[latest release](../../releases/latest). Xray-core is already included; no source
build or separate VPN application is needed.

| Distribution | Package | Architectures |
|---|---|---|
| Ubuntu 24.04 | `*+ubuntu24.04_*.deb` | `amd64`, `arm64` |
| Debian 13 (Trixie) | `*+deb13_*.deb` | `amd64`, `arm64` |
| Fedora Workstation 44 | `*.fc44.*.rpm` | `x86_64`, `aarch64` |
| Fedora Workstation 45 | `*.fc45.*.rpm` | `x86_64`, `aarch64` |

`amd64` / `x86_64` is for Intel and AMD PCs; `arm64` / `aarch64` is for ARM.
Open the downloaded package with your system's installer, or use the matching command:

```sh
# Ubuntu 24.04
sudo apt install ./network-manager-vless_0.9.0+ubuntu24.04_amd64.deb

# Debian 13
sudo apt install ./network-manager-vless_0.9.0+deb13_amd64.deb

# Fedora Workstation 45 (use fc44 for Fedora 44)
sudo dnf install ./NetworkManager-vless-0.9.0-1.fc45.x86_64.rpm
```

NetworkManager picks up the plugin without a reboot. If GNOME Settings was open during
installation or an update, close it completely and reopen it: it caches the old plugin.
`pkill -x gnome-control-c` also stops its background search process.

**Compatibility:** CI builds, tests, installs and removes packages on the distributions
above, including a headless test of the installed GNOME editor. A real VPN connection
on Fedora with SELinux enforcing still needs Workstation VM validation; Fedora support
is experimental until that check is recorded. These packages target GNOME; a native
KDE/Plasma editor and Debian 12 packages are not included. See
[packaging and validation](docs/packaging.md).

**Updates:** download a later release and install its package over the existing one;
connections and subscriptions are retained. No APT/DNF repository is added.

**Uninstall:** `sudo apt remove network-manager-vless` on Ubuntu/Debian, or
`sudo dnf remove NetworkManager-vless` on Fedora.

## Usage

### Xray VPN

Open **Xray VPN** from the app menu or run `nm-vless manage`. Paste a server link or
HTTPS subscription and choose **Add**. Treat these links as passwords. Testing a
server contacts external sites through a separate Xray process. An active tunnel
indicates local NetworkManager activation. Check internet reachability separately.

### GNOME Settings

1. Open **Settings → Network**, click **+** next to **VPN** and choose **Xray (VLESS, Trojan, Shadowsocks)**.
2. Paste your server link into **Import from link** and click **Fill In**, or enter
   the server settings manually.
3. Give the connection a name and click **Add**.

The connection now appears in the VPN list and in the Quick Settings menu. The ⚙ button
opens the same editor later.

**Subscriptions:** paste an `https://` subscription URL into the same field and click
**Add Subscription**. Every server of the subscription becomes its own VPN connection
and is kept up to date automatically; close the Add VPN dialog afterwards.

A text file containing a link can also be imported with **Import from file…** in the
Add VPN dialog.

### Command line

```sh
nm-vless import -                    # paste a link; it is not echoed or stored in history
nmcli connection up "My server"
nmcli connection down "My server"
nm-vless list                        # connections, * marks active ones
nm-vless export "My server"          # print the link including its secret
nm-vless check                       # verify the installation
nm-vless check --redact              # shortened diagnostics without private network details
nm-vless test --redact "My server"   # omit destinations, skip exit IP lookup
nm-vless test "My server"            # check that sites open through it (no VPN needed)
```

### Subscriptions

```sh
nm-vless subscription add -          # paste the https:// URL
nm-vless subscription list
nm-vless subscription update --dry-run  # preview without writing profiles or subscription state
nm-vless subscription update
nm-vless subscription remove NAME    # also deletes its connections
```

The user timer checks hourly. The provider can specify `profile-update-interval`
from one hour to one week, default six hours. Check the timer with
`systemctl --user status nm-vless-subscriptions.timer`.

Empty or malformed snapshots leave profiles unchanged. Two complete consecutive
updates must omit a server before pruning it. Active connections and unmarked
profiles are protected. Use `--keep-connections` on removal to detach the profiles
or `--user-agent` on import for providers that require it. Retry after a partial
NetworkManager write to reconcile the profiles using their persisted markers.

### Kill switch and direct connections

**Off by default for both new and existing profiles.** Disconnect, edit protection in
Xray VPN or GNOME Settings, check or clear the kill switch, save and reconnect.
Subscriptions cannot enable the filter or supply direct exceptions.

```sh
nm-vless policy "My server" --kill-switch yes
nm-vless policy "My server" --kill-switch no
nm-vless policy "My server" --bypass "192.168.1.0/24,intranet.example.org"
nm-vless policy "My server" --bypass ""
nm-vless test --only "My server" https://example.org/
```

- One guarded session at a time. The nftables output filter affects **all users**
  after DNS bootstrap and TUN creation, before Xray starts. Normal disconnection
  or an initial startup failure removes it. A normal disconnect initiated by
  NetworkManager also removes the filter, including a system-initiated disconnect.
  This option only protects an active VPN session.
- Protection remains across core restarts. After a terminal core failure on a
  configured tunnel or abrupt service death, disconnect and run
  **`sudo nm-vless unlock`**. This only removes `inet nm_vless_guard`. It is temporary
  and does not cover forwarded traffic, other network namespaces, reboots or
  external firewall resets.
- Exceptions include loopback, DHCP, IPv6 neighbor discovery, the core user
  connecting to the selected gateway and **your direct exceptions even when
  protection is enabled**. Disabling IPv6 routing leaves IPv6 outside the tunnel.
  The filter blocks non-exempt IPv6 while enabled.
- Enter comma-separated IPs, canonical CIDRs or exact host names. Names are
  resolved by the system before connecting. **All sites sharing those IPs**
  bypass the tunnel until reconnection. New CDN addresses can use the tunnel
  again. Subdomains are independent. Direct access requires an underlying route.

### Advanced options

MTU, DNS servers and IPv6 routing are in the editor's **Advanced** section, or:

```sh
nmcli connection modify "My server" +vpn.data "mtu=1400, dns=9.9.9.9, ipv6=no"
```

All keys are documented in [docs/connection-settings.md](docs/connection-settings.md).

## How it works

```text
GNOME Settings / Quick Settings / nmcli
                │ D-Bus
                ▼
         NetworkManager ──────────── addresses, routes, DNS on the TUN device,
                │                    route to the server outside the tunnel
                │ starts per connection
                ▼
  nm-vless-service (root) ── creates TUN device ──┐
                │ spawns via setpriv               │ XRAY_TUN_FD
                ▼                                  ▼
       xray (user nm-vless, no capabilities) ──── protocol ───► server
```

The service resolves the server before the tunnel exists and reports its address to
NetworkManager as the VPN gateway; NetworkManager routes exactly that address through
the physical interface, so Xray's own connection never loops into the tunnel. Besides
the default route, the tunnel gets `0.0.0.0/1` and `128.0.0.0/1` (`::/1` and
`8000::/1` for IPv6), which win over ordinary default routes. Direct exceptions are
subtracted when configured. More specific routes and policy rules can still take
priority. To use this VPN only for its own network,
turn on "Use this connection only for resources on its network" on the IPv4/IPv6 pages
(`ipv4.never-default yes`).

If GNOME only uses loopback proxies such as Happ's `127.0.0.1:10809`,
`nm-vless-proxy-guard.service` disables the system proxy during the VPN session
and restores it on disconnect. Mixed local and remote settings are left intact.
Disable this behavior with
`systemctl --user disable --now nm-vless-proxy-guard.service`. Details are in
[docs/architecture.md](docs/architecture.md).

## Troubleshooting

```sh
nm-vless check
nm-vless test "My server" https://example.org/     # sites through the server, no VPN needed
journalctl -b -t nm-vless-service                   # service and xray messages
resolvectl status                                   # DNS servers per interface
ip route get 1.1.1.1                                # should use the vless* device
```

### Some sites open and others fail with "connection closed"

Browsers report `ERR_CONNECTION_CLOSED` (Chromium logs `handshake failed … net_error
-100`) when the tunnel accepts a connection but the server does not forward it.
`nm-vless test` shows which sites the server reaches and the country traffic leaves
from, without connecting the VPN:

```sh
nm-vless test "My server" https://mail.google.com/ https://claude.ai/
```

Run the probe as the desktop user without `sudo`. It reports the first HTTP
response without following redirects. A 403 also means the site responded.
Use `nm-vless test --only "My server" https://example.org/` to skip the default
targets and exit IP lookup.

If the probe fails, compare with a second server and check DNS and certificates.
If the probe succeeds but the active tunnel fails, enable service diagnostics and
reconnect.

```sh
sudo nmcli general logging domains DEFAULT,VPN_PLUGIN:DEBUG   # reconnect the VPN after this
journalctl -b -t nm-vless-service -f
sudo nmcli general logging domains DEFAULT                    # back to normal
```

The service reports only recognized categories of Xray errors. Logs can still contain
profile names and server addresses. Redact those before sharing any logs.

### Opening a connection in Settings is slow

Versions before 0.4.0 had no authentication helper, and GNOME Shell's secret agent
made every secrets request wait 25 seconds. Update the package and restart GNOME
Settings.

### Some applications do not use the VPN

`nm-vless check` detects the two usual causes after switching from another client:

- **Another client's tunnel routes half of the address space** (`0.0.0.0/1`, as
  OpenVPN's `def1` does) with a better metric. A plain default route of another client
  no longer matters. Disconnect or quit the other client.
- **The system proxy points to another client's local proxy** (for example
  `127.0.0.1:10809`) and `nm-vless-proxy-guard.service` is not running. Browsers,
  Electron and GNOME applications then talk to that proxy directly. Start the guard
  (`systemctl --user enable --now nm-vless-proxy-guard.service`; it starts by itself
  after the next login) or turn the proxy off in **Settings → Network → Proxy**.
  Applications that were already running may keep the old proxy (Claude Desktop, for
  example, passes it to its child processes as `HTTPS_PROXY`), so restart them once.
- **`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` point to a local proxy** in the
  environment. Command-line tools use them and fail once that proxy is gone. Remove
  them from wherever they are set and restart the programs.
- **DNS queries leave the tunnel** with profiles created before 0.4.0. `nm-vless check`
  prints the `nmcli` command that fixes each of them; profiles from subscriptions are
  also fixed by the next `nm-vless subscription update`.

| Message | Cause |
|---|---|
| `must be owned by root and not writable by others` | the xray binary or one of its directories has unsafe permissions |
| `version 26.6.22 or newer is required` | a system-wide Xray-core is used and it is too old |
| `xray did not start within 20 seconds` | see the `xray:` lines in the journal |
| Xray privilege drop failed | Check `setpriv` and recreate the account with `sudo systemd-sysusers` |

## Limitations

- VMess, Hysteria2, Shadowsocks plugins and GeoSite rules are unsupported.
- Plain VLESS requires explicit approval in Advanced or `nm-vless import --allow-unencrypted -`.
  Direct file import and subscriptions reject plain VLESS.
  Unsupported XHTTP metadata such as custom headers
  is rejected. See [settings](docs/connection-settings.md).
- Profiles with user-managed secrets require manual review before automatic updates.
  DNS priority −50 limits competition. Other VPNs or application DNS choices can
  still affect routing. Inspect `nm-vless check` and `resolvectl status`.
- `allowInsecure` (TLS without certificate verification) is intentionally rejected.
- Encrypted provider links such as `happ://crypt…` are proprietary and cannot be read.
- The editor needs GTK 4 (GNOME Settings); the GTK 3 `nm-connection-editor` can
  activate VLESS connections but not edit them.

## Roadmap

1. Direct routing rules for groups of addresses and domains using GeoIP and GeoSite.
2. Check VMess and Hysteria2 compatibility with the TUN interface.
3. An APT repository for package updates (deferred).

## Development

Building from source, tests and releases are described in
[docs/development.md](docs/development.md). See also [CONTRIBUTING.md](CONTRIBUTING.md);
report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

GPL-2.0-or-later, like NetworkManager and its other VPN plugins. See [LICENSE](LICENSE).
The package includes an unmodified Xray-core binary, licensed under MPL-2.0; its
source is available at <https://github.com/XTLS/Xray-core>.
