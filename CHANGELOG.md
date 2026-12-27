# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.9.0] - 2026-12-27

### Added

- Trojan, Shadowsocks AEAD and 2022 support across the editor, CLI and subscriptions.
- Xray VPN for GTK 4 with search, favorites, tests and subscription management.
- Optional per-profile kill switch, IP and host exceptions, and a recovery command.
- Preview a subscription update with `--dry-run`. Use `check --redact` and
  `test --redact` to omit private details from support reports.

### Security

- Require privilege dropping. Reject incomplete updates, unapproved plain VLESS
  and unsafe XHTTP metadata. Keep unmarked and agent-owned profiles intact.
- Serialize subscription writes and confirm stale servers on a second update.
- Limit redirects, redact core errors and check both IP families for DNS conflicts.
- Protect the temporary local test proxy with a fresh password, filter old provider
  errors and remove profile names and server addresses from service logs.
- Package allowlisted files only. Check Git changes for accidental credentials.
- Refuse to echo secret input if the terminal cannot hide it.

### Fixed

- Fix startup of the VPN service and proxy guard on Ubuntu 24.04, where
  GLibUnix provides only the full signal registration API.
- Generate flat outbound settings for VLESS, Trojan and Shadowsocks so both VPN
  connections and connectivity tests work with the new core without profile migration.
- Return saved VPN credentials to GNOME's secret agent over the private helper
  pipe so updates and connectivity tests can read existing profiles.
- Check actual systemd-resolved routing domains when NetworkManager omits the
  VPN's catch-all DNS domain from its summary.

### Changed

- Bundle [Xray-core 26.12.22](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22)
  on x86-64 and ARM64. Verify the archive checksum and the installed core version.
- Build the eight native packages in parallel on standard GitHub-hosted runners.
- Release reuses CI artifacts for the exact tagged commit, waiting for an existing
  build or dispatching CI once if artifacts are unavailable. Branch/tag pushes no
  longer run two package matrices. Add a manual dry run without publication.
- Keep CI running when newer commits arrive, avoiding cancelled commit checks.

## [0.6.0] - 2026-11-07

### Added

- Native Debian 13 DEBs and Fedora 44/45 RPMs, alongside Ubuntu 24.04 DEBs.
  All targets use the same sources and pinned, checksum-verified Xray-core.
- Shared CI/release matrix for amd64/x86_64 and arm64/aarch64. Each package is built,
  installed and removed in its own distribution; the installed GTK editor, CLI,
  authentication helper and unprivileged Xray are smoke-tested before publication.
- Distribution-specific DEB versions (`+ubuntu24.04` and `+deb13`) so release assets
  cannot overwrite each other. Release notes include native installation commands.

### Fixed

- Close HTTP error responses in `nm-vless test`, including failures to reach an
  upstream server. New Python versions exposed the previously leaked response.
- Use the GLibUnix signal API on newer GLib, retaining compatibility with the
  legacy API on older distributions.

## [0.5.0] - 2026-10-03

### Added

- `nm-vless-proxy-guard.service` (user session): while a VLESS connection is up, a
  GNOME system proxy that points to another client's local proxy (for example Happ's
  `127.0.0.1:10809`) is turned off, with a notification, and turned back on when VLESS
  disconnects. Browsers and Electron applications such as Claude Desktop now use the
  tunnel instead of the other client's proxy.

### Fixed

- Traffic went to another client's TUN device while it was up (Happ's default route
  has metric 1, below the VPN's 50). The tunnel now also routes `0.0.0.0/1` and
  `128.0.0.0/1` (`::/1` and `8000::/1`), which win over any default route. Profiles
  with "Use this connection only for resources on its network" are unchanged.
- Subscription updates created every server again on Ubuntu: netplan, which stores
  NetworkManager profiles there, loses the `user` setting that linked a profile to its
  subscription ("keyfile: user.nm-vless: invalid setting name"). The link is now stored
  in `vpn.data` (`subscription`, `server-key`); the first update keeps the copy that was
  used last and deletes the other copies unless they are connected.
- `nm-vless check` no longer reports another client's default route, which cannot win
  any more, and does not report the system proxy while the proxy guard is running.

## [0.4.0] - 2026-09-28

### Added

- Xray-core is restarted automatically (after 2 seconds, on the same tunnel) if it
  exits while the connection is up; NetworkManager is only told about a failure after
  more than 3 exits in 5 minutes.
- `nm-vless check` points out profiles whose DNS queries may leave the tunnel and
  prints the command that fixes them.
- `nm-vless check` warns about `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` variables
  that point to a local proxy.
- `nm-vless test CONNECTION [URL...]` checks which sites open through a server and
  where its traffic leaves, without connecting the VPN.
- Subscription updates move existing profiles with NetworkManager's default DNS
  priority into the tunnel, as the editor does when saving.

### Fixed

- Sites that the server routes by domain (for example through a separate exit) failed
  with "connection closed" (`ERR_CONNECTION_CLOSED`) while other sites worked: Xray now
  sends the server the domain of each connection (sniffing TLS, HTTP and QUIC), as
  other Xray clients do, instead of only the IP address.
- Service and xray messages reach the journal (`journalctl -t nm-vless-service`);
  NetworkManager discards the output of VPN services. With NetworkManager's
  `VPN_PLUGIN:DEBUG` logging, xray also logs every connection it fails to forward.
- Opening a VLESS connection in GNOME Settings (the ⚙ button) took 25 seconds: GNOME
  Shell's secret agent needs an authentication helper for every VPN type and never
  answered without one. The new `nm-vless-auth-dialog` answers immediately when the
  user id is stored and asks for it in the standard dialog otherwise.

### Security

- DNS queries stay inside the tunnel: new profiles, and profiles saved in the editor
  with the default priority, use `dns-priority -50`, so systemd-resolved no longer also
  asks the DNS server of the physical network.

## [0.3.0] - 2026-09-28

### Added

- Subscriptions in GNOME Settings: paste an `https://` subscription URL into
  "Import from link" and click "Add Subscription"; every server becomes a VPN
  connection and is kept up to date automatically.
- Each subscription is updated at the interval requested by the provider
  (`profile-update-interval`, 6 hours by default); the timer now runs hourly and
  `nm-vless subscription update --due` only downloads subscriptions that are due.
- `nm-vless check` warns about other tunnels with a default route and about a system
  proxy that points to another client's local proxy; the service logs the same
  warning for tunnels when connecting.

### Fixed

- Adding a subscription starts the update timer right away instead of at the next
  login.
- Editor signal handlers are disconnected when the editor is destroyed.
- A small memory leak when importing a link in the editor.

## [0.2.1] - 2026-09-28

### Fixed

- Connections failed with "cannot run /usr/libexec/nm-vless/xray … exit status 127":
  the service asked `setpriv` to change the capability bounding set, which needs
  `CAP_SETPCAP`, and NetworkManager.service does not grant it. Dropping to the
  `nm-vless` user already removes all capabilities.
- Errors from running xray now include its message instead of only the exit status.

## [0.2.0] - 2026-09-28

### Added

- GNOME Settings integration: "VLESS (Xray)" in the Add VPN dialog, an editor for all
  connection settings with "fill in from a vless:// link", and import of files
  containing a link. English and Russian user interface.
- Debian/Ubuntu package that bundles a verified Xray-core, so installation is a
  single `.deb`.
- `nm-vless parse-link` prints the settings of a link (used by the editor).

### Changed

- The service prefers the Xray-core shipped with the package over a system-wide one.

### Fixed

- The service no longer overrides `need_secrets`, whose introspection data is wrong in
  libnm and crashed the service on the first connection attempt.

## [0.1.0] - 2026-09-28

### Added

- NetworkManager VPN service `nm-vless-service` for VLESS over Xray-core with a
  TUN device: TCP (with XTLS Vision), WebSocket, HTTPUpgrade, gRPC and XHTTP
  transports; TLS and REALITY security.
- Privilege separation: the service creates the TUN device and runs Xray as the
  unprivileged `nm-vless` user via `XRAY_TUN_FD`.
- Full tunnel for IPv4 and IPv6 with DNS servers inside the tunnel; routing loops
  are prevented by NetworkManager's route to the external gateway.
- `nm-vless` command line tool: import and export `vless://` links, list
  connections, manage subscriptions, check the installation.
- Subscriptions: HTTPS download, base64 and plain text formats, provider
  metadata, synchronisation that preserves user changes, systemd user timer.
