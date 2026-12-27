# Architecture

## Components

| Component | Runs as | Source | Responsibility |
|---|---|---|---|
| `nm-vless-service` | root, one process per active connection, started by NetworkManager | `src/nm_vless/service.py` | implements `org.freedesktop.NetworkManager.VPN.Plugin`, creates the TUN device, supervises Xray |
| `xray` | user `nm-vless`, no capabilities | Xray-core (external) | VLESS, Trojan or Shadowsocks client, reads and writes IP packets on the TUN device |
| `nm-vless` | the desktop user | `src/nm_vless/cli.py` | creates profiles from links and subscriptions through libnm |
| `nm-vless manage` | desktop user | `src/nm_vless/manager.py` | GTK 4 browser, asynchronous CLI actions, local favorites |
| `nm-vless-subscriptions.timer` | the desktop user (systemd `--user`) | `data/` | periodic `nm-vless subscription update` |
| `nm-vless-proxy-guard.service` | the desktop user (systemd `--user`) | `src/nm_vless/proxyguard.py` | turns another client's local system proxy off while VLESS is connected |
| `libnm-vpn-plugin-vless.so` | inside GNOME Settings / nmcli | `src/editor/` | `NMVpnEditorPlugin`: plugin name, import of link files, loads the editor |
| `libnm-gtk4-vpn-plugin-vless-editor.so` | inside GNOME Settings | `src/editor/` | GTK 4 settings page |

The pure modules `link.py` (share links), `settings.py` (profile keys) and `xray.py`
(Xray configuration) have no GObject dependencies and are shared by the service and the
tool. All values are validated when a `Server` is constructed, so the privileged
service never acts on unvalidated input.

Both the VPN service and the local connectivity probe generate a single outbound
with flat `settings`. Xray-core 26.12.22 rejects the old `vnext` and `servers`
arrays. This change only affects the in-memory JSON passed to Xray. NetworkManager
profiles, keyring entries and subscription files keep their existing formats.

## GNOME Settings editor

GNOME Settings finds the plugin through the `[libnm]` section of
`nm-vless-service.name` and loads `libnm-vpn-plugin-vless.so`, which loads the GTK 4
editor from the same directory on demand (like the OpenVPN plugin, so the base plugin
also works in processes without GTK). The editor writes only the keys that apply to the
selected transport and security, keeps keys it does not know, and never parses links
itself: "Fill In" and "Import from file" run `nm-vless parse-link`, so the Python
parser and its tests are the only implementation. File import uses
`--require-protection` since it has no confirmation step. Pasting a link clears any
previous approval for plaintext. Saving the profile runs `nm-vless validate-profile`
with its settings on standard input.

## Connection sequence

```text
NetworkManager                 nm-vless-service (root)                    xray (nm-vless)
      │  NeedSecrets ────────────────►│  answered by libnm: none needed (see below)
      │  Connect(settings) ──────────►│  validate vpn.data / vpn.secrets
      │                               │  check xray binary (owner, mode, version)
      │◄──────────────── return ──────│
      │                               │  resolve server (Gio.Resolver, async)
      │                               │  open /dev/net/tun → fd, "vless0"
      │                               │  spawn: setpriv --reuid=nm-vless … xray run
      │                               │         -config stdin:   (fd 3 = TUN)
      │                               │────────── JSON config on stdin ─────────►│
      │                               │◄──────── "Xray 26.x started" ────────────│
      │◄──── Config (tundev, mtu, ext. gateway = server IP)
      │◄──── Ip4Config / Ip6Config (address, DNS, default route)
      │  configure vless0, routes, DNS; route server IP via the physical device
      ⋮
      │  Disconnect ─────────────────►│  SIGTERM xray (SIGKILL after 3 s), close TUN fd
```

`NeedSecrets` is answered by libnm itself ("no secrets needed"): the introspection data
of `NMVpnServicePluginClass.need_secrets` declares its out-parameter as an input, so it
cannot be overridden from Python safely. NetworkManager loads system-owned secrets before
calling `Connect`, and `Connect` rejects a profile without `uuid` or `password` with `BadArguments`.

If Xray exits before the connection is configured, fails to report readiness within
20 seconds or the server cannot be resolved, the service sends
`Failure(CONNECT_FAILED)` and stops; only fixed error categories are logged. Readiness confirms local startup only. If Xray exits
while connected, it is restarted after 2 seconds on the same TUN device with the same
configuration, which NetworkManager does not notice; more than 3 exits within 5
minutes are treated as a failure.

## Secret agents

GNOME Shell (and other secret agents) run the helper named by `[GNOME] auth-dialog`
whenever NetworkManager asks them for VPN secrets, for example when GNOME Settings
opens a connection. GNOME Shell never answers such a request if the plugin has no
helper, so each one waited for NetworkManager's 25-second timeout.
`nm-vless-auth-dialog` returns only the credential supplied by the agent for the
selected protocol through its private pipe. A saved value uses `ShouldAsk=false`.
Missing agent-owned values can be requested interactively. The helper does not
read connection files or the keyring itself. See [GNOME's external UI handler](https://github.com/GNOME/gnome-shell/blob/50.1/js/ui/components/networkAgent.js#L609-L631)
and [NetworkManager GetSecrets](https://networkmanager.dev/docs/api/latest/gdbus-org.freedesktop.NetworkManager.Settings.Connection.html).

## Routing without loops

A full tunnel routes everything through `vless0`, including the traffic Xray itself
sends to the server. Loops are avoided without firewall marks or policy routing:

1. The service resolves the server name before the tunnel exists and writes the
   resulting IP address into the Xray outbound. The original domain is kept for TLS
   SNI and the HTTP `Host` header, so CDNs and REALITY keep working.
2. The same address is reported to NetworkManager as the VPN's external gateway
   (`gateway` in the `Config` signal). NetworkManager adds a host route for it via the
   parent device (see `auto-route-ext-gw` in `nm-settings(5)`).
3. Xray only ever connects to that one address, so its traffic always takes the host
   route.

IPv4 is preferred when the server has both address families.

## Addresses and DNS

- Tunnel addresses: `198.18.0.1/30` (RFC 2544 benchmark range, avoids clashes with home,
  Docker and CGNAT networks) and `fd6e:6d76:6c65::1/64` (RFC 4193 ULA). Xray's user-space
  network stack accepts packets for any destination, so the addresses are only local.
- DNS servers from the profile (default Cloudflare) are pushed to NetworkManager, which
  configures them on `vless0` in systemd-resolved. Queries to them are routed through
  the tunnel like any other traffic.
- IPv4 and IPv6 DNS priorities default to −50, with the `~.` routing domain for
  full tunnel families. Check competing priorities and the actual resolver state
  when several VPNs coexist. See [NetworkManager DNS priority](https://networkmanager.dev/docs/api/latest/settings-ipv4.html).
- On hosts where NetworkManager uses systemd-resolved, `nm-vless check` reads the
  [resolver's routing domains](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.resolve1.html)
  over the system bus without starting services or sending DNS lookups. NetworkManager
  can omit routing-only domains from its DNS summary. The check reports missing,
  competing or unverifiable root routes. It cannot certify browser DNS or [more
  specific routing domains](https://www.freedesktop.org/software/systemd/man/latest/systemd-resolved.service.html).
- IPv6 routing is enabled by default. With it disabled the ordinary host routes
  remain in use unless blocked by the optional filter.
- Xray sniffs the domain of each connection (TLS SNI, HTTP `Host`, QUIC) and sends it
  to the server instead of the IP address, like other Xray clients. The server then
  resolves the name itself and can apply its domain-based routing; servers that route
  some sites through another exit drop connections that arrive with only an IP address.

## Privilege separation

NetworkManager starts the service as root to create the TUN and, only on request,
install a session filter. Xray receives the device through `XRAY_TUN_FD`. The
service requires an account with nonzero UID and GID and an executable `setpriv`.
It passes numeric IDs, `--clear-groups --no-new-privs --inh-caps=-all` and a minimal
environment. The process does not need network administration capabilities.

## Optional output filter and split routes

`routing.py` validates canonical networks and exact names. The async resolver pins
their IPs before activation. At most 64 direct networks and 1024 generated routes per
family are accepted. Tunnel DNS addresses cannot be excluded. When exceptions exist
the plugin suppresses the ordinary VPN default and sends NetworkManager the remaining
prefixes. Unmatched traffic uses existing routes. No persistent routes are written.

An opt-in profile atomically creates the dedicated `inet nm_vless_guard` table with
[nftables](https://netfilter.org/projects/nftables/manpage.html). It accepts loopback,
the TUN interface index, DHCP and IPv6 neighbor discovery, TCP/UDP to the selected
gateway and port for the Xray UID, and explicit exceptions. Other local output is
dropped. An existing table blocks another guarded activation. Startup failure or
normal disconnect releases the table. If the running core exhausts restart attempts,
the table remains. See [recovery and scope](../README.md#kill-switch-and-direct-connections).

## Handling of secrets

- The VLESS ID or password is a NetworkManager secret (`uuid` or `password`, flag 0), stored in
  a system-only connection file. Ubuntu may persist these profiles in root-only Netplan
  files and generate keyfiles in `/run/NetworkManager/system-connections/` at runtime.
  Treat both copies as credentials. The credential field belongs in `vpn.secrets`.
- Xray receives its configuration on stdin; it is never written to disk.
- `Server.__repr__` hides both credential fields and error messages never include it.
- Subscription URLs contain access tokens: they live in
  `~/.config/nm-vless/subscriptions.json` (mode 0600) and are not printed unless
  `--show-urls` is given. The timer logs fixed error categories, never raw provider
  responses. Older stored errors are filtered before display without migrating the file.
- The [temporary probe proxy](https://xtls.github.io/en/config/inbounds/http.html)
  only listens on IPv4 loopback and uses a new random password for each run.
  `test --redact` avoids the trace query and hides names, hosts and exit addresses.
  `check --redact` hides local paths, route details, interface names and profile IDs.
  Always review output before sharing. Explicit export and the editor pipe contain credentials.
- The service refuses Xray binaries that are not owned by root or are writable by
  other users anywhere on their path.

## Subscriptions

`nm-vless subscription update --dry-run` downloads and validates the provider response
and computes the normal change plan without making NetworkManager writes or saving
the subscription file. It cannot confirm removals or advance the refresh schedule.

`nm-vless subscription update` downloads the URL (HTTPS only, certificate verification,
no redirects to HTTP, 4 MiB limit), decodes base64 when needed and parses every line.
Profiles are linked to a subscription through two `vpn.data` keys, which the editor
keeps and the service ignores:

| Key | Value |
|---|---|
| `subscription` | subscription id |
| `server-key` | hash of endpoint, transport, path and service name, with a protocol prefix for new protocols |

Updates require ownership markers. Legacy marks are migrated, unmarked copies are
left alone. SNI, Host, security, cipher and name help match siblings before new keys
are allocated. User profile names, tunnel settings and UUIDs survive credential changes.
An empty, malformed or insecure response aborts the plan. Unknown protocols are counted.
Only two consecutive complete snapshots can retire an inactive profile.

Downloads happen outside the per-user file lock. A revision check rejects stale
responses after reloading the store. Initial import persists the subscription before
applying the first NetworkManager write. Each subscription is saved with fsync and
atomic replace. NetworkManager writes are separate operations. Retrying after a partial
failure reconciles profiles with the same stable keys.

Subscriptions can be added from the GNOME Settings editor: an `https://` URL in "Import
from link" runs `nm-vless subscription add - --keyfile` as the desktop user, which
creates the profiles through NetworkManager and starts the update timer. The editor only
shows the summary; it never sees the servers' credentials.

The user timer `nm-vless-subscriptions.timer` runs hourly and calls
`nm-vless subscription update --due`. A subscription is due when its interval has
passed since the last attempt; the interval comes from the provider's
`profile-update-interval` (clamped to 1 hour – 1 week) or defaults to 6 hours. Failed
attempts also count, so an unreachable provider is not polled every hour.

## Traffic that bypasses the tunnel

The tunnel only receives traffic that the kernel routes to it, and applications only
send it there if they do not talk to a proxy.

Routes: besides the default route, the service reports `0.0.0.0/1` and `128.0.0.0/1`
(`::/1` and `8000::/1`) on the TUN device. Longer prefixes win regardless of metrics,
so a default route of another client's TUN device (Happ's `happ-xray` uses metric 1,
below the VPN's 50) no longer takes the traffic, while the host route to the server
and LAN or container routes stay more specific. The halves are left out for a family
whose profile sets `never-default`, like the default route itself. `nm-vless check`
(and the service, in the journal, when connecting) reports foreign TUN devices whose
routes still win: half-default routes with a better metric, or any route of a family
the VPN tunnel does not carry.

System proxy: Happ, v2rayN and similar clients set the GNOME proxy to their local
proxy, so browsers and Electron applications bypass any routing. The user service
`nm-vless-proxy-guard.service` (`nm-vless proxy-guard`) watches NetworkManager and
`org.gnome.system.proxy`. While an Xray VPN connection is activated and the proxy mode is
`manual` with only loopback hosts, it saves the mode in
`$XDG_STATE_HOME/nm-vless/system-proxy-mode`, sets it to `none` and shows a desktop
notification; if the other client sets the proxy again, it is turned off again. When
no Xray VPN connection is active (or the guard stops), the saved mode is restored if the
mode is still `none`, otherwise the user's choice is kept. Remote proxies (a company
proxy) are never touched. Applications that copied the proxy into environment
variables of their child processes (`HTTPS_PROXY`) keep it until they are restarted;
`nm-vless check` reports such variables in its own session.
