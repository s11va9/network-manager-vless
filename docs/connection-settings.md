# Connection settings

An Xray profile is a NetworkManager connection of type `vpn` with
`vpn.service-type = org.freedesktop.NetworkManager.vless`. The keys below are the
plugin's stable interface. Use the editor or `nmcli connection modify` to change
non-secret fields. NetworkManager can use different storage backends, including
Netplan on Ubuntu. Avoid editing generated files in `/run`.

Unknown keys are ignored with a warning in the log. Invalid values make the connection
fail with an error that names the key.

## Secrets (`vpn.secrets`)

| Key | Description |
|---|---|
| `uuid` | VLESS user id: a UUID or a string of 1–30 bytes. Stored by NetworkManager (`uuid-flags=0`). |
| `password` | Trojan password or Shadowsocks password/key material. Default `password-flags=0`. |

Credentials belong exclusively to their protocol. Updates refuse to change agent-owned
or unsaved secrets automatically. The share link does not include local tunnel policy.

## Server (`vpn.data`)

| Key | Link parameter | Values | Default |
|---|---|---|---|
| `protocol` | scheme | `vless`, `trojan`, `shadowsocks` (link scheme `ss`) | `vless` |
| `method` | SIP002 userinfo | authenticated Shadowsocks cipher | empty |
| `address` | host | host name or IP address (required) | — |
| `port` | port | 1–65535 (required) | — |
| `encryption` | `encryption` | `none` or an [Xray VLESS Encryption](https://xtls.github.io/en/config/outbounds/vless.html) string beginning with `mlkem768x25519plus.` | `none` |
| `flow` | `flow` | `xtls-rprx-vision` (tcp with tls or reality only) | empty |
| `network` | `type` | `tcp`, `ws`, `grpc`, `xhttp`, `httpupgrade` | `tcp` |
| `security` | `security` | `none`, `tls`, `reality` | `none` |
| `sni` | `sni` | server name for TLS/REALITY; required for REALITY | server domain |
| `fingerprint` | `fp` | uTLS fingerprint, e.g. `chrome`, `firefox` | empty (REALITY: `chrome`) |
| `alpn` | `alpn` | comma-separated list, TLS only | empty |
| `reality-public-key` | `pbk` | 43-character base64url key | — |
| `reality-short-id` | `sid` | up to 16 hex digits | empty |
| `reality-spider-x` | `spx` | path | empty |
| `path` | `path` | ws, httpupgrade, xhttp | `/` |
| `host` | `host` | HTTP host for ws, httpupgrade, xhttp | server domain |
| `grpc-service-name` | `serviceName` | gRPC service name | empty |
| `mode` | `mode` | xhttp: `auto`, `packet-up`, `stream-up`, `stream-one`; grpc: `gun`, `multi` | `auto` / `gun` |
| `xhttp-extra` | `extra` | restricted JSON object | empty |

Keys that do not apply to the chosen `network` or `security` must be absent.

Trojan defaults to TLS on link import and also supports REALITY. Shadowsocks accepts
`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`, `2022-blake3-aes-128-gcm`,
`2022-blake3-aes-256-gcm` and `2022-blake3-chacha20-poly1305`. For 2022 use
base64-encoded keys of 16 bytes (AES-128) or 32 bytes (the other methods).
See [SIP002](https://shadowsocks.org/doc/sip002.html),
[Xray Shadowsocks](https://xtls.github.io/en/config/outbounds/shadowsocks.html)
and [Trojan](https://xtls.github.io/en/config/outbounds/trojan.html).

XHTTP extra accepts boolean `noGRPCHeader` and `noSSEHeader`, and integer or range
values for `xPaddingBytes`, `scMaxEachPostBytes` and `scMinPostsIntervalMs`.
Never put credentials in HTTP paths, names, headers or other metadata.

## Tunnel (`vpn.data`)

| Key | Values | Default |
|---|---|---|
| `kill-switch` | `yes` enables the shared host output filter | `no` |
| `allow-unencrypted` | explicit local approval for plain VLESS | `no` |
| `bypass` | comma-separated direct CIDRs, IPs or exact host names | empty |
| `mtu` | 1280–9000 (576–9000 with `ipv6=no`) | `1500` |
| `dns` | 1–4 IPv4 addresses, comma-separated | `1.1.1.1,1.0.0.1` |
| `dns6` | 1–4 IPv6 addresses, comma-separated | `2606:4700:4700::1111,2606:4700:4700::1001` |
| `ipv6` | `yes`: route IPv6 through the tunnel; `no`: omit IPv6 routes (the kill switch still filters IPv6) | `yes` |

## Subscription (`vpn.data`)

Set by `nm-vless` for profiles created from subscriptions and ignored by the
service; see [architecture.md](architecture.md#subscriptions).

| Key | Description |
|---|---|
| `subscription` | id of the subscription the profile belongs to |
| `server-key` | identity of the server within the subscription |

Versions before 0.5.0 stored these as `nm-vless.subscription` and
`nm-vless.server-key` in the `user` setting. Ubuntu's netplan integration drops
that setting, so subscription updates could not find their profiles and created
new ones; existing marks are migrated. Unmarked copies must be reviewed manually.

## Import a connection

Run `nm-vless import -` in a terminal and paste the link when prompted. The
prompt hides the input and the command validates the link before creating a
profile. The link contains a credential. Passing it or a `vpn.secrets` value as
a command argument can expose it in shell history and process listings.
