# SPDX-License-Identifier: GPL-2.0-or-later
"""Parse and format VLESS, Trojan and Shadowsocks share links.

The format is the de-facto standard shared by Xray-based clients, see
https://github.com/XTLS/Xray-core/discussions/716.

Every :class:`VlessServer` is validated on construction, so code that receives
one (in particular the privileged VPN service) can rely on its invariants.
Error messages never contain the user id, which is a credential.
"""

from __future__ import annotations

import base64
import contextlib
import ipaddress
import json
import re
import unicodedata
import uuid as uuidlib
from dataclasses import dataclass, field
from typing import Final
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit

__all__ = [
    "FLOWS",
    "GRPC_MODES",
    "NETWORKS",
    "SECURITIES",
    "XHTTP_MODES",
    "LinkError",
    "Server",
    "VlessServer",
    "format_link",
    "is_ip_address",
    "parse_link",
]

NETWORKS: Final = ("tcp", "ws", "grpc", "xhttp", "httpupgrade")
SECURITIES: Final = ("none", "tls", "reality")
FLOWS: Final = ("", "xtls-rprx-vision")
XHTTP_MODES: Final = ("", "auto", "packet-up", "stream-up", "stream-one")
GRPC_MODES: Final = ("", "gun", "multi")

_NETWORK_ALIASES: Final = {"raw": "tcp", "splithttp": "xhttp"}
_PATH_NETWORKS: Final = frozenset({"ws", "xhttp", "httpupgrade"})
_TRUE_VALUES: Final = frozenset({"1", "true", "yes"})

_MAX_TEXT: Final = 1024
_MAX_EXTRA: Final = 16384
_MAX_ALPN: Final = 8
_MAX_CUSTOM_ID_BYTES: Final = 30  # Xray maps short strings to UUIDv5

_TOKEN_RE: Final = re.compile(r"^[A-Za-z0-9._/-]{1,64}$")
_REALITY_KEY_RE: Final = re.compile(r"^[A-Za-z0-9_-]{43}$")
_SHORT_ID_RE: Final = re.compile(r"^(?:[0-9a-f]{2}){0,8}$")
_ENCRYPTION_RE: Final = re.compile(r"^[A-Za-z0-9._+/=-]{1,4096}$")
_LABEL: Final = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOSTNAME_RE: Final = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*\.?$")


class LinkError(ValueError):
    """A link or server description is malformed or uses unsupported features."""


def is_ip_address(value: str) -> bool:
    """Return True if *value* is a literal IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _check_text(name: str, value: str, *, max_len: int = _MAX_TEXT, spaces: bool = True) -> None:
    if len(value) > max_len:
        raise LinkError(f"{name} is too long")
    if any(unicodedata.category(ch) == "Cc" for ch in value):
        raise LinkError(f"{name} contains control characters")
    if not spaces and any(ch.isspace() for ch in value):
        raise LinkError(f"{name} must not contain spaces")


def _check_hostname(name: str, value: str) -> None:
    if is_ip_address(value) and "%" not in value:
        return
    if len(value) > 253 or not _HOSTNAME_RE.fullmatch(value):  # noqa: PLR2004 - DNS limit
        raise LinkError(f"{name} is not a valid host name")


def _normalize_host(value: str) -> str:
    """Return a canonical form of a host name or IP address (IDNA, lower case)."""
    value = value.strip()
    if is_ip_address(value):
        return str(ipaddress.ip_address(value))
    try:
        return value.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise LinkError("invalid host name") from None


def _check_user_id(value: str) -> None:
    try:
        uuidlib.UUID(value)
    except ValueError:
        encoded = value.encode("utf-8")
        if not 1 <= len(encoded) <= _MAX_CUSTOM_ID_BYTES:
            raise LinkError("user id must be a UUID or a string of 1-30 bytes") from None
        _check_text("user id", value, spaces=False)


@dataclass(frozen=True, slots=True, repr=False)
class Server:
    """A validated endpoint with exactly one protocol-specific credential.

    Attribute names follow Xray-core terminology. Transport-specific fields that
    do not apply to the chosen ``network`` or ``security`` must be empty.
    """

    name: str
    address: str
    port: int
    uuid: str = field(default="", repr=False)
    encryption: str = "none"
    flow: str = ""
    network: str = "tcp"
    security: str = "none"
    sni: str = ""
    fingerprint: str = ""
    alpn: tuple[str, ...] = ()
    public_key: str = ""
    short_id: str = ""
    spider_x: str = ""
    path: str = ""
    host: str = ""
    service_name: str = ""
    mode: str = ""
    extra: str = ""
    protocol: str = "vless"
    password: str = field(default="", repr=False)
    method: str = ""

    @property
    def credential(self) -> str:
        return self.uuid if self.protocol == "vless" else self.password

    @property
    def unprotected(self) -> bool:
        return self.protocol == "vless" and self.security == "none" and self.encryption == "none"

    def __post_init__(self) -> None:
        self._validate_endpoint()
        self._validate_security()
        self._validate_transport()

    @property
    def endpoint(self) -> str:
        """``host:port`` with IPv6 addresses in brackets."""
        host = f"[{self.address}]" if ":" in self.address else self.address
        return f"{host}:{self.port}"

    def _validate_endpoint(self) -> None:
        if not self.name.strip():
            raise LinkError("name must not be empty")
        _check_text("name", self.name, max_len=256)
        _check_hostname("address", self.address)
        if isinstance(self.port, bool) or not 1 <= self.port <= 65535:  # noqa: PLR2004
            raise LinkError("port must be in range 1-65535")
        if self.protocol == "vless":
            if self.password or self.method:
                raise LinkError("unexpected password or cipher for VLESS")
            _check_user_id(self.uuid)
        elif self.protocol in ("trojan", "shadowsocks"):
            if self.uuid or self.flow or self.encryption != "none" or not self.password:
                raise LinkError("expected a password without VLESS options")
            _check_text("password", self.password)
            if self.protocol == "trojan":
                if self.security == "none" or self.method:
                    raise LinkError("Trojan requires TLS or REALITY and no cipher option")
            else:
                if self.network != "tcp" or self.security != "none":
                    raise LinkError("unsupported Shadowsocks transport")
                _check_cipher(self.method, self.password)
        else:
            raise LinkError("unsupported protocol")
        if not _ENCRYPTION_RE.fullmatch(self.encryption) or (
            self.encryption != "none" and not self.encryption.startswith("mlkem768x25519plus.")
        ):
            raise LinkError("invalid encryption value")

    def _validate_security(self) -> None:
        if self.security not in SECURITIES:
            raise LinkError("unsupported security")
        if self.flow not in FLOWS:
            raise LinkError("unsupported flow")
        if self.flow and (self.network != "tcp" or self.security == "none"):
            raise LinkError(f"flow {self.flow!r} requires tcp transport with tls or reality")

        if self.security == "none":
            if self.sni or self.fingerprint or self.alpn:
                raise LinkError("sni, fingerprint and alpn require tls or reality")
        else:
            if self.sni:
                _check_hostname("sni", self.sni)
                _check_text("sni", self.sni, max_len=253, spaces=False)
            if self.fingerprint and not _TOKEN_RE.fullmatch(self.fingerprint):
                raise LinkError("invalid fingerprint")

        if len(self.alpn) > _MAX_ALPN or any(not _TOKEN_RE.fullmatch(a) for a in self.alpn):
            raise LinkError("invalid alpn list")
        if self.alpn and self.security != "tls":
            raise LinkError("alpn is only supported with tls")

        if self.security == "reality":
            if not self.sni:
                raise LinkError("reality requires sni")
            if not _REALITY_KEY_RE.fullmatch(self.public_key):
                raise LinkError("reality requires a valid public key (pbk)")
            if not _SHORT_ID_RE.fullmatch(self.short_id):
                raise LinkError("reality short id (sid) must be up to 16 hex digits")
            _check_text("spider x", self.spider_x, spaces=False)
        elif self.public_key or self.short_id or self.spider_x:
            raise LinkError("pbk, sid and spx are only supported with reality")

    def _validate_transport(self) -> None:
        if self.network not in NETWORKS:
            raise LinkError("unsupported transport")

        if self.network in _PATH_NETWORKS:
            _check_text("path", self.path, spaces=False)
            if self.host:
                _check_hostname("host", self.host)
        elif self.path or self.host:
            raise LinkError(f"path and host are not supported with {self.network}")

        if self.network == "grpc":
            _check_text("service name", self.service_name, max_len=256, spaces=False)
        elif self.service_name:
            raise LinkError("service name is only supported with grpc")

        allowed_modes = {"xhttp": XHTTP_MODES, "grpc": GRPC_MODES}.get(self.network, ("",))
        if self.mode not in allowed_modes:
            raise LinkError(f"unsupported mode for {self.network}")

        if self.extra:
            if self.network != "xhttp":
                raise LinkError("extra is only supported with xhttp")
            if len(self.extra) > _MAX_EXTRA:
                raise LinkError("extra is too long")
            try:
                extra = json.loads(self.extra)
            except (ValueError, RecursionError):
                raise LinkError("extra is not valid JSON") from None
            if not isinstance(extra, dict):
                raise LinkError("extra must be a JSON object")
            for key, value in extra.items():
                if key in ("noGRPCHeader", "noSSEHeader") and isinstance(value, bool):
                    continue
                if key in (
                    "xPaddingBytes",
                    "scMaxEachPostBytes",
                    "scMinPostsIntervalMs",
                ) and re.fullmatch(r"[0-9]{1,7}(?:-[0-9]{1,7})?", str(value)):
                    continue
                raise LinkError("unsupported or sensitive XHTTP extra field")


VlessServer = Server  # public API before 0.7
SCHEMES: Final = ("vless", "trojan", "ss")
SS_KEYS: Final = {
    "2022-blake3-aes-128-gcm": 16,
    "2022-blake3-aes-256-gcm": 32,
    "2022-blake3-chacha20-poly1305": 32,
}
SS_METHODS: Final = ("aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", *SS_KEYS)


def _check_cipher(method: str, password: str) -> None:
    if method not in SS_METHODS:
        raise LinkError("unsupported Shadowsocks cipher")
    if method in SS_KEYS:
        try:
            keys = password.split(":")
            if all(
                len(base64.b64decode(key, validate=True)) == SS_KEYS[method] for key in keys
            ) and (len(keys) == 1 or "aes" in method):
                return
        except ValueError:
            pass
        raise LinkError("invalid Shadowsocks 2022 key length or encoding")


def _decode64(value: str) -> str:
    try:
        return base64.b64decode(
            value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
        ).decode()
    except ValueError:
        raise LinkError("malformed Shadowsocks encoding") from None


def _parse_ss(link: str) -> Server:
    raw, _, fragment = link[5:].partition("#")
    raw, _, query = raw.partition("?")
    if query:
        raise LinkError("Shadowsocks plugins and extensions are not supported")
    legacy = "@" not in raw
    if legacy:
        raw = _decode64(raw)
    auth, sep, host = raw.rpartition("@")
    if not sep or "@" in host or any(c in host.rstrip("/") for c in "/?#"):
        raise LinkError("invalid Shadowsocks endpoint")
    if not legacy:
        auth = unquote(auth, errors="strict") if ":" in auth else _decode64(unquote(auth))
    method, _, password = auth.partition(":")
    endpoint = urlsplit("//" + host)
    if not endpoint.hostname or not endpoint.port:
        raise LinkError("missing Shadowsocks address or port")
    return Server(
        name=unquote(fragment).strip() or host.rstrip("/"),
        address=_normalize_host(endpoint.hostname),
        port=endpoint.port,
        protocol="shadowsocks",
        password=password,
        method=method,
    )


def _first_values(query: str) -> dict[str, str]:
    params: dict[str, str] = {}
    if query.count("&") > 128:  # noqa: PLR2004 - URI parameter limit
        raise LinkError("too many link parameters")
    for key, value in parse_qsl(query, keep_blank_values=True):
        if key in params and params[key] != value.strip():
            raise LinkError("conflicting link parameters")
        params.setdefault(key, value.strip())
    return params


def parse_link(link: str) -> VlessServer:
    """Parse a VLESS, Trojan or Shadowsocks link into a validated server.

    Parameters that do not apply to the selected transport are ignored, as other
    clients do. Features that would silently change security (for example
    ``allowInsecure``) are rejected instead.
    """
    link = link.strip()
    _check_text("link", link, max_len=65535)
    try:
        if link[:5].lower() == "ss://":
            return _parse_ss(link)
        parts = urlsplit(link)

        port = parts.port
    except LinkError:
        raise
    except ValueError:
        raise LinkError("malformed link") from None

    if parts.scheme not in ("vless", "trojan"):
        raise LinkError("not a vless:// link, trojan:// link or ss:// link")
    if not parts.username:
        raise LinkError("missing user id")
    if parts.password is not None:
        raise LinkError("unexpected password in link")
    if not parts.hostname:
        raise LinkError("missing server address")
    if port is None:
        raise LinkError("missing port")

    user_id = unquote(parts.username)
    if parts.scheme == "vless":
        with contextlib.suppress(ValueError):
            user_id = str(uuidlib.UUID(user_id))

    params = _first_values(parts.query)
    network = params.get("type", "").lower() or "tcp"
    network = _NETWORK_ALIASES.get(network, network)
    security = params.get("security", "").lower() or ("tls" if parts.scheme == "trojan" else "none")

    if params.get("allowInsecure", "").lower() in _TRUE_VALUES or (
        params.get("insecure", "").lower() in _TRUE_VALUES
    ):
        raise LinkError("insecure TLS (allowInsecure) is not supported")
    if network == "tcp" and params.get("headerType", "none").lower() not in ("", "none"):
        raise LinkError("tcp header obfuscation (headerType) is not supported")

    address = _normalize_host(parts.hostname)
    fields: dict[str, object] = {
        "name": unquote(parts.fragment).strip() or f"{address}:{port}",
        "address": address,
        "port": port,
        "protocol": parts.scheme,
        "uuid" if parts.scheme == "vless" else "password": user_id,
        "encryption": params.get("encryption", "") or "none",
        "flow": params.get("flow", "") if network == "tcp" else "",
        "network": network,
        "security": security,
    }

    if security in ("tls", "reality"):
        sni = params.get("sni", "") or params.get("peer", "")
        fields["sni"] = _normalize_host(sni) if sni else ""
        fields["fingerprint"] = params.get("fp", "") or ("chrome" if security == "reality" else "")
    if security == "tls":
        fields["alpn"] = tuple(a.strip() for a in params.get("alpn", "").split(",") if a.strip())
    if security == "reality":
        fields["public_key"] = params.get("pbk", "")
        fields["short_id"] = params.get("sid", "").lower()
        fields["spider_x"] = params.get("spx", "")

    if network in _PATH_NETWORKS:
        fields["path"] = params.get("path", "")
        host = params.get("host", "")
        fields["host"] = _normalize_host(host) if host else ""
    if network == "grpc":
        fields["service_name"] = params.get("serviceName", "")
    if network in ("xhttp", "grpc"):
        fields["mode"] = params.get("mode", "").lower()
    if network == "xhttp" and params.get("extra"):
        try:
            if len(params["extra"]) > _MAX_EXTRA:
                raise LinkError("extra is too long")
            extra = json.loads(params["extra"])
        except (ValueError, RecursionError):
            raise LinkError("extra is not valid JSON") from None
        fields["extra"] = json.dumps(extra, separators=(",", ":"), sort_keys=True)

    return VlessServer(**fields)  # type: ignore[arg-type]


def format_link(server: VlessServer) -> str:
    """Format *server* as a share link; ``parse_link`` restores it exactly."""
    if server.protocol == "shadowsocks":
        auth = f"{server.method}:{quote(server.password, safe='')}"
        if server.method not in SS_KEYS:
            auth = (
                base64.urlsafe_b64encode(f"{server.method}:{server.password}".encode())
                .decode()
                .rstrip("=")
            )
        return f"ss://{auth}@{server.endpoint}#{quote(server.name)}"
    params: list[tuple[str, str]] = [
        ("encryption", server.encryption),
        ("type", server.network),
        ("security", server.security),
    ]
    optional = [
        ("flow", server.flow),
        ("sni", server.sni),
        ("fp", server.fingerprint),
        ("alpn", ",".join(server.alpn)),
        ("pbk", server.public_key),
        ("sid", server.short_id),
        ("spx", server.spider_x),
        ("path", server.path),
        ("host", server.host),
        ("serviceName", server.service_name),
        ("mode", server.mode),
        ("extra", server.extra),
    ]
    params.extend((key, value) for key, value in optional if value)
    if server.protocol == "trojan":
        params = params[1:]
    query = urlencode(params, quote_via=quote)
    auth = quote(server.credential, safe="")
    return f"{server.protocol}://{auth}@{server.endpoint}?{query}#{quote(server.name)}"
