# SPDX-License-Identifier: GPL-2.0-or-later
"""Fetching, decoding and storing subscriptions.

A subscription is an HTTPS URL returning share links, one per line, either as
plain text or base64-encoded. Common provider headers (``profile-title``,
``subscription-userinfo``) and ``#key: value`` lines in the body are understood.

Subscription URLs contain access tokens: they are stored with mode 0600 and
never included in error messages.
"""

from __future__ import annotations

import base64
import binascii
import fcntl
import io
import json
import os
import re
import secrets
import ssl
import tempfile
import time
import urllib.error
import urllib.request
from collections import Counter
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from http.client import HTTPException
from pathlib import Path
from typing import Any, Final
from urllib.parse import urljoin, urlsplit

from nm_vless import __version__
from nm_vless.link import SCHEMES, LinkError, VlessServer, parse_link

__all__ = [
    "DEFAULT_USER_AGENT",
    "FetchResult",
    "ParsedSubscription",
    "Subscription",
    "SubscriptionError",
    "SubscriptionStore",
    "TrafficInfo",
    "decode_payload",
    "fetch",
    "parse_subscription",
    "safe_update_error",
    "validate_url",
]

DEFAULT_USER_AGENT: Final = f"nm-vless/{__version__}"
#: Hours between automatic updates when the provider does not send profile-update-interval.
DEFAULT_UPDATE_HOURS: Final = 6
_MIN_UPDATE_HOURS: Final = 1
_MAX_UPDATE_HOURS: Final = 7 * 24
MAX_BODY_BYTES: Final = 4 * 1024 * 1024
_MAX_TITLE: Final = 128
_MAX_URL: Final = 8192
_MAX_LINES: Final = 4096
_MAX_LINE_LENGTH: Final = 65537
_MAX_SERVERS: Final = 1024
_HTTP_OK: Final = 200
_STORE_VERSION: Final = 1


class SubscriptionError(RuntimeError):
    """A subscription cannot be fetched, decoded or stored."""


# Older versions persisted exception text in last_error. Only known fixed
# messages can be rendered or logged, including when reading an old file.
_UPDATE_ERRORS: Final = frozenset(
    {
        "HTTPS download failed, check URL, certificate and network",
        "TLS certificate verification failed",
        "invalid HTTPS subscription URL",
        "invalid User-Agent",
        "subscription timed out",
        "truncated subscription",
        "incomplete subscription response",
        "too many redirects",
        "subscription exceeds 4 MiB",
        "subscription line limit exceeded",
        "too many servers",
        "subscription is not UTF-8 text",
        "unrecognized subscription format",
        "incomplete subscription, profiles left unchanged",
        "incomplete import, retry update",
        "subscription contains no supported servers; nothing was changed",
        "user-managed secret, automatic changes require manual review",
        "TLS/REALITY change requires manual review",
        "Unencrypted VLESS requires explicit local approval",
        "NetworkManager could not retrieve the VPN secret",
        "NetworkManager denied permission",
        "NetworkManager operation failed",
        "cannot connect to NetworkManager",
        "invalid connection profile",
    }
)


def safe_update_error(message: str) -> str:
    if message in _UPDATE_ERRORS or re.fullmatch(
        r"subscription returned HTTP [1-5][0-9]{2}", message
    ):
        return message
    return "subscription update failed, check the provider and NetworkManager"


def validate_url(url: str) -> str:
    """Return *url* stripped, or raise if it is not an ``https://`` URL."""
    url = url.strip()
    try:
        parts = urlsplit(url)
        if (
            parts.port == 0
            or parts.username is not None
            or len(url) > _MAX_URL
            or not url.isascii()
            or not url.isprintable()
            or " " in url
        ):
            raise ValueError
    except ValueError:
        raise SubscriptionError("invalid HTTPS subscription URL") from None
    if parts.scheme != "https" or not parts.hostname:
        raise SubscriptionError("subscription URL must start with https://")
    return url


@dataclass(frozen=True, slots=True, repr=False)
class FetchResult:
    body: bytes
    headers: Mapping[str, str]


class _ManualRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def fetch(url: str, *, user_agent: str = DEFAULT_USER_AGENT, timeout: float = 30.0) -> FetchResult:
    """Verify every hop and bound response sizes, including redirects."""
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), _ManualRedirect()
    )
    if not user_agent.isascii() or not user_agent.isprintable():
        raise SubscriptionError("invalid User-Agent")
    headers = {"User-Agent": user_agent, "Accept": "*/*", "Accept-Encoding": "identity"}
    deadline = time.monotonic() + timeout
    try:
        for _ in range(6):
            url = validate_url(url)
            request = urllib.request.Request(url, headers=headers)  # noqa: S310
            try:
                response = opener.open(request, timeout=max(0.1, deadline - time.monotonic()))
            except urllib.error.HTTPError as exc:
                with exc:
                    if exc.code in (301, 302, 303, 307, 308) and exc.headers.get("Location"):
                        url = urljoin(url, exc.headers["Location"])
                        continue
                    raise SubscriptionError(f"subscription returned HTTP {exc.code}") from None
            with response:
                if response.status != _HTTP_OK:
                    raise SubscriptionError("incomplete subscription response")
                body = bytearray()
                while True:
                    if time.monotonic() >= deadline:
                        raise SubscriptionError("subscription timed out")
                    chunk = response.read1(65536)
                    if not chunk:
                        break
                    body.extend(chunk)
                    if len(body) > MAX_BODY_BYTES:
                        raise SubscriptionError("subscription exceeds 4 MiB")
                if response.length:
                    raise SubscriptionError("truncated subscription")
                return FetchResult(bytes(body), {k.lower(): v for k, v in response.headers.items()})
    except (HTTPException, OSError, ValueError) as exc:
        reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
        if isinstance(reason, ssl.SSLCertVerificationError):
            raise SubscriptionError("TLS certificate verification failed") from None
        if isinstance(reason, TimeoutError):
            raise SubscriptionError("subscription timed out") from None
        raise SubscriptionError(
            "HTTPS download failed, check URL, certificate and network"
        ) from None
    raise SubscriptionError("too many redirects")


def decode_payload(body: bytes) -> str:
    """Return the subscription text, decoding base64 (standard or URL-safe) if needed."""
    try:
        text = body.decode("utf-8-sig").strip()
    except UnicodeDecodeError:
        raise SubscriptionError("subscription is not UTF-8 text") from None
    if "://" in text:
        return text
    compact = "".join(text.split())
    padded = compact + "=" * (-len(compact) % 4)
    for altchars in (None, b"-_"):
        try:
            return base64.b64decode(padded, altchars=altchars, validate=True).decode("utf-8")
        except (binascii.Error, ValueError):
            continue
    raise SubscriptionError("unrecognized subscription format")


def _clean_text(value: str) -> str:
    value = "".join(ch for ch in value if ch.isprintable()).strip()
    return value[:_MAX_TITLE]


def _decode_title(value: str) -> str:
    value = value.strip()
    if value.lower().startswith("base64:"):
        encoded = "".join(value[7:].split())
        encoded += "=" * (-len(encoded) % 4)
        try:
            value = base64.b64decode(
                encoded, altchars=b"-_" if "-" in encoded or "_" in encoded else None
            ).decode("utf-8")
        except (binascii.Error, ValueError):
            return ""
    return _clean_text(value)


@dataclass(frozen=True, slots=True)
class TrafficInfo:
    """Values of the ``subscription-userinfo`` header (bytes, Unix time)."""

    upload: int | None = None
    download: int | None = None
    total: int | None = None
    expire: int | None = None

    @classmethod
    def parse(cls, header: str) -> TrafficInfo:
        values: dict[str, int] = {}
        for item in header.split(";"):
            key, _, value = item.partition("=")
            key = key.strip().lower()
            if key in ("upload", "download", "total", "expire"):
                try:
                    number = int(value.strip())
                    if 0 <= number <= (253402300799 if key == "expire" else 2**63 - 1):
                        values[key] = number
                except ValueError:
                    continue
        return cls(**values)


@dataclass(frozen=True, slots=True, repr=False)
class ParsedSubscription:
    title: str
    servers: list[VlessServer]
    errors: list[str]
    unsupported: Counter[str]
    traffic: TrafficInfo
    #: Hours between updates requested by the provider, if any.
    update_interval_hours: int | None = None


def _parse_interval(value: str) -> int | None:
    """Parse ``profile-update-interval`` (hours), clamped to 1 hour - 1 week."""
    try:
        hours = int(float(value.strip()))
    except (ValueError, OverflowError):
        return None
    return min(max(hours, _MIN_UPDATE_HOURS), _MAX_UPDATE_HOURS)


def parse_subscription(body: bytes, headers: Mapping[str, str] | None = None) -> ParsedSubscription:
    """Parse a subscription body; invalid lines are reported, not fatal."""
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    meta: dict[str, str] = {}
    servers: list[VlessServer] = []
    errors: list[str] = []
    unsupported: Counter[str] = Counter()

    if len(body) > MAX_BODY_BYTES:
        raise SubscriptionError("subscription exceeds 4 MiB")
    for number, raw in enumerate(io.StringIO(decode_payload(body), newline=None), start=1):
        if number > _MAX_LINES or len(raw) > _MAX_LINE_LENGTH:
            raise SubscriptionError("subscription line limit exceeded")
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            key, sep, value = line[1:].partition(":")
            if sep:
                meta.setdefault(key.strip().lower(), value.strip())
            continue
        scheme, sep, _rest = line.partition("://")
        if not sep:
            errors.append(f"line {number}: not a link")
            continue
        if scheme.lower() not in SCHEMES:
            if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9+.-]{0,15}", scheme):
                errors.append(f"line {number}: invalid scheme")
                continue
            unsupported[
                scheme.lower()
                if scheme.lower() in ("vmess", "hysteria2", "hy2", "tuic", "socks", "http", "https")
                else "other"
            ] += 1
            continue
        try:
            if len(servers) >= _MAX_SERVERS:
                raise SubscriptionError("too many servers")
            servers.append(parse_link(line))
        except LinkError:
            errors.append(f"line {number}: invalid {scheme.lower()} link")

    title = _decode_title(headers.get("profile-title") or meta.get("profile-title", ""))
    traffic = TrafficInfo.parse(
        headers.get("subscription-userinfo") or meta.get("subscription-userinfo", "")
    )
    interval = _parse_interval(
        headers.get("profile-update-interval") or meta.get("profile-update-interval", "")
    )
    return ParsedSubscription(title, servers, errors, unsupported, traffic, interval)


@dataclass(slots=True, repr=False)
class Subscription:
    """A stored subscription."""

    id: str
    url: str = field(repr=False)
    name: str
    user_agent: str = ""
    last_update: str = ""
    last_error: str = ""
    traffic: dict[str, int | None] = field(default_factory=dict)
    update_interval_hours: int = DEFAULT_UPDATE_HOURS
    last_attempt: str = ""
    revision: int = 0
    pending_removal: list[str] = field(default_factory=list)

    @property
    def display_error(self) -> str:
        return safe_update_error(self.last_error) if self.last_error else ""

    @staticmethod
    def new_id() -> str:
        return secrets.token_hex(16)

    def mark_attempted(self, now: datetime | None = None) -> None:
        self.revision += 1
        self.last_attempt = (now or datetime.now(UTC)).isoformat(timespec="seconds")

    def mark_updated(self, parsed: ParsedSubscription, now: datetime | None = None) -> None:
        now = now or datetime.now(UTC)
        self.last_update = now.isoformat(timespec="seconds")
        self.last_attempt = self.last_update
        self.last_error = ""
        self.traffic = asdict(parsed.traffic)
        if parsed.update_interval_hours is not None:
            self.update_interval_hours = parsed.update_interval_hours

    def is_due(self, now: datetime | None = None) -> bool:
        """True if the update interval has passed since the last attempt.

        Failed attempts count too, so an unreachable provider is retried at the
        normal interval instead of on every timer run.
        """
        last = self.last_attempt or self.last_update
        if not last:
            return True
        try:
            previous = datetime.fromisoformat(last)
        except ValueError:
            return True
        if previous.tzinfo is None:
            previous = previous.replace(tzinfo=UTC)
        return (now or datetime.now(UTC)) - previous >= timedelta(hours=self.update_interval_hours)


def _valid_entry(sub: Subscription) -> bool:
    # Do not let a corrupted state file reset ownership or pending removals.
    return (
        all(
            isinstance(s, str)
            for s in (
                sub.id,
                sub.name,
                sub.url,
                sub.user_agent,
                sub.last_error,
                sub.last_attempt,
                sub.last_update,
            )
        )
        and bool(sub.id and sub.url)
        and type(sub.revision) is int
        and sub.revision >= 0
        and type(sub.update_interval_hours) is int
        and _MIN_UPDATE_HOURS <= sub.update_interval_hours <= _MAX_UPDATE_HOURS
        and isinstance(sub.pending_removal, list)
        and all(isinstance(uid, str) for uid in sub.pending_removal)
        and isinstance(sub.traffic, dict)
        and (sub.traffic.get("expire") or 0) <= 253402300799  # noqa: PLR2004
        and all(n is None or (type(n) is int and 0 <= n < 2**63) for n in sub.traffic.values())
    )


def _default_store_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "nm-vless" / "subscriptions.json"


class SubscriptionStore:
    """JSON file with the user's subscriptions, readable only by its owner."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or _default_store_path()

    @contextmanager
    def locked(self) -> Iterator[None]:
        """Keep one lock inode across atomic replaces, from load to final save."""
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with self.path.with_suffix(".lock").open("a") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise SubscriptionError(
                    "another subscription operation is running, retry later"
                ) from None
            yield

    def load(self) -> list[Subscription]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return []
        except (OSError, ValueError, RecursionError):
            raise SubscriptionError("cannot read subscription file") from None
        if not isinstance(raw, dict) or raw.get("version") != _STORE_VERSION:
            raise SubscriptionError("subscriptions: unsupported file format")
        try:
            entries = raw["subscriptions"]
            if not isinstance(entries, list):
                raise TypeError
            subs = [Subscription(**item) for item in entries]
            if any(not _valid_entry(sub) for sub in subs) or len({s.id for s in subs}) != len(subs):
                raise TypeError
        except (KeyError, TypeError):
            raise SubscriptionError("invalid or duplicate subscription entry") from None
        return subs

    def save(self, subscriptions: list[Subscription]) -> None:
        payload: dict[str, Any] = {
            "version": _STORE_VERSION,
            "subscriptions": [asdict(s) for s in subscriptions],
        }
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".subscriptions-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:  # mkstemp uses mode 0600
                json.dump(payload, handle, indent=2, ensure_ascii=False)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            Path(tmp).replace(self.path)
            directory = os.open(self.path.parent, os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def get(self, subscriptions: list[Subscription], sub_id: str) -> Subscription:
        matches = [sub for sub in subscriptions if sub_id == sub.id]
        if not matches:
            matches = [sub for sub in subscriptions if sub_id == sub.name]
        if len(matches) > 1:
            raise SubscriptionError("ambiguous subscription, use the unique ID")
        if matches:
            return matches[0]
        raise SubscriptionError("no matching subscription")
