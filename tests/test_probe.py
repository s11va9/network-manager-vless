# SPDX-License-Identifier: GPL-2.0-or-later
"""``nm-vless test``: fetching URLs through a server without the TUN device."""

from __future__ import annotations

import base64
import http.server
import io
import json
import os
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
from collections.abc import Iterator
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from typing import Any, NoReturn
from urllib.request import HTTPSHandler
from urllib.response import addinfourl

import pytest

from nm_vless import probe
from nm_vless.link import VlessServer

from .conftest import TEST_UUID


def test_probe_closes_http_error_response(monkeypatch: pytest.MonkeyPatch) -> None:
    body = io.BytesIO(b"proxy upstream unavailable")
    response = urllib.error.HTTPError("http://example.test", 503, "Unavailable", Message(), body)

    def unavailable(*_args: object, **_kwargs: object) -> NoReturn:
        raise response

    monkeypatch.setattr(
        "nm_vless.probe.urllib.request.build_opener",
        lambda *_args: SimpleNamespace(open=unavailable),
    )
    result, content = probe._fetch("127.0.0.1:18080", "http://example.test", 1)
    assert not result.ok
    assert result.detail == "HTTP 503"
    assert content == b""
    assert body.closed


def test_probe_config_replaces_the_tun_inbound(xhttp_server: VlessServer) -> None:
    config = probe.build_probe_config(
        xhttp_server, connect_address="192.0.2.1", port=18080, proxy_password="fixture"
    )
    assert config["inbounds"] == [
        {
            "tag": "probe-in",
            "listen": "127.0.0.1",
            "port": 18080,
            "protocol": "http",
            "settings": {"users": [{"user": "probe", "pass": "fixture"}]},
        }
    ]
    outbound = config["outbounds"][0]
    assert outbound["settings"]["address"] == "192.0.2.1"
    assert config["log"]["loglevel"] == "info"


def _xray() -> Path | None:
    found = os.environ.get("NM_VLESS_TEST_XRAY") or shutil.which("xray")
    return Path(found) if found else None


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
        return port


class _Ok(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(500 if "Proxy-Authorization" in self.headers else 204)
        self.end_headers()

    def log_message(self, *_args: object) -> None:
        pass


@pytest.fixture
def web_server() -> Iterator[str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Ok)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/"
    server.shutdown()
    server.server_close()


@pytest.fixture(params=["vless", "aes-128-gcm", "2022-blake3-aes-128-gcm", "trojan"])
def local_server(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[VlessServer]:
    binary = _xray()
    if binary is None:
        pytest.skip("set NM_VLESS_TEST_XRAY to run xray")
    port = _free_port()
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "settings": {"clients": [{"id": TEST_UUID}], "decryption": "none"},
            }
        ],
        # Recent xray versions refuse private destinations unless allowed explicitly.
        "outbounds": [
            {
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]},
            }
        ],
    }
    endpoint = VlessServer(name="Local", address="127.0.0.1", port=port, uuid=TEST_UUID)
    inbound: dict[str, Any] = config["inbounds"][0]  # type: ignore[index]
    if request.param == "trojan":
        if not shutil.which("openssl"):
            pytest.skip("openssl needed for a local TLS listener")
        cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost",
                "-keyout",
                str(key),
                "-out",
                str(cert),
            ],
            capture_output=True,
            check=True,
        )
        inbound.update(
            protocol="trojan",
            settings={"clients": [{"password": "fixture-password"}]},
            streamSettings={
                "security": "tls",
                "tlsSettings": {
                    "certificates": [{"certificateFile": str(cert), "keyFile": str(key)}]
                },
            },
        )
        endpoint = VlessServer(
            name="Local",
            address="127.0.0.1",
            port=port,
            protocol="trojan",
            password="fixture-password",
            security="tls",
            sni="localhost",
        )
        original = probe.build_probe_config

        def with_test_ca(*args: Any, **kwargs: Any) -> dict[str, Any]:
            cfg: dict[str, Any] = original(*args, **kwargs)
            tls = cfg["outbounds"][0]["streamSettings"]["tlsSettings"]
            tls["certificates"] = [{"usage": "verify", "certificateFile": str(cert)}]
            return cfg
    elif request.param != "vless":
        method = request.param
        password = base64.b64encode(bytes(range(16))).decode()
        inbound.update(
            protocol="shadowsocks",
            settings={"method": method, "password": password, "network": "tcp,udp"},
        )
        endpoint = VlessServer(
            name="Local",
            address="127.0.0.1",
            port=port,
            protocol="shadowsocks",
            password=password,
            method=method,
        )
    proc = subprocess.Popen(
        [str(binary), "run", "-config", "stdin:"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    assert proc.stdin is not None
    proc.stdin.write(json.dumps(config))
    proc.stdin.close()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        with socket.socket() as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                break
        time.sleep(0.1)
    try:
        if request.param == "trojan":
            with pytest.MonkeyPatch.context() as monkeypatch:
                monkeypatch.setattr(probe, "build_probe_config", with_test_ca)
                yield endpoint
        else:
            yield endpoint
    finally:
        proc.terminate()
        proc.wait(5)


def test_probe_fetches_through_the_server(local_server: VlessServer, web_server: str) -> None:
    xray_path = _xray()
    assert xray_path is not None
    unreachable = f"https://127.0.0.1:{_free_port()}/"
    report = probe.run_probe(
        local_server, [web_server, unreachable], xray_path=xray_path, timeout=5, trace=False
    )
    ok, failed = report.results
    assert (ok.url, ok.ok, ok.detail) == (web_server, True, "HTTP 204")
    # The server cannot reach the destination: like in a browser, the TLS handshake
    # is cut off (net::ERR_CONNECTION_CLOSED).
    assert failed.url == unreachable
    assert not failed.ok
    assert "EOF" in failed.detail or "timed out" in failed.detail


def test_probe_reports_an_unreachable_server(web_server: str) -> None:
    xray_path = _xray()
    if xray_path is None:
        pytest.skip("set NM_VLESS_TEST_XRAY to run xray")
    server = VlessServer(name="Down", address="127.0.0.1", port=_free_port(), uuid=TEST_UUID)
    report = probe.run_probe(server, [web_server], xray_path=xray_path, timeout=5, trace=False)
    assert not report.results[0].ok
    # The client's own error (it cannot connect to the server) is shown.
    assert any("connection refused" in line for line in report.xray_messages)


def test_probe_refuses_unauthenticated_local_users(web_server: str) -> None:
    binary = _xray()
    if binary is None:
        pytest.skip("set NM_VLESS_TEST_XRAY to run xray")
    port = _free_port()
    server = VlessServer(name="Test", address="127.0.0.1", port=_free_port(), uuid=TEST_UUID)
    config = probe.build_probe_config(
        server, connect_address="127.0.0.1", port=port, proxy_password="fixture"
    )
    process = probe._Xray(binary, config)
    try:
        process.wait_ready()
        proxy = f"127.0.0.1:{port}"
        for password in ("", "wrong"):
            result, _ = probe._fetch(proxy, web_server, 3, proxy_password=password)
            assert not result.ok
            assert result.detail == "HTTP 407"
    finally:
        process.stop()


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_probe_stops_on_redirect(code: int, monkeypatch: pytest.MonkeyPatch) -> None:

    seen = []

    def redirect(_self: Any, req: Any) -> Any:
        seen.append((req.host, req.full_url))
        headers = Message()
        headers["Location"] = "https://second.invalid/"
        response: Any = addinfourl(io.BytesIO(b""), headers, req.full_url, code)
        response.msg = "Redirect"
        return response

    monkeypatch.setattr(HTTPSHandler, "https_open", redirect)
    url = "https://first.invalid/"
    result, _ = probe._fetch("127.0.0.1:8080", url, 1)
    assert result.detail == f"HTTP {code}"
    assert seen == [("127.0.0.1:8080", url)]
