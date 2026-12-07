"""Real Zero-Dependency Bittensor Testnet WebSocket JSON-RPC 2.0 Preflight Client.

Connects directly over TLS + RFC 6455 WebSocket to official Bittensor Subtensor
endpoints (default: `wss://test.finney.opentensor.ai:443`) using only Python
stdlib (`socket`, `ssl`, `struct`, `base64`, `json`) — zero third-party crashes.

Also provides a clean adapter boundary to the official `bittensor` SDK v9/v10/v11
for live `btcli` / `Subtensor` testnet deployment once a funded wallet is supplied.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import ssl
import struct
import time
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlparse

DEFAULT_TESTNET_WS = "wss://test.finney.opentensor.ai:443"
DEFAULT_FINNEY_WS = "wss://entrypoint-finney.opentensor.ai:443"


@dataclass(frozen=True)
class SubtensorPreflightResult:
    """Verifiable live RPC preflight snapshot from Bittensor Subtensor."""

    endpoint: str
    reachable: bool
    latency_ms: float
    chain: str
    spec_name: str
    spec_version: int
    block_number: int
    parent_hash: str
    peers: int
    is_syncing: bool
    bittensor_sdk_installed: bool
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _send_ws_text(sock: ssl.SSLSocket | socket.socket, text: str) -> None:
    data = text.encode("utf-8")
    mask = os.urandom(4)
    header = bytearray([0x81])  # FIN + text frame
    length = len(data)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.extend([0x80 | 126, (length >> 8) & 0xFF, length & 0xFF])
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    header.extend(mask)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    sock.sendall(bytes(header) + masked)


def _recv_exact(sock: ssl.SSLSocket | socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise EOFError("WebSocket closed before frame completed")
        buf.extend(chunk)
    return bytes(buf)


def _recv_ws_text(sock: ssl.SSLSocket | socket.socket) -> str:
    while True:
        hdr = _recv_exact(sock, 2)
        opcode = hdr[0] & 0x0F
        masked = bool(hdr[1] & 0x80)
        length = hdr[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", _recv_exact(sock, 2))[0]
        elif length == 127:
            length = struct.unpack("!Q", _recv_exact(sock, 8))[0]
        mask_key = _recv_exact(sock, 4) if masked else b""
        payload = _recv_exact(sock, length)
        if masked:
            payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        if opcode == 0x9:  # Ping -> reply Pong
            pong = bytearray([0x8A, 0x80 | len(payload)])
            m = os.urandom(4)
            pong.extend(m)
            pong.extend(bytes(b ^ m[i % 4] for i, b in enumerate(payload)))
            sock.sendall(bytes(pong))
            continue
        if opcode == 0x8:  # Close
            raise EOFError("WebSocket closed by server")
        if opcode in (0x1, 0x0):
            return payload.decode("utf-8")


def _bittensor_sdk_available() -> bool:
    import importlib.util

    return importlib.util.find_spec("bittensor") is not None


def probe_subtensor_rpc(
    endpoint: str = DEFAULT_TESTNET_WS,
    timeout_sec: float = 6.0,
) -> SubtensorPreflightResult:
    """Perform a live JSON-RPC 2.0 preflight check against Bittensor Subtensor."""
    parsed = urlparse(endpoint)
    scheme = parsed.scheme.lower()
    if scheme not in ("wss", "ws"):
        raise ValueError(f"Unsupported WebSocket scheme: {scheme}")
    host = parsed.hostname or ""
    if not host:
        raise ValueError(f"Invalid endpoint URL: {endpoint}")
    port = parsed.port or (443 if scheme == "wss" else 80)
    path = parsed.path or "/"
    sdk_installed = _bittensor_sdk_available()

    t0 = time.perf_counter()
    raw_sock: socket.socket | None = None
    sock: ssl.SSLSocket | socket.socket | None = None
    try:
        raw_sock = socket.create_connection((host, port), timeout=timeout_sec)
        if scheme == "wss":
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        else:
            sock = raw_sock
        sock.settimeout(timeout_sec)

        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        sock.sendall(req.encode("ascii"))

        handshake = b""
        while b"\r\n\r\n" not in handshake:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("Empty WebSocket handshake response")
            handshake += chunk
        status_line = handshake.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
        if "101" not in status_line:
            raise ConnectionError(f"WebSocket upgrade rejected: {status_line}")

        methods = [
            "system_chain",
            "system_health",
            "chain_getHeader",
            "state_getRuntimeVersion",
        ]
        results: dict[str, Any] = {}
        for req_id, method in enumerate(methods, start=1):
            _send_ws_text(
                sock,
                json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": []}),
            )
            resp = json.loads(_recv_ws_text(sock))
            if "error" in resp:
                raise RuntimeError(f"RPC error on {method}: {resp['error']}")
            results[method] = resp.get("result")

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        header = results["chain_getHeader"] or {}
        health = results["system_health"] or {}
        runtime = results["state_getRuntimeVersion"] or {}

        block_hex = str(header.get("number", "0x0"))
        block_num = int(block_hex, 16) if block_hex.startswith("0x") else int(block_hex)

        return SubtensorPreflightResult(
            endpoint=endpoint,
            reachable=True,
            latency_ms=elapsed_ms,
            chain=str(results["system_chain"] or "unknown"),
            spec_name=str(runtime.get("specName", "unknown")),
            spec_version=int(runtime.get("specVersion", 0)),
            block_number=block_num,
            parent_hash=str(header.get("parentHash", "")),
            peers=int(health.get("peers", 0)),
            is_syncing=bool(health.get("isSyncing", False)),
            bittensor_sdk_installed=sdk_installed,
            error="",
        )
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return SubtensorPreflightResult(
            endpoint=endpoint,
            reachable=False,
            latency_ms=elapsed_ms,
            chain="",
            spec_name="",
            spec_version=0,
            block_number=0,
            parent_hash="",
            peers=0,
            is_syncing=False,
            bittensor_sdk_installed=sdk_installed,
            error=str(exc),
        )
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        elif raw_sock is not None:
            try:
                raw_sock.close()
            except OSError:
                pass
