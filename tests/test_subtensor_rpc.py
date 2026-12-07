"""Tests for Subtensor WebSocket JSON-RPC client and local Telemetry HTTP API."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
import threading
import urllib.request

import pytest

from veribench.server import create_server
from veribench.subtensor_rpc import probe_subtensor_rpc


def _start_local_mock_ws_subtensor() -> tuple[socket.socket, int, threading.Thread]:
    """Spin up a minimal RFC 6455 JSON-RPC server on localhost for deterministic offline tests."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def _serve() -> None:
        conn, _ = srv.accept()
        try:
            req = b""
            while b"\r\n\r\n" not in req:
                req += conn.recv(4096)
            ws_key = ""
            for line in req.decode().splitlines():
                if line.lower().startswith("sec-websocket-key:"):
                    ws_key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(
                hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            ).decode()
            conn.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode()
            )
            replies = {
                "system_chain": "Bittensor",
                "system_health": {"isSyncing": False, "peers": 21, "shouldHavePeers": True},
                "chain_getHeader": {"number": hex(8_589_139), "parentHash": "0x" + "ab" * 32},
                "state_getRuntimeVersion": {"specName": "node-subtensor", "specVersion": 498},
            }
            for _ in range(4):
                hdr = conn.recv(2)
                ln = hdr[1] & 0x7F
                if ln == 126:
                    ln = struct.unpack("!H", conn.recv(2))[0]
                mask = conn.recv(4)
                body = bytes(b ^ mask[i % 4] for i, b in enumerate(conn.recv(ln)))
                msg = json.loads(body.decode())
                resp = json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": replies[msg["method"]]}).encode()
                frame = bytearray([0x81])
                if len(resp) < 126:
                    frame.append(len(resp))
                else:
                    frame.extend([126, (len(resp) >> 8) & 255, len(resp) & 255])
                frame.extend(resp)
                conn.sendall(bytes(frame))
        finally:
            conn.close()
            srv.close()

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return srv, port, t


def test_subtensor_rpc_websocket_handshake_and_parsing() -> None:
    _srv, port, thread = _start_local_mock_ws_subtensor()
    res = probe_subtensor_rpc(f"ws://127.0.0.1:{port}/", timeout_sec=3.0)
    thread.join(timeout=2.0)

    assert res.reachable is True
    assert res.chain == "Bittensor"
    assert res.spec_name == "node-subtensor"
    assert res.spec_version == 498
    assert res.block_number == 8_589_139
    assert res.peers == 21
    assert res.is_syncing is False


def test_subtensor_rpc_rejects_invalid_scheme() -> None:
    with pytest.raises(ValueError):
        probe_subtensor_rpc("http://test.finney.opentensor.ai")


def test_telemetry_http_server_endpoints() -> None:
    os.environ["VERIBENCH_QUIET_HTTP"] = "1"
    srv = create_server(host="127.0.0.1", port=0, static_dir=None)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        with urllib.request.urlopen(f"{base}/api/health", timeout=3.0) as r:
            health = json.loads(r.read().decode())
        assert health["status"] == "ok"
        assert health["jurisdiction"] == "Singapore"
        assert health["github"] == "Qidianyan"

        with urllib.request.urlopen(f"{base}/api/arena/state", timeout=5.0) as r:
            state = json.loads(r.read().decode())
        assert state["crv4_enabled"]["kpis"]["honest_emission_share_pct"] >= 95.0

        req_cr = urllib.request.Request(
            f"{base}/api/crv4/verify",
            data=json.dumps({"commit_epoch": 10, "reveal_delay": 2, "weights": [0.5, 0.3, 0.2, 0.0]}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_cr, timeout=3.0) as r:
            cr_res = json.loads(r.read().decode())
        assert cr_res["ok"] is True
        assert cr_res["proofs"]["premature_decrypt_rejected"] is True
        assert cr_res["proofs"]["tampered_hash_rejected"] is True
        assert cr_res["proofs"]["valid_reveal_verified"] is True

        req_run = urllib.request.Request(
            f"{base}/api/arena/run",
            data=json.dumps({"epochs": 12, "reveal_delay_epochs": 2, "commit_reveal_enabled": True}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_run, timeout=5.0) as r:
            run_res = json.loads(r.read().decode())
        assert run_res["crv4_enabled"]["config"]["epochs"] == 12
        assert run_res["crv4_enabled"]["kpis"]["honest_emission_share_pct"] >= 95.0
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2.0)
