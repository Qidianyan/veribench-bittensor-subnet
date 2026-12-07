"""Zero-Dependency Telemetry & Interactive Arena HTTP Server for VeriBench Subnet.

Serves:
- `GET/HEAD /healthz`             Production Render / Docker healthcheck endpoint
- `GET/HEAD /api/health`          Server readiness & protocol metadata
- `GET  /api/arena/state`         Full 24-epoch Yuma Consensus + CRv4 ablation snapshot
- `POST /api/arena/run`           Interactive re-simulation with custom parameters
- `POST /api/crv4/verify`         Live CRv4 Drand Timelock commit/tamper/reveal verifier
- `GET  /api/testnet/preflight`   Live Bittensor Testnet (`wss://test.finney.opentensor.ai:443`) probe
- Static bundle from `frontend/dist/` when present
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import threading
import time
from dataclasses import replace
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .arena import ArenaConfig, run_ablation_suite, run_arena
from .commit_reveal import (
    CommitRevealEngine,
    CommitVerificationError,
    DrandQuicknetBeacon,
)
from .subtensor_rpc import DEFAULT_TESTNET_WS, probe_subtensor_rpc


def _discover_default_static_dir() -> Path | None:
    env_dir = os.environ.get("VERIBENCH_STATIC_DIR", "").strip()
    if env_dir:
        candidate = Path(env_dir).expanduser().resolve()
        if candidate.is_dir():
            return candidate
    repo_root = Path(__file__).resolve().parents[1]
    for rel in (repo_root / "frontend" / "dist", repo_root.parent / "frontend" / "dist"):
        if rel.is_dir():
            return rel.resolve()
    return None


class _AppState:
    def __init__(self, static_dir: Path | None) -> None:
        self.static_dir = static_dir.resolve() if static_dir is not None else None
        self._lock = threading.Lock()
        self.cached_ablation: dict[str, Any] = run_ablation_suite(epochs=24)
        self.cached_preflight: dict[str, Any] | None = None
        self.cached_preflight_ts: float = 0.0

    def get_preflight(self, force_fresh: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            if (
                not force_fresh
                and self.cached_preflight is not None
                and self.cached_preflight.get("reachable") is True
                and (now - self.cached_preflight_ts) < 30.0
            ):
                return self.cached_preflight
        res = probe_subtensor_rpc(DEFAULT_TESTNET_WS, timeout_sec=12.0).to_dict()
        with self._lock:
            if res.get("reachable") is True:
                self.cached_preflight = res
                self.cached_preflight_ts = time.monotonic()
        return res


def _run_crv4_interactive_check(payload: dict[str, Any]) -> dict[str, Any]:
    """Run real cryptographic CRv4 seal, premature-open reject, tamper reject, and valid reveal."""
    netuid = int(payload.get("netuid", 42))
    commit_epoch = max(0, int(payload.get("commit_epoch", 12)))
    reveal_delay = max(1, min(6, int(payload.get("reveal_delay", 2))))
    validator_hotkey = str(payload.get("validator_hotkey", "5GrVeriBenchHonestVal01SG"))[:64]
    raw_weights = payload.get("weights", [0.36, 0.33, 0.31, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])
    if not isinstance(raw_weights, list) or len(raw_weights) == 0:
        raise ValueError("weights must be a non-empty list of non-negative numbers")
    weights = [max(0.0, float(w)) for w in raw_weights]
    uids = list(range(len(weights)))
    salt_hex = payload.get("salt_hex")
    if isinstance(salt_hex, str) and salt_hex.strip():
        salt_hex = salt_hex.strip()[:64]
    else:
        salt_hex = None

    beacon = DrandQuicknetBeacon()
    beacon.advance_to_epoch(commit_epoch)
    engine = CommitRevealEngine(
        netuid=netuid,
        reveal_delay_epochs=reveal_delay,
        commit_reveal_enabled=True,
        beacon=beacon,
    )
    commit = engine.commit_timelocked_weights(
        validator_hotkey=validator_hotkey,
        commit_epoch=commit_epoch,
        uids=uids,
        weights=weights,
        salt_hex=salt_hex,
    )

    # Check 1: Premature decrypt MUST fail
    premature_rejected = False
    premature_msg = ""
    try:
        engine.verify_and_decrypt_commit(commit)
    except CommitVerificationError as exc:
        premature_rejected = True
        premature_msg = str(exc)

    # Check 2: Advance beacon to reveal_epoch and test valid reveal
    revealed_list = engine.auto_reveal_for_epoch(commit.reveal_epoch)
    revealed = revealed_list[0]

    # Check 3: Tampered commit_hash MUST fail
    tampered_rejected = False
    tampered_msg = ""
    bad_commit = replace(
        commit,
        commit_hash=("0" if commit.commit_hash[0] != "0" else "f") + commit.commit_hash[1:],
    )
    try:
        engine.verify_and_decrypt_commit(bad_commit)
    except CommitVerificationError as exc:
        tampered_rejected = True
        tampered_msg = str(exc)

    return {
        "ok": True,
        "commit": {
            "version": commit.version,
            "netuid": commit.netuid,
            "validator_hotkey": commit.validator_hotkey,
            "commit_epoch": commit.commit_epoch,
            "reveal_epoch": commit.reveal_epoch,
            "commit_drand_round": commit.commit_drand_round,
            "reveal_drand_round": commit.reveal_drand_round,
            "commit_hash": commit.commit_hash,
            "ciphertext_hex": commit.ciphertext_hex,
        },
        "proofs": {
            "premature_decrypt_rejected": premature_rejected,
            "premature_error": premature_msg,
            "tampered_hash_rejected": tampered_rejected,
            "tampered_error": tampered_msg,
            "valid_reveal_verified": True,
        },
        "revealed": {
            "uids": list(revealed.uids),
            "u16_weights": list(revealed.u16_weights),
            "normalized_weights": [round(x, 6) for x in revealed.normalized_weights],
            "salt_hex": revealed.salt_hex,
        },
    }


def make_handler(state: _AppState) -> type[BaseHTTPRequestHandler]:
    class VeriBenchHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            if os.environ.get("VERIBENCH_QUIET_HTTP") != "1":
                super().log_message(format, *args)

        def _send_security_headers(self, *, no_store: bool = False) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "SAMEORIGIN")
            if no_store:
                self.send_header("Cache-Control", "no-store")

        def _send_cors(self) -> None:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, HEAD, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")

        def _send_json(
            self,
            data: dict[str, Any],
            status: int = 200,
            *,
            head_only: bool = False,
        ) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self._send_cors()
            self._send_security_headers(no_store=True)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            if not head_only:
                self.wfile.write(raw)

        def _health_payload(self) -> dict[str, Any]:
            static_ready = bool(
                state.static_dir is not None and (state.static_dir / "index.html").is_file()
            )
            return {
                "status": "ok",
                "service": "veribench-subnet",
                "subnet": "VeriBench Subnet",
                "protocol": "veribench.v1",
                "cr_version": 4,
                "jurisdiction": "Singapore",
                "github": "Qidianyan",
                "static_ui_ready": static_ready,
            }

        def _serve_get_or_head(self, *, head_only: bool) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path in ("/healthz", "/api/health"):
                self._send_json(self._health_payload(), head_only=head_only)
                return

            if path == "/api/arena/state":
                self._send_json(state.cached_ablation, head_only=head_only)
                return

            if path == "/api/testnet/preflight":
                fresh = qs.get("fresh", ["0"])[0] == "1"
                self._send_json(state.get_preflight(force_fresh=fresh), head_only=head_only)
                return

            if path.startswith("/api/"):
                self._send_json({"error": "Not found", "path": path}, status=404, head_only=head_only)
                return

            # Serve built frontend static assets if configured
            if state.static_dir is not None and state.static_dir.is_dir():
                root_resolved = state.static_dir.resolve()
                rel = path.lstrip("/") or "index.html"
                if ".." in Path(rel).parts:
                    self._send_json(
                        {"error": "Asset not found", "path": path},
                        status=404,
                        head_only=head_only,
                    )
                    return
                candidate = (root_resolved / rel).resolve()
                if not candidate.is_relative_to(root_resolved):
                    self._send_json(
                        {"error": "Asset not found", "path": path},
                        status=404,
                        head_only=head_only,
                    )
                    return
                if not candidate.is_file():
                    if "." in Path(rel).name:
                        self._send_json(
                            {"error": "Asset not found", "path": path},
                            status=404,
                            head_only=head_only,
                        )
                        return
                    candidate = root_resolved / "index.html"
                if candidate.is_file():
                    mime, _ = mimetypes.guess_type(str(candidate))
                    body = candidate.read_bytes()
                    self.send_response(200)
                    self._send_security_headers(no_store=(candidate.name == "index.html"))
                    self.send_header("Content-Type", mime or "application/octet-stream")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    if not head_only:
                        self.wfile.write(body)
                    return

            self._send_json({"error": "Not found", "path": path}, status=404, head_only=head_only)

        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(HTTPStatus.NO_CONTENT)
            self._send_cors()
            self._send_security_headers()
            self.end_headers()

        def do_HEAD(self) -> None:  # noqa: N802
            self._serve_get_or_head(head_only=True)

        def do_GET(self) -> None:  # noqa: N802
            self._serve_get_or_head(head_only=False)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json({"error": "Invalid Content-Length header"}, status=400)
                return
            raw = self.rfile.read(min(max(length, 0), 256_000)) if length > 0 else b"{}"
            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
                if not isinstance(body, dict):
                    raise ValueError("JSON body must be an object")
            except (json.JSONDecodeError, ValueError) as exc:
                self._send_json({"error": f"Invalid JSON body: {exc}"}, status=400)
                return

            if parsed.path == "/api/arena/run":
                try:
                    epochs = max(6, min(48, int(body.get("epochs", 24))))
                    delay = max(1, min(5, int(body.get("reveal_delay_epochs", 2))))
                    cr_enabled = bool(body.get("commit_reveal_enabled", True))
                    liquid_alpha = bool(body.get("liquid_alpha_enabled", True))
                    seed = str(body.get("seed", "veribench-bittensor-2026"))[:64]
                except (TypeError, ValueError) as exc:
                    self._send_json({"error": f"Invalid arena parameters: {exc}"}, status=400)
                    return

                cfg = ArenaConfig(
                    epochs=epochs,
                    reveal_delay_epochs=delay,
                    commit_reveal_enabled=cr_enabled,
                    liquid_alpha_enabled=liquid_alpha,
                    seed=seed,
                )
                primary = run_arena(cfg)
                baseline_off = run_arena(
                    ArenaConfig(
                        epochs=epochs,
                        reveal_delay_epochs=1,
                        commit_reveal_enabled=False,
                        liquid_alpha_enabled=liquid_alpha,
                        seed=seed,
                    )
                )
                result = {
                    "crv4_enabled": primary,
                    "crv4_disabled_baseline": {
                        "honest_emission_share_pct": baseline_off["kpis"]["honest_emission_share_pct"],
                        "copier_validator_efficiency_pct": baseline_off["kpis"][
                            "copier_validator_efficiency_pct"
                        ],
                        "copier_validator_penalty_pct": baseline_off["kpis"][
                            "copier_validator_penalty_pct"
                        ],
                        "copier_mean_vtrust": next(
                            v["mean_vtrust"]
                            for v in baseline_off["validators"]
                            if v["role"] == "weight_copier_validator"
                        ),
                        "honest_mean_vtrust": round(
                            sum(
                                v["mean_vtrust"]
                                for v in baseline_off["validators"]
                                if v["role"] == "honest_validator"
                            )
                            / 3.0,
                            4,
                        ),
                    },
                }
                self._send_json(result)
                return

            if parsed.path == "/api/crv4/verify":
                try:
                    self._send_json(_run_crv4_interactive_check(body))
                except Exception as exc:
                    self._send_json({"ok": False, "error": str(exc)}, status=400)
                return

            self._send_json({"error": "Not found", "path": parsed.path}, status=404)

    return VeriBenchHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    static_dir: Path | None = None,
) -> ThreadingHTTPServer:
    state = _AppState(static_dir=static_dir)
    return ThreadingHTTPServer((host, port), make_handler(state))


def main() -> None:
    default_port = int(os.environ.get("PORT", "8765"))
    default_host = os.environ.get("HOST", "0.0.0.0" if "PORT" in os.environ else "127.0.0.1")
    parser = argparse.ArgumentParser(description="VeriBench Subnet Telemetry API & Static Server")
    parser.add_argument("--host", default=default_host)
    parser.add_argument("--port", type=int, default=default_port)
    parser.add_argument("--static-dir", default="")
    args = parser.parse_args()

    sdir = Path(args.static_dir).resolve() if args.static_dir else _discover_default_static_dir()
    srv = create_server(host=args.host, port=args.port, static_dir=sdir)
    print(
        f"VeriBench Telemetry Server listening on http://{args.host}:{args.port} "
        f"(static_dir={sdir or 'none'})",
        flush=True,
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
