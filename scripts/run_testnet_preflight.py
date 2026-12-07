#!/usr/bin/env python3
"""Live Bittensor Testnet (`wss://test.finney.opentensor.ai:443`) RPC Preflight CLI."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from veribench.subtensor_rpc import DEFAULT_TESTNET_WS, probe_subtensor_rpc


def main() -> int:
    endpoint = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_TESTNET_WS
    res = probe_subtensor_rpc(endpoint=endpoint, timeout_sec=12.0)
    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.reachable else 1


if __name__ == "__main__":
    raise SystemExit(main())
