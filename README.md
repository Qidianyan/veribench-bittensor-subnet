# VeriBench Subnet

**Anti-Gaming Deterministic Verification & Mutation-Proof AI Evaluation Subnet for Bittensor**

[![License: MIT](https://img.shields.io/badge/License-MIT-52a36b.svg)](LICENSE)
[![Track 1: Build a Subnet](https://img.shields.io/badge/Bittensor_Global_Hackathon_2026-Track_1:_Build_a_Subnet-dba946.svg)](https://www.hackquest.io/en/hackathons/DIaYOfIBptLNVO2OQVTBD)
[![Origin: Singapore](https://img.shields.io/badge/Jurisdiction-Singapore-e26d48.svg)](#)

> Built for the **2026 Bittensor Global Hackathon** (HackQuest × Federation × Opentensor Foundation) — **Track 1: Build a Subnet**  
> Jurisdiction: **Singapore** · GitHub: **`Qidianyan`** · License: **MIT**

---

## Why VeriBench Exists

Over 90% of decentralized AI evaluation subnets fail economically under adversarial mining within 48 hours of launch:

1. **Benchmark Memorization (`memorizer`)**: Miners cache static benchmark datasets and answer with zero real compute.
2. **Sybil Collusion (`colluding_cabal`)**: One solver brain feeds identical answers across dozens of cheap sibling hotkeys.
3. **Validator Weight Copying (`weight_copier_validator`)**: Lazy validators scrape top consensus weights without querying miners.
4. **Timeout / Hollow Spam (`timeout_spammer`)**: Spammers alternate sub-millisecond rubber-stamp responses (`is_valid=True`) and timeout stalls.

**VeriBench Subnet** closes all four exploits mathematically inside Bittensor's native **Commit-Reveal v4 (CRv4 Drand Timelock) + Yuma Consensus (Liquid Alpha) + Dynamic TAO (18% / 41% / 41%)** architecture.

---

## Architecture Overview

```mermaid
flowchart LR
    B["Finney Block Hash<br/>(Live Subtensor RPC)"] --> CG["ChallengeGenerator<br/>HMAC-SHA256 Seeded Tasks<br/>3 Domains + 3 Hidden Canaries"]
    CG -->|"VeriBenchSynapse<br/>(zero ground truth on wire)"| M["Miners (9-Node Fleet)<br/>Honest + 4 Attack Classes"]
    M -->|"Signed Response + Proof Trace"| V["O(1) Deterministic Verifier<br/>(Zero Validator GPU Bottleneck)"]
    V --> CD["Foreign-Salt Echo &amp;<br/>Duplicate-Trace Cabal Detector"]
    CD --> R["Anti-Gaming Reward &amp;<br/>Asymmetric 95% EMA Trust Decay"]
    R --> CR["CRv4 Drand Quicknet<br/>Salted BLAKE2b + u16 Timelock"]
    CR -->|"Auto-Reveal at t + 2 Epochs"| Y["Yuma Consensus<br/>κ-Median Clipping + Liquid Alpha + dTAO"]
```

### Repository Structure

```text
veribench-bittensor-subnet/
├── veribench/                  # Core Bittensor protocol, challenge, canary, CRv4, Yuma & RPC stack
│   ├── protocol.py             # Bittensor-compliant VeriBenchSynapse + native bt.Synapse adapter
│   ├── challenge.py            # HMAC-SHA256 3-domain synthesizer + 3 mutation canaries + O(1) verifier
│   ├── reward.py               # Canary trip slash, Foreign-Salt Echo cabal proof, Pareto latency score
│   ├── commit_reveal.py        # CRv4 (version=4) salted BLAKE2b + Drand Quicknet timelock + auto-reveal
│   ├── yuma_sim.py             # Exact Yuma Consensus: κ-median clipping, VTrust, Liquid Alpha EMA, dTAO
│   ├── miner.py                # 5 neuron archetypes (honest, weight_copier, memorizer, cabal, spammer)
│   ├── validator.py            # HonestValidator + adversarial WeightCopierValidator
│   ├── subtensor_rpc.py        # Zero-dependency RFC 6455 TLS WebSocket JSON-RPC 2.0 Finney probe
│   ├── arena.py                # Reproducible multi-epoch adversarial arena + CRv4 ablation suite
│   └── server.py               # Production HTTP Telemetry API + /healthz + static console server
├── frontend/                   # TypeScript + Vite Swiss-Horology Telemetry Console (0 localhost URLs)
├── scripts/
│   ├── run_testnet_preflight.py # Live wss://test.finney.opentensor.ai:443 RPC verification CLI
│   └── run_arena_benchmark.py   # Reproducible 24-epoch benchmark generator -> benchmark_report.json
├── tests/                      # 26 strict zero-warning tests (pytest -q -W error)
├── Dockerfile                  # Multi-stage Node 22 + Python 3.12 non-root production image
├── render.yaml                 # 1-click Render Free Docker blueprint (Singapore HTTPS + /healthz)
├── LICENSE                     # MIT License
└── benchmark_report.json       # Reproducible 24-epoch adversarial telemetry export
```

---

## Measured Adversarial Benchmark (24 Epochs, 4 Validators × 9 Miners)

| Miner Archetype | Nodes | Emission Share | Cumulative TAO | Canary Trips | Collusion Slashes | Timeouts | Outcome |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`honest`** | **3** | **100.000%** | **9.840000** | **0** | **0** | **0** | **VERIFIED** |
| `weight_copier` | 1 | 0.000% | 0.000000 | 72 | 0 | 0 | SLASHED |
| `memorizer` | 1 | 0.000% | 0.000000 | 72 | 0 | 0 | SLASHED |
| `colluding_cabal` (incl. `cabal-lead`) | 3 | 0.000% | 0.000000 | 96 | 72 | 0 | SLASHED |
| `timeout_spammer` | 1 | 0.000% | 0.000000 | 25 | 0 | 83 | SLASHED |

> **Foreign-Salt Echo Proof (`UID 5 · cabal-lead`)**: Even though `cabal-lead` genuinely solved its own cryptographic challenge (`0` canary trips), because `cabal-echo-1` and `cabal-echo-2` echoed `cabal-lead`'s uniquely salted ground-truth answer onto their differently salted instances, VeriBench mathematically implicates and slashes **all three cabal nodes simultaneously (`24/24` epochs, `0.000%` emission)**.

### CRv4 Drand Timelock Ablation (`val-copier-04` Weight-Copier Validator)

| Regime | Honest Mean VTrust | Copier Mean VTrust | Copier Dividend Yield (% of Honest / 1k Stake) | Copier Slash |
| :--- | :---: | :---: | :---: | :---: |
| CRv4 OFF (Plaintext Baseline) | 0.9994 | 1.0000 | 100.18% (free-rides!) | 0.00% |
| **CRv4 ON (`reveal_delay = 2`)** | **0.9994** | **0.8409** | **58.15%** | **-41.85%** |

---

## 1-Command Quickstart (Local)

```bash
# 1. Run strict test suite (26 tests, 0 warnings, 0 skips)
OMP_NUM_THREADS=1 python3 -m pytest -q -W error

# 2. Probe live Bittensor Finney Testnet RPC (wss://test.finney.opentensor.ai:443)
OMP_NUM_THREADS=1 python3 scripts/run_testnet_preflight.py

# 3. Reproduce 24-epoch adversarial arena benchmark
OMP_NUM_THREADS=1 python3 scripts/run_arena_benchmark.py

# 4. Build & launch interactive Telemetry Console + /healthz API
(cd frontend && npm ci && npm run build)
OMP_NUM_THREADS=1 python3 -m veribench.server --host 127.0.0.1 --port 8765 --static-dir frontend/dist
# Open http://127.0.0.1:8765  (Healthcheck: GET/HEAD http://127.0.0.1:8765/healthz)
```

---

## 1-Click Public HTTPS Deployment (Render Singapore Free Docker)

This repository includes a production multi-stage [`Dockerfile`](Dockerfile) and [`render.yaml`](render.yaml) targeting Render's **Singapore** region with automatic TLS and `/healthz` healthchecks:

1. Connect `https://github.com/Qidianyan/veribench-bittensor-subnet` as a **Render Blueprint** (`render.yaml`).
2. Render builds `frontend/dist` inside `node:22-slim`, copies the static assets into a hardened non-root `python:3.12-slim` runtime, binds to `0.0.0.0:$PORT`, and probes `GET /healthz`.
3. All frontend API calls use relative same-origin paths (`/api/arena/state`, `/api/arena/run`, `/api/crv4/verify`, `/api/testnet/preflight`) — zero hardcoded `localhost` origins.

Local Docker smoke test:

```bash
docker build -t veribench-subnet .
docker run --rm -p 8765:8765 veribench-subnet
# Visit http://127.0.0.1:8765 and curl -I http://127.0.0.1:8765/healthz
```

---

## Bittensor Finney Testnet Verification & 1-Command NetUID Runbook

### Honest Distinction: Live RPC Telemetry vs On-Chain NetUID Registration
- **Live Verified RPC Preflight (Included & Reproducible Today)**: `scripts/run_testnet_preflight.py` and the Telemetry Console's `Probe RPC` button open a real TLS + RFC 6455 WebSocket connection to **`wss://test.finney.opentensor.ai:443`**, verified live against `Bittensor / node-subtensor spec_version=499` (`Block #8,609,355+`, `16–18 peers`, `is_syncing: false`).
- **On-Chain Subnet Registration (Operator-Run with Own Testnet TAO)**: Zero coldkey/hotkey mnemonics, private keys, or fabricated TX hashes/NetUIDs are stored in this repository. To register your live NetUID on Finney Testnet:

```bash
# Install official Bittensor SDK + CLI in an isolated venv
pip install "bittensor>=9.0.0" "bittensor-cli>=9.0.0"

# Target Bittensor Finney Testnet
btcli config set --network test

# Generate local wallets on your deployment host (NEVER commit ~/.bittensor/wallets)
btcli wallet new_coldkey --wallet.name veribench_owner
btcli wallet new_coldkey --wallet.name veribench_val
btcli wallet new_hotkey  --wallet.name veribench_val --wallet.hotkey default
btcli wallet new_coldkey --wallet.name veribench_miner
btcli wallet new_hotkey  --wallet.name veribench_miner --wallet.hotkey default

# Request testnet TAO in the official Bittensor Discord #testnet channel, then check lock cost:
btcli subnet lock_cost --subtensor.network test

# 1-command Testnet Subnet registration (returns your live <NETUID>):
btcli subnet create --wallet.name veribench_owner --subtensor.network test

# Register validator & miner hotkeys on your assigned <NETUID>:
btcli subnet register --netuid <NETUID> --wallet.name veribench_val --wallet.hotkey default --subtensor.network test
btcli subnet register --netuid <NETUID> --wallet.name veribench_miner --wallet.hotkey default --subtensor.network test

# Inspect live metagraph:
btcli query metagraph --netuid <NETUID> --subtensor.network test
```

---

## License

Released under the [MIT License](LICENSE) · Copyright (c) 2026 VeriBench Subnet Contributors (Singapore).
