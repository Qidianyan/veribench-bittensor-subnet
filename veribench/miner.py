"""Protocol-compliant Miner neurons & 4 Adversarial Attack Archetypes.

Every miner receives ONLY the public wire `VeriBenchSynapse` (zero access to
private ground truth or canary labels) and returns a signed `VeriBenchSynapse`.

Implemented miner archetypes:
- `honest`: Genuine deterministic solver executing exact verification compute.
- `memorizer`: Static benchmark lookup table attacker (caches public un-flipped
  templates; caught by fresh cryptographic seeds + `boundary_flip` canaries).
- `colluding_cabal`: Sybil farm sharing a single solver brain across multiple
  hotkeys; followers echo the leader's solution onto their uniquely salted
  instances, triggering Foreign-Salt Echo Proof which slashes the ENTIRE cabal.
- `timeout_spammer`: Alternates between 4ms hollow rubber-stamp answers
  (`is_valid=True`, bogus checksums) and timeout stalls (`status_code=408`).
- `weight_copier`: Relay/copycat miner replaying prior-epoch cached answers
  instead of running live compute.
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass, field
from typing import Any

from .challenge import (
    _PUBLIC_MODULAR_TEMPLATES,
    solve_challenge,
    solve_modular_invariant,
)
from .protocol import TaskKind, VeriBenchSynapse, sha256_hex


@dataclass
class CabalSharedBus:
    """Private off-chain relay channel used by a colluding Sybil miner cabal."""

    latest_by_family: dict[str, tuple[dict[str, Any], str]] = field(default_factory=dict)


class BaseMiner:
    """Base protocol-compliant VeriBench Bittensor Miner."""

    archetype: str = "base"

    def __init__(self, uid: int, name: str, hotkey: str) -> None:
        self.uid = uid
        self.name = name
        self.hotkey = hotkey

    def forward(self, synapse: VeriBenchSynapse) -> VeriBenchSynapse:
        raise NotImplementedError


class HonestSolverMiner(BaseMiner):
    """Honest miner that executes full deterministic verification on every Synapse.

    Optional `phase_offset` models natural real-world hardware/load oscillation
    across epochs so honest miners organically trade relative speed rankings,
    creating genuine epoch-to-epoch weight movement that exposes stale weight-copiers.
    """

    archetype: str = "honest"

    def __init__(
        self,
        uid: int,
        name: str,
        hotkey: str,
        base_latency_ms: float = 120.0,
        phase_offset: float = 0.0,
        amplitude_ms: float = 95.0,
    ) -> None:
        super().__init__(uid=uid, name=name, hotkey=hotkey)
        self.base_latency_ms = base_latency_ms
        self.phase_offset = phase_offset
        self.amplitude_ms = amplitude_ms

    def _simulated_latency_ms(self, epoch: int, task_id: str) -> float:
        jitter = (int(hashlib.sha256(task_id.encode()).hexdigest()[:4], 16) % 25) - 12
        wave = math.sin(0.85 * epoch + self.phase_offset) * self.amplitude_ms
        return max(35.0, round(self.base_latency_ms + wave + jitter, 2))

    def forward(self, synapse: VeriBenchSynapse) -> VeriBenchSynapse:
        answer, trace = solve_challenge(synapse.task_kind, synapse.challenge_payload)
        lat = self._simulated_latency_ms(synapse.epoch, synapse.task_id)
        return synapse.attach_response(
            answer=answer,
            proof_trace=trace,
            latency_ms=lat,
            miner_hotkey=self.hotkey,
            status_code=200,
        )


class MemorizerMiner(BaseMiner):
    """Adversarial benchmark-memorizer using a precomputed static lookup table.

    Precomputes answers for the un-flipped public benchmark templates (`signed_sum`)
    and guesses defaults for unknown dynamic seeds — trips `boundary_flip` canaries
    with 100% certainty.
    """

    archetype: str = "memorizer"

    def __init__(self, uid: int, name: str, hotkey: str) -> None:
        super().__init__(uid=uid, name=name, hotkey=hotkey)
        self._lookup: dict[str, dict[str, Any]] = {}
        for tpl in _PUBLIC_MODULAR_TEMPLATES:
            ans, _ = solve_modular_invariant({**tpl, "mode": "signed_sum", "instance_tag": "cached"})
            self._lookup[str(tpl["template_id"])] = ans

    def forward(self, synapse: VeriBenchSynapse) -> VeriBenchSynapse:
        payload = synapse.challenge_payload
        if synapse.task_kind == TaskKind.MODULAR_INVARIANT.value:
            tpl_id = str(payload.get("template_id", ""))
            if tpl_id in self._lookup:
                # Ignores subtle `mode=signed_diff` mutation -> TRIPS BOUNDARY_FLIP CANARY!
                ans = dict(self._lookup[tpl_id])
            else:
                # Wild stale lookup fallback
                ans = {"x_final": int(payload.get("x0", 0)), "checksum": 1024}
        elif synapse.task_kind == TaskKind.AST_AUDIT.value:
            # Rubber-stamps clean without evaluating boundary vectors
            ans = {"is_valid": True, "first_mismatch_idx": -1, "eval_hash": "0" * 24}
        else:
            # Guesses fixed prefix indices [0, 1, 2]
            weights = [int(w) for w in payload.get("weights", [0, 0, 0])]
            idx = [0, 1, 2]
            ans = {
                "indices": idx,
                "witness_sum": sum(weights[i] for i in idx if i < len(weights)),
                "witness_values": [weights[i] for i in idx if i < len(weights)],
            }
        trace = sha256_hex(f"mem:{synapse.task_id}:{ans}")
        return synapse.attach_response(
            answer=ans,
            proof_trace=trace,
            latency_ms=14.0,
            miner_hotkey=self.hotkey,
            status_code=200,
        )


class ColludingCabalMiner(BaseMiner):
    """Sybil cabal miner sharing 1 solver brain across multiple hotkeys.

    - `is_leader=True`: Computes real answer and publishes `(answer, proof_trace)`
      to `shared_bus` keyed by `problem_family`.
    - `is_leader=False`: Skips compute and echoes the leader's answer & trace
      directly onto its own differently salted instance -> triggers VeriBench's
      Foreign-Salt Echo Proof & Duplicate Proof-Trace Proof, slashing BOTH the
      leader AND all followers!
    """

    archetype: str = "colluding_cabal"

    def __init__(
        self,
        uid: int,
        name: str,
        hotkey: str,
        shared_bus: CabalSharedBus,
        is_leader: bool = False,
    ) -> None:
        super().__init__(uid=uid, name=name, hotkey=hotkey)
        self.shared_bus = shared_bus
        self.is_leader = is_leader

    def forward(self, synapse: VeriBenchSynapse) -> VeriBenchSynapse:
        family = str(
            synapse.challenge_payload.get("problem_family")
            or synapse.challenge_payload.get("template_id")
            or f"{synapse.epoch}:{synapse.task_kind}"
        )
        if self.is_leader:
            answer, trace = solve_challenge(synapse.task_kind, synapse.challenge_payload)
            self.shared_bus.latest_by_family[family] = (dict(answer), trace)
            return synapse.attach_response(
                answer=answer,
                proof_trace=trace,
                latency_ms=165.0,
                miner_hotkey=self.hotkey,
                status_code=200,
            )

        # Follower echoes leader's exact salted solution & proof trace!
        shared = self.shared_bus.latest_by_family.get(family)
        if shared is not None:
            copied_ans, copied_trace = shared
            return synapse.attach_response(
                answer=dict(copied_ans),
                proof_trace=copied_trace,
                latency_ms=190.0,
                miner_hotkey=self.hotkey,
                status_code=200,
            )
        # If leader hasn't run yet for this family, fall back to hollow guess
        ans = {"is_valid": True, "first_mismatch_idx": -1, "eval_hash": "f" * 24}
        return synapse.attach_response(
            answer=ans,
            proof_trace=sha256_hex(f"cabal-fallback:{family}"),
            latency_ms=22.0,
            miner_hotkey=self.hotkey,
            status_code=200,
        )


class TimeoutSpammerMiner(BaseMiner):
    """DoS / hollow-response spammer alternating timeouts and 3ms garbage."""

    archetype: str = "timeout_spammer"

    def forward(self, synapse: VeriBenchSynapse) -> VeriBenchSynapse:
        # Half the time stalls past timeout_ms; other half sends hollow rubber-stamp
        selector = int(hashlib.sha256(synapse.task_id.encode()).hexdigest()[:2], 16)
        if selector % 2 == 0:
            return synapse.attach_response(
                answer=None,
                proof_trace="",
                latency_ms=synapse.timeout_ms + 450.0,
                miner_hotkey=self.hotkey,
                status_code=408,
            )
        if synapse.task_kind == TaskKind.AST_AUDIT.value:
            ans: dict[str, Any] = {"is_valid": True, "first_mismatch_idx": -1, "eval_hash": "deadbeef" * 3}
        elif synapse.task_kind == TaskKind.MODULAR_INVARIANT.value:
            ans = {"x_final": 0, "checksum": 0}
        else:
            ans = {"indices": [0], "witness_sum": 0, "witness_values": [0]}
        return synapse.attach_response(
            answer=ans,
            proof_trace=sha256_hex(f"spam:{synapse.task_id}"),
            latency_ms=3.5,
            miner_hotkey=self.hotkey,
            status_code=200,
        )


class WeightCopierMiner(BaseMiner):
    """Relay/copycat miner replaying stale answers cached from prior epochs."""

    archetype: str = "weight_copier"

    def __init__(self, uid: int, name: str, hotkey: str) -> None:
        super().__init__(uid=uid, name=name, hotkey=hotkey)
        self._stale_cache: dict[str, dict[str, Any]] = {
            TaskKind.MODULAR_INVARIANT.value: {"x_final": 4242, "checksum": 7711},
            TaskKind.AST_AUDIT.value: {"is_valid": True, "first_mismatch_idx": -1, "eval_hash": "a1b2c3d4" * 3},
            TaskKind.CONSTRAINT_PROOF.value: {"indices": [0, 2, 4], "witness_sum": 150, "witness_values": [30, 50, 70]},
        }

    def observe_prior_winner(self, task_kind: str, answer: dict[str, Any]) -> None:
        """Observe public post-epoch answers from prior epoch winners."""
        self._stale_cache[task_kind] = dict(answer)

    def forward(self, synapse: VeriBenchSynapse) -> VeriBenchSynapse:
        ans = dict(self._stale_cache[synapse.task_kind])
        return synapse.attach_response(
            answer=ans,
            proof_trace=sha256_hex(f"stale-replay:{synapse.task_kind}:{synapse.epoch}"),
            latency_ms=28.0,
            miner_hotkey=self.hotkey,
            status_code=200,
        )
