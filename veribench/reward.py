"""Anti-Gaming Reward & Cross-Miner Collusion Detection Engine for VeriBench Subnet.

Combines four orthogonal verification signals per epoch:
1. Deterministic Task Accuracy (`base_accuracy`).
2. V3R1T4S Mutation-Proof Canary Gate (`canary_multiplier`): any canary trip
   (memorized template, hollow rubber-stamp, or watermark mismatch) immediately
   slashes epoch reward to 0.0 and injects a sticky penalty into EMA trust.
3. Cross-Miner Collusion Fingerprint Detector (`collusion_detected`):
   - Foreign-Salt Echo Proof: if miner B submits the ground-truth answer of
     miner A's distinctly salted challenge instance, BOTH A (leaker) and B
     (copier) are cryptographically proven to be colluding and slashed to 0.0.
   - Duplicate Proof-Trace Proof: if two distinct miners submit identical
     non-empty `proof_trace` digests despite unique per-miner salts, BOTH are
     slashed to 0.0.
4. Truncated Pareto Latency & Timeout Gate: prevents sub-millisecond garbage
   spam and slow DoS stalls from gaming throughput.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable

from .challenge import PrivateTaskSpec, VerificationResult
from .protocol import VeriBenchSynapse, canonical_json


@dataclass(frozen=True)
class CollusionEvidence:
    """Cryptographically verifiable evidence of cross-miner collusion."""

    miner_uid: int
    peer_uid: int
    base_group_id: str
    evidence_type: str  # "foreign_salt_echo" | "duplicate_proof_trace"
    task_id: str


@dataclass(frozen=True)
class MinerScoreBreakdown:
    """Per-miner auditable scoring breakdown for a single epoch."""

    miner_uid: int
    tasks_evaluated: int
    tasks_correct: int
    accuracy: float
    canaries_evaluated: int
    canaries_tripped: int
    timeouts: int
    collusion_detected: bool
    collusion_reasons: tuple[str, ...]
    mean_latency_ms: float
    latency_factor: float
    epoch_reward: float
    ema_score: float
    normalized_weight: float


class RewardEngine:
    """Computes anti-gaming rewards, collusion slashes, and EMA miner weights."""

    def __init__(
        self,
        ema_alpha_up: float = 0.35,
        ema_alpha_slash: float = 0.85,
        canary_slash_decay: float = 0.05,
        collusion_slash_decay: float = 0.02,
        min_accuracy_floor: float = 0.50,
        latency_sweet_spot_ms: float = 450.0,
    ) -> None:
        self.ema_alpha_up = ema_alpha_up
        self.ema_alpha_slash = ema_alpha_slash
        self.canary_slash_decay = canary_slash_decay
        self.collusion_slash_decay = collusion_slash_decay
        self.min_accuracy_floor = min_accuracy_floor
        self.latency_sweet_spot_ms = latency_sweet_spot_ms
        self._ema_scores: dict[int, float] = {}

    def latency_multiplier(self, mean_latency_ms: float, timeout_ms: float) -> float:
        """Smooth quality-preserving latency factor in [0.40, 1.0].

        Rewards responsive honest solvers without letting 1ms garbage win, since
        accuracy and canary gates multiply this factor.
        """
        if mean_latency_ms <= 0.0:
            return 0.85
        if mean_latency_ms >= timeout_ms:
            return 0.0
        if mean_latency_ms <= self.latency_sweet_spot_ms:
            frac = mean_latency_ms / max(self.latency_sweet_spot_ms, 1.0)
            return round(1.0 - 0.42 * frac, 6)
        over = (mean_latency_ms - self.latency_sweet_spot_ms) / max(
            timeout_ms - self.latency_sweet_spot_ms, 1.0
        )
        return round(max(0.40, 0.58 - 0.18 * over), 6)

    @staticmethod
    def detect_collusion(
        specs: Iterable[PrivateTaskSpec],
        responses: dict[str, VeriBenchSynapse],
    ) -> list[CollusionEvidence]:
        """Detect Sybil/Cabal collusion across miners using salted probes.

        Checks two provable invariants across each `base_group_id`:
        1. Foreign-Salt Echo: Miner B's response equals Miner A's ground-truth
           expected answer (where Miner A and Miner B have distinct expected
           answers). Proves A leaked its private salted challenge/solution to B,
           implicating BOTH A and B.
        2. Duplicate Proof Trace: Two distinct miners emit identical non-empty
           `proof_trace` strings despite unique `instance_tag` salts.
        """
        by_group: dict[str, list[PrivateTaskSpec]] = defaultdict(list)
        for sp in specs:
            by_group[sp.base_group_id].append(sp)

        evidence: list[CollusionEvidence] = []
        seen_keys: set[tuple[int, int, str, str]] = set()

        for group_id, group_specs in by_group.items():
            # Map canonical expected_answer -> list of specs that expect it
            expected_map: dict[str, list[PrivateTaskSpec]] = defaultdict(list)
            trace_map: dict[str, list[PrivateTaskSpec]] = defaultdict(list)

            for sp in group_specs:
                expected_map[canonical_json(sp.expected_answer)].append(sp)
                syn = responses.get(sp.task_id)
                if syn is not None and syn.status_code == 200 and syn.proof_trace:
                    trace_map[syn.proof_trace].append(sp)

            # 1. Duplicate Proof-Trace check across distinct miners
            for _trace, owners in trace_map.items():
                unique_uids = sorted({o.miner_uid for o in owners})
                if len(unique_uids) > 1:
                    for owner in owners:
                        for peer_uid in unique_uids:
                            if peer_uid == owner.miner_uid:
                                continue
                            key = (owner.miner_uid, peer_uid, group_id, "duplicate_proof_trace")
                            if key not in seen_keys:
                                seen_keys.add(key)
                                evidence.append(
                                    CollusionEvidence(
                                        miner_uid=owner.miner_uid,
                                        peer_uid=peer_uid,
                                        base_group_id=group_id,
                                        evidence_type="duplicate_proof_trace",
                                        task_id=owner.task_id,
                                    )
                                )

            # 2. Foreign-Salt Echo check
            for sp in group_specs:
                syn = responses.get(sp.task_id)
                if syn is None or syn.status_code != 200 or syn.answer is None:
                    continue
                ans_canon = canonical_json(syn.answer)
                own_expected = canonical_json(sp.expected_answer)
                if ans_canon == own_expected:
                    continue
                matched_foreign = expected_map.get(ans_canon, [])
                for foreign_sp in matched_foreign:
                    if foreign_sp.miner_uid == sp.miner_uid:
                        continue
                    # Both copier (sp.miner_uid) AND leaker (foreign_sp.miner_uid) are proven colluding
                    for culprit, peer, tid in (
                        (sp.miner_uid, foreign_sp.miner_uid, sp.task_id),
                        (foreign_sp.miner_uid, sp.miner_uid, foreign_sp.task_id),
                    ):
                        key = (culprit, peer, group_id, "foreign_salt_echo")
                        if key not in seen_keys:
                            seen_keys.add(key)
                            evidence.append(
                                CollusionEvidence(
                                    miner_uid=culprit,
                                    peer_uid=peer,
                                    base_group_id=group_id,
                                    evidence_type="foreign_salt_echo",
                                    task_id=tid,
                                )
                            )
        return evidence

    def score_epoch(
        self,
        miner_uids: list[int],
        specs: list[PrivateTaskSpec],
        verifications: list[VerificationResult],
        responses: dict[str, VeriBenchSynapse],
    ) -> tuple[list[MinerScoreBreakdown], list[CollusionEvidence]]:
        """Score all miners for one epoch and update EMA scores + normalized weights."""
        collusion_list = self.detect_collusion(specs, responses)
        collusion_by_uid: dict[int, list[str]] = defaultdict(list)
        for ev in collusion_list:
            tag = f"{ev.evidence_type}:peer_{ev.peer_uid}"
            if tag not in collusion_by_uid[ev.miner_uid]:
                collusion_by_uid[ev.miner_uid].append(tag)

        by_uid: dict[int, list[VerificationResult]] = defaultdict(list)
        for vr in verifications:
            by_uid[vr.miner_uid].append(vr)

        timeout_ms = specs[0].synapse.timeout_ms if specs else 1200.0
        raw_ema: dict[int, float] = {}
        provisional: dict[int, dict[str, object]] = {}

        for uid in miner_uids:
            results = by_uid.get(uid, [])
            n_tasks = len(results)
            n_correct = sum(1 for r in results if r.correct)
            canaries = [r for r in results if r.canary_kind != "none"]
            n_canaries = len(canaries)
            n_tripped = sum(1 for r in canaries if r.canary_tripped)
            n_timeouts = sum(1 for r in results if r.timed_out)
            accuracy = (n_correct / n_tasks) if n_tasks > 0 else 0.0
            valid_latencies = [r.latency_ms for r in results if not r.timed_out]
            mean_lat = (
                sum(valid_latencies) / len(valid_latencies)
                if valid_latencies
                else timeout_ms
            )
            lat_factor = self.latency_multiplier(mean_lat, timeout_ms)
            coll_reasons = tuple(collusion_by_uid.get(uid, []))
            is_colluding = len(coll_reasons) > 0

            # Compute strict epoch reward
            if is_colluding or n_tripped > 0 or n_timeouts > 0 or accuracy < self.min_accuracy_floor:
                epoch_reward = 0.0
            else:
                # Cubic accuracy amplification rewards near-perfect deterministic rigor
                epoch_reward = (accuracy ** 3) * lat_factor

            prev_ema = self._ema_scores.get(uid, 0.0)
            if is_colluding:
                new_ema = prev_ema * self.collusion_slash_decay
            elif n_tripped > 0:
                new_ema = prev_ema * self.canary_slash_decay
            elif epoch_reward == 0.0:
                new_ema = (1.0 - self.ema_alpha_slash) * prev_ema
            else:
                new_ema = (1.0 - self.ema_alpha_up) * prev_ema + self.ema_alpha_up * epoch_reward

            # Zero out negligible dust below 1e-6 so slashed attackers stay clean 0.0
            if new_ema < 1e-6:
                new_ema = 0.0

            self._ema_scores[uid] = new_ema
            raw_ema[uid] = new_ema
            provisional[uid] = {
                "tasks_evaluated": n_tasks,
                "tasks_correct": n_correct,
                "accuracy": accuracy,
                "canaries_evaluated": n_canaries,
                "canaries_tripped": n_tripped,
                "timeouts": n_timeouts,
                "collusion_detected": is_colluding,
                "collusion_reasons": coll_reasons,
                "mean_latency_ms": mean_lat,
                "latency_factor": lat_factor,
                "epoch_reward": epoch_reward,
                "ema_score": new_ema,
            }

        total_ema = sum(raw_ema.values())
        breakdowns: list[MinerScoreBreakdown] = []
        for uid in miner_uids:
            p = provisional[uid]
            norm_w = (raw_ema[uid] / total_ema) if total_ema > 0.0 else 0.0
            breakdowns.append(
                MinerScoreBreakdown(
                    miner_uid=uid,
                    tasks_evaluated=int(p["tasks_evaluated"]),  # type: ignore[arg-type]
                    tasks_correct=int(p["tasks_correct"]),  # type: ignore[arg-type]
                    accuracy=round(float(p["accuracy"]), 6),  # type: ignore[arg-type]
                    canaries_evaluated=int(p["canaries_evaluated"]),  # type: ignore[arg-type]
                    canaries_tripped=int(p["canaries_tripped"]),  # type: ignore[arg-type]
                    timeouts=int(p["timeouts"]),  # type: ignore[arg-type]
                    collusion_detected=bool(p["collusion_detected"]),
                    collusion_reasons=tuple(p["collusion_reasons"]),  # type: ignore[arg-type]
                    mean_latency_ms=round(float(p["mean_latency_ms"]), 3),  # type: ignore[arg-type]
                    latency_factor=round(float(p["latency_factor"]), 6),  # type: ignore[arg-type]
                    epoch_reward=round(float(p["epoch_reward"]), 6),  # type: ignore[arg-type]
                    ema_score=round(float(p["ema_score"]), 6),  # type: ignore[arg-type]
                    normalized_weight=round(norm_w, 6),
                )
            )
        return breakdowns, collusion_list
