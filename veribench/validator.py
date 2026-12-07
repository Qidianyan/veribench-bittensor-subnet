"""Protocol-compliant Validator neurons (Honest Validator & Weight-Copier Validator).

Honest Validators:
- Generate fresh cryptographically seeded challenges + hidden mutation canaries
  every epoch using `ChallengeGenerator`.
- Dispatch `VeriBenchSynapse` requests to every registered miner.
- Score responses via `RewardEngine` (accuracy, canary trips, Foreign-Salt Echo
  collusion slashing, Pareto latency, and EMA trust).
- Seal weight vectors into CRv4 Drand-timelocked commitments via `CommitRevealEngine`.

Weight-Copier Validators (Adversarial Free-Riders):
- Perform ZERO miner queries or verification compute.
- Scrape `CommitRevealEngine.get_public_revealed_weights(epoch)` (which only
  exposes weights committed `>= reveal_delay` epochs ago!) and re-submit the
  stale weight vector of the top honest validator with tiny noise.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Sequence

from .challenge import ChallengeGenerator, PrivateTaskSpec, VerificationResult
from .commit_reveal import CommitRevealEngine, SealedWeightCommit
from .miner import BaseMiner
from .reward import CollusionEvidence, MinerScoreBreakdown, RewardEngine


@dataclass(frozen=True)
class ValidatorEpochReport:
    """Audit artifact produced by a validator during one epoch."""

    validator_uid: int
    validator_name: str
    validator_hotkey: str
    role: str  # "honest_validator" | "weight_copier_validator"
    stake: float
    epoch: int
    weights_submitted: list[float]
    commit: SealedWeightCommit
    breakdowns: list[MinerScoreBreakdown]
    collusion_events: list[CollusionEvidence]
    copied_from_epoch: int | None = None


class HonestValidator:
    """Independent VeriBench Validator executing full challenge-canary-commit pipeline."""

    role: str = "honest_validator"

    def __init__(
        self,
        uid: int,
        name: str,
        hotkey: str,
        stake: float,
        secret_seed: str,
        netuid: int = 1,
        tasks_per_miner: int = 6,
    ) -> None:
        self.uid = uid
        self.name = name
        self.hotkey = hotkey
        self.stake = float(stake)
        self.netuid = netuid
        self.tasks_per_miner = tasks_per_miner
        self.generator = ChallengeGenerator(validator_secret=secret_seed, netuid=netuid)
        self.reward_engine = RewardEngine()

    def run_epoch(
        self,
        epoch: int,
        block_number: int,
        block_hash: str,
        miners: Sequence[BaseMiner],
        cr_engine: CommitRevealEngine,
    ) -> ValidatorEpochReport:
        """Query all miners, verify responses, detect collusion, and seal CRv4 weights."""
        miner_uids = [m.uid for m in miners]
        miner_map = {m.uid: m for m in miners}

        specs: list[PrivateTaskSpec] = self.generator.generate_epoch_batch(
            epoch=epoch,
            block_number=block_number,
            block_hash=block_hash,
            validator_hotkey=self.hotkey,
            miner_uids=miner_uids,
            tasks_per_miner=self.tasks_per_miner,
        )

        # Evaluate leader miners before follower miners when tasks share a group so
        # cabal sharing reflects real-world execution order accurately.
        ordered_specs = sorted(
            specs,
            key=lambda sp: (
                0 if getattr(miner_map[sp.miner_uid], "is_leader", False) else 1,
                sp.miner_uid,
                sp.task_id,
            ),
        )

        responses = {}
        verifications: list[VerificationResult] = []
        for sp in ordered_specs:
            miner = miner_map[sp.miner_uid]
            resp = miner.forward(sp.synapse)
            responses[sp.task_id] = resp
            verifications.append(self.generator.verify_response(sp, resp))

        breakdowns, collusion_events = self.reward_engine.score_epoch(
            miner_uids=miner_uids,
            specs=specs,
            verifications=verifications,
            responses=responses,
        )
        weight_vec = [b.normalized_weight for b in breakdowns]

        # Deterministic salt for reproducible simulation & unit tests
        salt_hex = hashlib.sha256(f"{self.hotkey}:{epoch}:{block_hash}".encode()).hexdigest()[:32]
        commit = cr_engine.commit_timelocked_weights(
            validator_hotkey=self.hotkey,
            commit_epoch=epoch,
            uids=miner_uids,
            weights=weight_vec,
            salt_hex=salt_hex,
        )

        return ValidatorEpochReport(
            validator_uid=self.uid,
            validator_name=self.name,
            validator_hotkey=self.hotkey,
            role=self.role,
            stake=self.stake,
            epoch=epoch,
            weights_submitted=weight_vec,
            commit=commit,
            breakdowns=breakdowns,
            collusion_events=collusion_events,
            copied_from_epoch=None,
        )


class WeightCopierValidator:
    """Adversarial lazy validator that copies stale revealed peer weights."""

    role: str = "weight_copier_validator"

    def __init__(
        self,
        uid: int,
        name: str,
        hotkey: str,
        stake: float,
        target_validator_hotkey: str,
    ) -> None:
        self.uid = uid
        self.name = name
        self.hotkey = hotkey
        self.stake = float(stake)
        self.target_validator_hotkey = target_validator_hotkey

    def run_epoch(
        self,
        epoch: int,
        block_number: int,
        block_hash: str,
        miners: Sequence[BaseMiner],
        cr_engine: CommitRevealEngine,
    ) -> ValidatorEpochReport:
        """Skip evaluation and copy the latest publicly revealed weights from chain."""
        del block_number  # Unused: lazy validator never constructs challenges
        miner_uids = [m.uid for m in miners]
        revealed = cr_engine.get_public_revealed_weights(up_to_epoch=epoch)

        target_rev = revealed.get(self.target_validator_hotkey)
        if target_rev is not None and len(target_rev.normalized_weights) == len(miner_uids):
            # Copies stale weights from `target_rev.commit_epoch` (lagged by reveal_delay!)
            copied_from = target_rev.commit_epoch
            # Add tiny deterministic jitter to disguise exact byte copy
            raw = [
                max(0.0, float(w) + (0.008 if (idx + epoch) % 3 == 0 else 0.0))
                for idx, w in enumerate(target_rev.normalized_weights)
            ]
            s = sum(raw)
            weight_vec = [round(x / s, 6) for x in raw] if s > 0 else [0.0 for _ in miner_uids]
        else:
            # Before first reveal unlocks, copier guesses uniform weights across all miners (including attackers!)
            copied_from = -1
            n = max(1, len(miner_uids))
            weight_vec = [round(1.0 / n, 6) for _ in miner_uids]

        salt_hex = hashlib.sha256(f"copier:{self.hotkey}:{epoch}:{block_hash}".encode()).hexdigest()[:32]
        commit = cr_engine.commit_timelocked_weights(
            validator_hotkey=self.hotkey,
            commit_epoch=epoch,
            uids=miner_uids,
            weights=weight_vec,
            salt_hex=salt_hex,
        )

        return ValidatorEpochReport(
            validator_uid=self.uid,
            validator_name=self.name,
            validator_hotkey=self.hotkey,
            role=self.role,
            stake=self.stake,
            epoch=epoch,
            weights_submitted=weight_vec,
            commit=commit,
            breakdowns=[],
            collusion_events=[],
            copied_from_epoch=copied_from,
        )
