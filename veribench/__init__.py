"""VeriBench Subnet — Anti-Gaming Deterministic Verification & Mutation-Proof AI Eval Subnet.

Built for the 2026 Bittensor Global Hackathon (HackQuest x Opentensor Foundation),
Track 1: Build a Subnet.
"""

from .protocol import CanaryKind, TaskKind, VeriBenchSynapse
from .challenge import ChallengeGenerator, PrivateTaskSpec, VerificationResult
from .commit_reveal import CommitRevealEngine, CommitRevealEnabledError, SealedWeightCommit
from .yuma_sim import YumaConsensusEngine, YumaEpochResult
from .reward import RewardEngine, MinerScoreBreakdown

__all__ = [
    "CanaryKind",
    "TaskKind",
    "VeriBenchSynapse",
    "ChallengeGenerator",
    "PrivateTaskSpec",
    "VerificationResult",
    "CommitRevealEngine",
    "CommitRevealEnabledError",
    "SealedWeightCommit",
    "YumaConsensusEngine",
    "YumaEpochResult",
    "RewardEngine",
    "MinerScoreBreakdown",
]
