"""Bittensor-compliant Synapse protocol definitions for VeriBench Subnet.

Follows Bittensor SDK v9/v10/v11 Synapse conventions:
- Request fields are immutable during miner execution and bound by `request_hash`.
- Private ground truth and canary flags NEVER appear on the wire Synapse.
- Provides a dynamic `to_bittensor_synapse_class()` bridge when `bittensor` is installed.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class TaskKind(str, Enum):
    """Deterministic verifiable evaluation task families."""

    MODULAR_INVARIANT = "modular_invariant"
    AST_AUDIT = "ast_audit"
    CONSTRAINT_PROOF = "constraint_proof"


class CanaryKind(str, Enum):
    """Hidden mutation-proof canary probes indistinguishable from normal tasks."""

    NONE = "none"
    BOUNDARY_FLIP = "boundary_flip"
    HOLLOW_VERIFIER = "hollow_verifier"
    WATERMARK_PROBE = "watermark_probe"


def canonical_json(obj: Any) -> str:
    """Deterministic JSON serialization used for cross-node hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


@dataclass
class VeriBenchSynapse:
    """Bittensor Synapse for VeriBench challenge-response verification.

    Request fields (populated by Validator):
        synapse_version: Wire protocol tag.
        netuid: Bittensor subnet identifier.
        epoch: Monotonic evaluation epoch index.
        block_number: Anchor chain block height for deterministic seeding.
        block_hash: Anchor block hash preventing pre-computation.
        validator_hotkey: SS58-style hotkey identifier of requesting validator.
        miner_uid: Target miner UID in metagraph.
        task_id: Cryptographically bound unique task identifier.
        task_kind: One of TaskKind values.
        challenge_payload: Pure problem specification (zero ground-truth leakage).
        timeout_ms: Strict response budget in milliseconds.
        request_hash: SHA-256 digest binding immutable request fields.

    Response fields (populated by Miner):
        answer: Structured solution object.
        proof_trace: Deterministic execution witness string.
        response_digest: SHA-256 over (task_id, miner_uid, answer, proof_trace).
        latency_ms: Observed wall-clock latency in milliseconds.
        miner_hotkey: Responding miner hotkey identifier.
        status_code: HTTP/Axon status (200 OK, 408 Timeout, 500 Error).
    """

    netuid: int
    epoch: int
    block_number: int
    block_hash: str
    validator_hotkey: str
    miner_uid: int
    task_id: str
    task_kind: str
    challenge_payload: dict[str, Any]
    timeout_ms: float = 1200.0
    synapse_version: str = "veribench.v1"
    request_hash: str = ""

    # Response fields filled by miner
    answer: dict[str, Any] | None = None
    proof_trace: str = ""
    response_digest: str = ""
    latency_ms: float = 0.0
    miner_hotkey: str = ""
    status_code: int = 200

    required_hash_fields: tuple[str, ...] = field(
        default=(
            "synapse_version",
            "netuid",
            "epoch",
            "block_number",
            "block_hash",
            "validator_hotkey",
            "miner_uid",
            "task_id",
            "task_kind",
            "challenge_payload",
            "timeout_ms",
        ),
        repr=False,
    )

    def __post_init__(self) -> None:
        if not self.request_hash:
            self.request_hash = self.compute_request_hash()

    def compute_request_hash(self) -> str:
        """Compute deterministic SHA-256 binding all immutable request fields."""
        material = {k: getattr(self, k) for k in self.required_hash_fields}
        return sha256_hex(canonical_json(material))

    def compute_response_digest(self) -> str:
        """Compute deterministic SHA-256 binding miner response to task & UID."""
        material = {
            "task_id": self.task_id,
            "request_hash": self.request_hash,
            "miner_uid": self.miner_uid,
            "answer": self.answer,
            "proof_trace": self.proof_trace,
        }
        return sha256_hex(canonical_json(material))

    def verify_integrity(self) -> bool:
        """Verify request was not tampered with and response digest matches."""
        if self.request_hash != self.compute_request_hash():
            return False
        if self.status_code != 200 or self.answer is None:
            return False
        return self.response_digest == self.compute_response_digest()

    def to_miner_wire(self) -> dict[str, Any]:
        """Serialize request-only payload sent over Bittensor Axon."""
        return {
            "synapse_version": self.synapse_version,
            "netuid": self.netuid,
            "epoch": self.epoch,
            "block_number": self.block_number,
            "block_hash": self.block_hash,
            "validator_hotkey": self.validator_hotkey,
            "miner_uid": self.miner_uid,
            "task_id": self.task_id,
            "task_kind": self.task_kind,
            "challenge_payload": self.challenge_payload,
            "timeout_ms": self.timeout_ms,
            "request_hash": self.request_hash,
        }

    def deserialize(self) -> dict[str, Any] | None:
        """Bittensor Synapse-compatible deserialize() returning miner answer."""
        return self.answer

    def attach_response(
        self,
        answer: dict[str, Any] | None,
        proof_trace: str,
        latency_ms: float,
        miner_hotkey: str,
        status_code: int = 200,
    ) -> "VeriBenchSynapse":
        """Attach miner response fields and seal response_digest."""
        self.answer = answer
        self.proof_trace = proof_trace
        self.latency_ms = float(latency_ms)
        self.miner_hotkey = miner_hotkey
        self.status_code = int(status_code)
        self.response_digest = self.compute_response_digest() if status_code == 200 and answer is not None else ""
        return self


def build_bittensor_synapse_class() -> type | None:
    """Return a native `bt.Synapse` subclass if `bittensor` SDK is installed."""
    try:
        import bittensor as bt  # type: ignore[import-not-found]
    except ImportError:
        return None

    class BittensorVeriBenchSynapse(bt.Synapse):  # type: ignore[misc]
        synapse_version: str = "veribench.v1"
        netuid: int = 1
        epoch: int = 0
        block_number: int = 0
        block_hash: str = ""
        validator_hotkey: str = ""
        miner_uid: int = 0
        task_id: str = ""
        task_kind: str = TaskKind.MODULAR_INVARIANT.value
        challenge_payload: dict[str, Any] = {}
        timeout_ms: float = 1200.0
        answer: dict[str, Any] | None = None
        proof_trace: str = ""
        response_digest: str = ""
        latency_ms: float = 0.0

        def deserialize(self) -> dict[str, Any] | None:
            return self.answer

    return BittensorVeriBenchSynapse
