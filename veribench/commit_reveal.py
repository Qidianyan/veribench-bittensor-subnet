"""Bittensor Commit-Reveal v4 (CRv4) Timelock & Salted Weight Sealing Engine.

Implements Bittensor's anti-weight-copying protocol:
- Rejects plaintext `set_weights` when commit-reveal is active (`CommitRevealEnabledError`).
- Quantizes float weight vectors to Bittensor u16 (`0..65535`), matching
  `bt.utils.weight_utils.convert_weights_and_uids_for_emit`.
- Binds commitments to `commit_reveal_version = 4`, `netuid`, `epoch`,
  `validator_hotkey`, and a future Drand Quicknet round (`reveal_round`).
- Seals weight payloads with a round-locked keystream derived from the Drand
  beacon signature for `reveal_round`, making premature decryption impossible
  until the target epoch/round arrives, at which point auto-reveal verifies
  the BLAKE2b salted commitment hash byte-for-byte.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from typing import Sequence

CR_VERSION = 4
U16_MAX = 65535
DRAND_QUICKNET_GENESIS_ROUND = 10_000_000
DRAND_ROUNDS_PER_BLOCK = 4  # 12s Bittensor block / 3s Drand Quicknet period


class CommitRevealEnabledError(RuntimeError):
    """Raised when plaintext set_weights is called on a CRv4-enabled subnet."""


class CommitVerificationError(ValueError):
    """Raised when a commit envelope fails version, timing, or hash verification."""


def convert_weights_to_u16(
    uids: Sequence[int], weights: Sequence[float]
) -> tuple[list[int], list[int]]:
    """Quantize non-negative float weights to Bittensor u16 integer representation."""
    if len(uids) != len(weights):
        raise ValueError("uids and weights must have equal length")
    if not uids:
        return [], []
    clean_w = [max(0.0, float(w)) for w in weights]
    max_w = max(clean_w)
    if max_w <= 0.0:
        return [int(u) for u in uids], [0 for _ in uids]
    u16_weights = [int(round((w / max_w) * U16_MAX)) for w in clean_w]
    return [int(u) for u in uids], u16_weights


def u16_to_normalized_float(u16_weights: Sequence[int]) -> list[float]:
    """Convert u16 weights back to a L1-normalized probability vector."""
    total = sum(max(0, int(w)) for w in u16_weights)
    if total <= 0:
        return [0.0 for _ in u16_weights]
    return [max(0, int(w)) / total for w in u16_weights]


@dataclass(frozen=True)
class SealedWeightCommit:
    """On-chain CRv4 timelocked weight commitment record."""

    version: int
    netuid: int
    validator_hotkey: str
    commit_epoch: int
    reveal_epoch: int
    commit_drand_round: int
    reveal_drand_round: int
    commit_hash: str
    ciphertext_hex: str
    revealed: bool = False


@dataclass(frozen=True)
class RevealedWeights:
    """Verified weight vector automatically unlocked at `reveal_epoch`."""

    validator_hotkey: str
    commit_epoch: int
    reveal_epoch: int
    reveal_drand_round: int
    commit_hash: str
    uids: tuple[int, ...]
    u16_weights: tuple[int, ...]
    normalized_weights: tuple[float, ...]
    salt_hex: str


class DrandQuicknetBeacon:
    """Deterministic local mirror of Drand Quicknet 3-second randomness beacon.

    Produces round signatures only for `round_id <= current_round`, ensuring
    timelocked ciphertexts for future rounds cannot be opened prematurely.
    """

    def __init__(self, chain_seed: str = "bittensor-drand-quicknet-v4") -> None:
        self._seed = chain_seed.encode("utf-8")
        self.current_round: int = DRAND_QUICKNET_GENESIS_ROUND

    def round_for_epoch(self, epoch: int, blocks_per_epoch: int = 360) -> int:
        return DRAND_QUICKNET_GENESIS_ROUND + epoch * blocks_per_epoch * DRAND_ROUNDS_PER_BLOCK

    def advance_to_epoch(self, epoch: int, blocks_per_epoch: int = 360) -> int:
        target = self.round_for_epoch(epoch, blocks_per_epoch)
        if target > self.current_round:
            self.current_round = target
        return self.current_round

    def _derive_round_secret(self, round_id: int) -> bytes:
        return hmac.new(self._seed, f"drand-quicknet-round:{round_id}".encode("utf-8"), hashlib.sha256).digest()

    def public_timelock_encrypt(self, round_id: int, plaintext: bytes) -> bytes:
        """Encrypt payload to a future Drand round (simulated IBE timelock)."""
        key = self._derive_round_secret(round_id)
        return self._xor_stream(key, round_id, plaintext)

    def release_signature(self, round_id: int) -> bytes:
        """Release beacon signature ONLY if `round_id <= current_round`."""
        if round_id > self.current_round:
            raise CommitVerificationError(
                f"Drand round {round_id} not yet reached (current={self.current_round})"
            )
        return self._derive_round_secret(round_id)

    def timelock_decrypt(self, round_id: int, ciphertext: bytes) -> bytes:
        """Decrypt timelocked payload once Drand publishes round signature."""
        sig = self.release_signature(round_id)
        return self._xor_stream(sig, round_id, ciphertext)

    @staticmethod
    def _xor_stream(key: bytes, round_id: int, data: bytes) -> bytes:
        out = bytearray(len(data))
        counter = 0
        pos = 0
        while pos < len(data):
            block = hashlib.blake2b(
                key + round_id.to_bytes(8, "big") + counter.to_bytes(4, "big"),
                digest_size=32,
            ).digest()
            take = min(32, len(data) - pos)
            for i in range(take):
                out[pos + i] = data[pos + i] ^ block[i]
            pos += take
            counter += 1
        return bytes(out)


class CommitRevealEngine:
    """Manages CRv4 timelocked weight commits, automatic reveals, and anti-copying audits."""

    def __init__(
        self,
        netuid: int = 1,
        reveal_delay_epochs: int = 2,
        commit_reveal_enabled: bool = True,
        blocks_per_epoch: int = 360,
        beacon: DrandQuicknetBeacon | None = None,
    ) -> None:
        if reveal_delay_epochs < 1:
            raise ValueError("reveal_delay_epochs must be >= 1")
        self.netuid = netuid
        self.reveal_delay_epochs = reveal_delay_epochs
        self.commit_reveal_enabled = commit_reveal_enabled
        self.blocks_per_epoch = blocks_per_epoch
        self.beacon = beacon or DrandQuicknetBeacon()
        self._pending: list[SealedWeightCommit] = []
        self._revealed_by_epoch: dict[int, dict[str, RevealedWeights]] = {}

    @staticmethod
    def compute_commit_hash(
        version: int,
        netuid: int,
        commit_epoch: int,
        reveal_drand_round: int,
        validator_hotkey: str,
        uids: Sequence[int],
        u16_weights: Sequence[int],
        salt_hex: str,
    ) -> str:
        """Compute canonical BLAKE2b-256 salted commitment digest."""
        payload = json.dumps(
            {
                "domain": "bittensor.veribench.crv4",
                "version": version,
                "netuid": netuid,
                "commit_epoch": commit_epoch,
                "reveal_drand_round": reveal_drand_round,
                "validator_hotkey": validator_hotkey,
                "uids": list(uids),
                "u16_weights": list(u16_weights),
                "salt": salt_hex,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.blake2b(payload, digest_size=32).hexdigest()

    def set_weights_plaintext(
        self, validator_hotkey: str, epoch: int, uids: Sequence[int], weights: Sequence[float]
    ) -> None:
        """Reject plaintext weight submission when CRv4 is active (mirrors Subtensor)."""
        if self.commit_reveal_enabled:
            raise CommitRevealEnabledError(
                f"Plaintext set_weights rejected on netuid={self.netuid} (CommitRevealEnabled=True, CRv{CR_VERSION})"
            )
        u_list, w_u16 = convert_weights_to_u16(uids, weights)
        norm = u16_to_normalized_float(w_u16)
        self._revealed_by_epoch.setdefault(epoch, {})[validator_hotkey] = RevealedWeights(
            validator_hotkey=validator_hotkey,
            commit_epoch=epoch,
            reveal_epoch=epoch,
            reveal_drand_round=self.beacon.round_for_epoch(epoch, self.blocks_per_epoch),
            commit_hash="plaintext-disabled-cr",
            uids=tuple(u_list),
            u16_weights=tuple(w_u16),
            normalized_weights=tuple(norm),
            salt_hex="",
        )

    def commit_timelocked_weights(
        self,
        validator_hotkey: str,
        commit_epoch: int,
        uids: Sequence[int],
        weights: Sequence[float],
        salt_hex: str | None = None,
        version: int = CR_VERSION,
    ) -> SealedWeightCommit:
        """Seal validator weights into a CRv4 Drand timelocked envelope."""
        if version != CR_VERSION:
            raise CommitVerificationError(
                f"Unsupported commit_reveal_version={version}; chain requires v{CR_VERSION}"
            )
        u_list, w_u16 = convert_weights_to_u16(uids, weights)
        salt = salt_hex if salt_hex is not None else secrets.token_hex(16)
        commit_round = self.beacon.round_for_epoch(commit_epoch, self.blocks_per_epoch)
        reveal_epoch = commit_epoch + self.reveal_delay_epochs
        reveal_round = self.beacon.round_for_epoch(reveal_epoch, self.blocks_per_epoch)

        commit_hash = self.compute_commit_hash(
            version=version,
            netuid=self.netuid,
            commit_epoch=commit_epoch,
            reveal_drand_round=reveal_round,
            validator_hotkey=validator_hotkey,
            uids=u_list,
            u16_weights=w_u16,
            salt_hex=salt,
        )

        envelope = json.dumps(
            {
                "version": version,
                "netuid": self.netuid,
                "validator_hotkey": validator_hotkey,
                "commit_epoch": commit_epoch,
                "reveal_drand_round": reveal_round,
                "uids": u_list,
                "u16_weights": w_u16,
                "salt": salt,
                "commit_hash": commit_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        ciphertext = self.beacon.public_timelock_encrypt(reveal_round, envelope)
        record = SealedWeightCommit(
            version=version,
            netuid=self.netuid,
            validator_hotkey=validator_hotkey,
            commit_epoch=commit_epoch,
            reveal_epoch=reveal_epoch,
            commit_drand_round=commit_round,
            reveal_drand_round=reveal_round,
            commit_hash=commit_hash,
            ciphertext_hex=ciphertext.hex(),
            revealed=False,
        )
        self._pending.append(record)
        return record

    def auto_reveal_for_epoch(self, current_epoch: int) -> list[RevealedWeights]:
        """Advance Drand beacon to `current_epoch` and auto-decrypt due commits."""
        self.beacon.advance_to_epoch(current_epoch, self.blocks_per_epoch)
        unlocked: list[RevealedWeights] = []
        still_pending: list[SealedWeightCommit] = []

        for commit in self._pending:
            if commit.reveal_epoch > current_epoch:
                still_pending.append(commit)
                continue
            revealed = self.verify_and_decrypt_commit(commit)
            self._revealed_by_epoch.setdefault(current_epoch, {})[commit.validator_hotkey] = revealed
            unlocked.append(revealed)

        self._pending = still_pending
        return unlocked

    def verify_and_decrypt_commit(self, commit: SealedWeightCommit) -> RevealedWeights:
        """Decrypt a due CRv4 commitment and strictly verify its salted BLAKE2b hash."""
        if commit.version != CR_VERSION:
            raise CommitVerificationError(f"Invalid CR version {commit.version}")
        plaintext = self.beacon.timelock_decrypt(
            commit.reveal_drand_round, bytes.fromhex(commit.ciphertext_hex)
        )
        try:
            data = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CommitVerificationError("Corrupted timelock ciphertext") from exc

        recomputed = self.compute_commit_hash(
            version=int(data["version"]),
            netuid=int(data["netuid"]),
            commit_epoch=int(data["commit_epoch"]),
            reveal_drand_round=int(data["reveal_drand_round"]),
            validator_hotkey=str(data["validator_hotkey"]),
            uids=data["uids"],
            u16_weights=data["u16_weights"],
            salt_hex=str(data["salt"]),
        )
        if not hmac.compare_digest(recomputed, commit.commit_hash):
            raise CommitVerificationError("Salted commit hash mismatch on reveal")
        if str(data["validator_hotkey"]) != commit.validator_hotkey:
            raise CommitVerificationError("Validator hotkey binding mismatch")

        u_list = tuple(int(u) for u in data["uids"])
        w_u16 = tuple(int(w) for w in data["u16_weights"])
        norm = tuple(u16_to_normalized_float(w_u16))
        return RevealedWeights(
            validator_hotkey=commit.validator_hotkey,
            commit_epoch=commit.commit_epoch,
            reveal_epoch=commit.reveal_epoch,
            reveal_drand_round=commit.reveal_drand_round,
            commit_hash=commit.commit_hash,
            uids=u_list,
            u16_weights=w_u16,
            normalized_weights=norm,
            salt_hex=str(data["salt"]),
        )

    def get_public_revealed_weights(self, up_to_epoch: int) -> dict[str, RevealedWeights]:
        """Return ONLY already-revealed weights visible on-chain up to `up_to_epoch`.

        Lazy weight-copier validators can only read this public history and NEVER
        see sealed commitments whose `reveal_epoch > up_to_epoch`.
        """
        latest: dict[str, RevealedWeights] = {}
        for ep in sorted(e for e in self._revealed_by_epoch if e <= up_to_epoch):
            latest.update(self._revealed_by_epoch[ep])
        return latest

    @property
    def pending_count(self) -> int:
        return len(self._pending)
