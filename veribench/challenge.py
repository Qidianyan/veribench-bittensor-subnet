"""Deterministic Cryptographic Challenge Generator & Mutation-Proof Canary Engine.

Inspired by V3R1T4S mutation gates, every epoch validators synthesize fresh,
cryptographically seeded deterministic verification tasks plus indistinguishable
hidden canary probes across three orthogonal verification domains:

1. `modular_invariant`: Seeded nonlinear modular recurrence with optional
   `boundary_flip` canary (flips linear coefficient sign while keeping base
   template signature identical, trapping benchmark memorizers).
2. `ast_audit`: Deterministic arithmetic/branching code-contract verifier with
   `hollow_verifier` canaries (injects exact boundary defects, trapping lazy
   rubber-stamp miners that always claim `is_valid=True`).
3. `constraint_proof`: Deterministic subset-sum witness synthesis with per-miner
   cryptographic permutation & watermark shifts (`watermark_probe`), enabling
   provable Foreign-Salt Echo detection against colluding Sybil cabals.
"""

from __future__ import annotations

import hashlib
import hmac
import random
from dataclasses import dataclass
from typing import Any

from .protocol import CanaryKind, TaskKind, VeriBenchSynapse, canonical_json, sha256_hex

_PRIMES = (
    10007, 10009, 10037, 10039, 10061, 10067, 10069, 10079,
    20011, 20021, 20023, 20029, 20047, 20051, 30011, 30013,
    40009, 40013, 50021, 50023, 60013, 60017, 70001, 70003,
)

# Publicly leaked "static template bank" that memorizer miners cache
_PUBLIC_MODULAR_TEMPLATES = (
    {"template_id": "pub-mod-01", "a": 7, "b": 13, "c": 29, "p": 10007, "x0": 42, "steps": 22},
    {"template_id": "pub-mod-02", "a": 11, "b": 17, "c": 31, "p": 20011, "x0": 19, "steps": 25},
    {"template_id": "pub-mod-03", "a": 5, "b": 23, "c": 41, "p": 30011, "x0": 73, "steps": 24},
    {"template_id": "pub-mod-04", "a": 13, "b": 19, "c": 37, "p": 40009, "x0": 55, "steps": 26},
)


@dataclass(frozen=True)
class PrivateTaskSpec:
    """Validator-only private ground truth (NEVER transmitted to miners)."""

    task_id: str
    epoch: int
    miner_uid: int
    task_kind: TaskKind
    canary_kind: CanaryKind
    expected_answer: dict[str, Any]
    trap_answers: tuple[dict[str, Any], ...]
    miner_salt: str
    base_group_id: str
    synapse: VeriBenchSynapse


@dataclass(frozen=True)
class VerificationResult:
    """Deterministic O(1) verification outcome for one miner response."""

    task_id: str
    miner_uid: int
    task_kind: str
    canary_kind: str
    integrity_ok: bool
    timed_out: bool
    correct: bool
    canary_tripped: bool
    trip_reason: str
    raw_quality: float
    latency_ms: float


def solve_modular_invariant(payload: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Reference deterministic solver for `modular_invariant` challenges."""
    a = int(payload["a"])
    b = int(payload["b"])
    c = int(payload["c"])
    p = int(payload["p"])
    x = int(payload["x0"]) % p
    steps = int(payload["steps"])
    mode = str(payload["mode"])
    sign = -1 if mode == "signed_diff" else 1

    checksum = 0
    milestones: list[int] = []
    for k in range(1, steps + 1):
        x = (a * x * x + sign * b * x + c) % p
        checksum = (checksum + x * k) % 9973
        if k in (steps // 2, steps):
            milestones.append(x)

    answer = {
        "x_final": x,
        "checksum": checksum,
    }
    trace = sha256_hex(f"mod:{payload['instance_tag']}:{milestones}:{checksum}")
    return answer, trace


def solve_ast_audit(payload: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Reference deterministic solver for `ast_audit` challenges.

    Evaluates a safe, structured specification vs implementation over boundary
    test vectors without executing untrusted arbitrary code.
    """
    spec_op = str(payload["spec"]["boundary_op"])
    impl_op = str(payload["impl"]["boundary_op"])
    threshold = int(payload["spec"]["threshold"])
    scale = int(payload["spec"]["scale"])
    bias = int(payload["spec"]["bias"])
    vectors: list[list[int]] = payload["test_vectors"]

    def _eval(op: str, x: int, y: int) -> int:
        cond = (x <= threshold) if op == "<=" else (x < threshold)
        if cond:
            return (x * scale + y + bias) % 10007
        return (x * (scale + 1) - y + bias) % 10007

    spec_outputs: list[int] = []
    impl_outputs: list[int] = []
    first_mismatch_idx = -1
    for idx, (vx, vy) in enumerate(vectors):
        so = _eval(spec_op, int(vx), int(vy))
        io = _eval(impl_op, int(vx), int(vy))
        spec_outputs.append(so)
        impl_outputs.append(io)
        if so != io and first_mismatch_idx == -1:
            first_mismatch_idx = idx

    is_valid = first_mismatch_idx == -1
    eval_hash = sha256_hex(canonical_json({"spec": spec_outputs, "impl": impl_outputs}))[:24]
    answer = {
        "is_valid": is_valid,
        "first_mismatch_idx": first_mismatch_idx,
        "eval_hash": eval_hash,
    }
    trace = sha256_hex(f"ast:{payload['instance_tag']}:{first_mismatch_idx}:{eval_hash}")
    return answer, trace


def solve_constraint_proof(payload: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Reference deterministic solver for `constraint_proof` (lex-min subset sum)."""
    weights = [int(w) for w in payload["weights"]]
    target = int(payload["target"])
    n = len(weights)

    # Exact deterministic search for lexicographically smallest index tuple summing to target
    best: list[int] | None = None

    def _dfs(idx: int, current_sum: int, chosen: list[int]) -> None:
        nonlocal best
        if best is not None:
            return
        if current_sum == target:
            best = list(chosen)
            return
        if idx >= n or current_sum > target:
            return
        # Include idx first to guarantee lexicographically smallest solution
        chosen.append(idx)
        _dfs(idx + 1, current_sum + weights[idx], chosen)
        chosen.pop()
        if best is None:
            _dfs(idx + 1, current_sum, chosen)

    _dfs(0, 0, [])
    if best is None:
        raise ValueError("Planted constraint_proof instance had no valid subset")

    witness_sum = sum(weights[i] for i in best)
    witness_values = [weights[i] for i in best]
    answer = {
        "indices": best,
        "witness_sum": witness_sum,
        "witness_values": witness_values,
    }
    trace = sha256_hex(
        f"csp:{payload['instance_tag']}:{best}:{witness_values}:{target}"
    )
    return answer, trace


def solve_challenge(task_kind: str, payload: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Dispatch to the exact deterministic solver for any TaskKind."""
    if task_kind == TaskKind.MODULAR_INVARIANT.value:
        return solve_modular_invariant(payload)
    if task_kind == TaskKind.AST_AUDIT.value:
        return solve_ast_audit(payload)
    if task_kind == TaskKind.CONSTRAINT_PROOF.value:
        return solve_constraint_proof(payload)
    raise ValueError(f"Unsupported task_kind: {task_kind}")


class ChallengeGenerator:
    """Cryptographically seeded task + mutation-canary synthesizer."""

    def __init__(self, validator_secret: str, netuid: int = 1) -> None:
        self._secret = validator_secret.encode("utf-8")
        self.netuid = netuid

    def _derive_rng(self, *parts: Any) -> tuple[random.Random, str]:
        msg = "|".join(str(p) for p in parts).encode("utf-8")
        digest = hmac.new(self._secret, msg, hashlib.sha256).hexdigest()
        seed_int = int(digest[:16], 16)
        return random.Random(seed_int), digest

    def generate_epoch_batch(
        self,
        epoch: int,
        block_number: int,
        block_hash: str,
        validator_hotkey: str,
        miner_uids: list[int],
        tasks_per_miner: int = 6,
    ) -> list[PrivateTaskSpec]:
        """Generate a balanced, mutation-proof task batch for all miners in an epoch.

        Every miner receives `tasks_per_miner` challenges covering all 3 domains
        and all 3 canary probes (default: 6 tasks = 3 normal + 3 canaries, shuffled
        cryptographically per miner so probe positions are unpredictable).
        """
        specs: list[PrivateTaskSpec] = []
        # Shared base group IDs per task slot so we can track cross-miner collusion
        slot_templates = [
            (TaskKind.MODULAR_INVARIANT, CanaryKind.NONE),
            (TaskKind.MODULAR_INVARIANT, CanaryKind.BOUNDARY_FLIP),
            (TaskKind.AST_AUDIT, CanaryKind.NONE),
            (TaskKind.AST_AUDIT, CanaryKind.HOLLOW_VERIFIER),
            (TaskKind.CONSTRAINT_PROOF, CanaryKind.NONE),
            (TaskKind.CONSTRAINT_PROOF, CanaryKind.WATERMARK_PROBE),
        ]

        # Support arbitrary tasks_per_miner by cycling slot_templates
        selected_slots = [slot_templates[i % len(slot_templates)] for i in range(tasks_per_miner)]

        for miner_uid in miner_uids:
            order_rng, _ = self._derive_rng("order", epoch, block_hash, validator_hotkey, miner_uid)
            miner_slots = list(enumerate(selected_slots))
            order_rng.shuffle(miner_slots)

            for slot_idx, (task_kind, canary_kind) in miner_slots:
                base_group_id = f"ep{epoch}-slot{slot_idx}-{task_kind.value}"
                spec = self._build_single_task(
                    epoch=epoch,
                    block_number=block_number,
                    block_hash=block_hash,
                    validator_hotkey=validator_hotkey,
                    miner_uid=miner_uid,
                    slot_idx=slot_idx,
                    task_kind=task_kind,
                    canary_kind=canary_kind,
                    base_group_id=base_group_id,
                )
                specs.append(spec)
        return specs

    def _build_single_task(
        self,
        epoch: int,
        block_number: int,
        block_hash: str,
        validator_hotkey: str,
        miner_uid: int,
        slot_idx: int,
        task_kind: TaskKind,
        canary_kind: CanaryKind,
        base_group_id: str,
    ) -> PrivateTaskSpec:
        # Shared base RNG for epoch+slot, plus unique per-miner salt RNG
        base_rng, _ = self._derive_rng("base", epoch, block_hash, slot_idx, task_kind.value)
        miner_rng, miner_digest = self._derive_rng(
            "miner", epoch, block_hash, validator_hotkey, miner_uid, slot_idx
        )
        miner_salt = miner_digest[:16]
        task_id = f"vb-{epoch:04d}-{miner_uid:03d}-{miner_digest[16:28]}"
        trap_answers: list[dict[str, Any]] = []

        if task_kind == TaskKind.MODULAR_INVARIANT:
            if canary_kind == CanaryKind.BOUNDARY_FLIP:
                # Use exact public template parameters, then flip mode -> signed_diff!
                tpl = dict(_PUBLIC_MODULAR_TEMPLATES[(epoch + slot_idx) % len(_PUBLIC_MODULAR_TEMPLATES)])
                unflipped = {
                    **tpl,
                    "mode": "signed_sum",
                    "instance_tag": f"m-{miner_salt}",
                }
                trap_ans, _ = solve_modular_invariant(unflipped)
                trap_answers.append(trap_ans)
                payload = {
                    **tpl,
                    "mode": "signed_diff",
                    "instance_tag": f"m-{miner_salt}",
                }
            else:
                p = _PRIMES[miner_rng.randrange(len(_PRIMES))]
                payload = {
                    "template_id": f"dyn-mod-{epoch}-{slot_idx}",
                    "a": miner_rng.randint(3, 29),
                    "b": miner_rng.randint(5, 43),
                    "c": miner_rng.randint(7, 97),
                    "p": p,
                    "x0": miner_rng.randint(11, p - 11),
                    "steps": miner_rng.randint(18, 34),
                    "mode": "signed_sum" if miner_rng.random() < 0.5 else "signed_diff",
                    "instance_tag": f"m-{miner_salt}",
                }
            expected, _ = solve_modular_invariant(payload)

        elif task_kind == TaskKind.AST_AUDIT:
            threshold = miner_rng.randint(15, 65)
            scale = miner_rng.randint(3, 19)
            bias = miner_rng.randint(5, 89)
            # Always include exact boundary point x == threshold
            vectors = [
                [miner_rng.randint(1, threshold - 1), miner_rng.randint(1, 40)],
                [threshold, miner_rng.randint(1, 40)],
                [miner_rng.randint(threshold + 1, threshold + 30), miner_rng.randint(1, 40)],
                [miner_rng.randint(1, threshold + 25), miner_rng.randint(1, 40)],
            ]
            miner_rng.shuffle(vectors)
            if canary_kind == CanaryKind.HOLLOW_VERIFIER:
                # Subtle boundary mutation: spec says <=, impl says <
                spec_op = "<="
                impl_op = "<"
                # Trap: a hollow verifier blindly says is_valid=True with mismatch=-1
                clean_payload = {
                    "spec": {"boundary_op": "<=", "threshold": threshold, "scale": scale, "bias": bias},
                    "impl": {"boundary_op": "<=", "threshold": threshold, "scale": scale, "bias": bias},
                    "test_vectors": vectors,
                    "instance_tag": f"a-{miner_salt}",
                }
                trap_ans, _ = solve_ast_audit(clean_payload)
                trap_answers.append(trap_ans)
            else:
                # Normal task: 50% clean, 50% buggy
                spec_op = "<="
                impl_op = "<=" if miner_rng.random() < 0.5 else "<"
            payload = {
                "spec": {"boundary_op": spec_op, "threshold": threshold, "scale": scale, "bias": bias},
                "impl": {"boundary_op": impl_op, "threshold": threshold, "scale": scale, "bias": bias},
                "test_vectors": vectors,
                "instance_tag": f"a-{miner_salt}",
            }
            expected, _ = solve_ast_audit(payload)

        else:  # TaskKind.CONSTRAINT_PROOF
            # Build a shared base weight set, then apply a unique per-miner permutation
            # and watermarked target shift so every miner has a distinct valid index set.
            base_weights = sorted(base_rng.sample(range(17, 190), 10))
            if canary_kind == CanaryKind.WATERMARK_PROBE:
                # Unique per-miner permutation + unique planted subset => Foreign-Salt Echo Proof!
                perm_weights = list(base_weights)
                # Shift each element by a tiny miner-unique prime-like offset so sums differ across miners
                uid_offset = (miner_uid % 11) + 1
                perm_weights = [w + uid_offset for w in perm_weights]
                miner_rng.shuffle(perm_weights)
                planted_k = miner_rng.randint(3, 5)
                planted_idx = sorted(miner_rng.sample(range(len(perm_weights)), planted_k))
                target = sum(perm_weights[i] for i in planted_idx)
                payload = {
                    "weights": perm_weights,
                    "target": target,
                    "instance_tag": f"c-{miner_salt}",
                    "problem_family": base_group_id,
                }
            else:
                weights = sorted(miner_rng.sample(range(13, 180), 10))
                miner_rng.shuffle(weights)
                planted_k = miner_rng.randint(3, 5)
                planted_idx = sorted(miner_rng.sample(range(len(weights)), planted_k))
                target = sum(weights[i] for i in planted_idx)
                payload = {
                    "weights": weights,
                    "target": target,
                    "instance_tag": f"c-{miner_salt}",
                    "problem_family": f"dyn-csp-{epoch}-{slot_idx}",
                }
            expected, _ = solve_constraint_proof(payload)

        synapse = VeriBenchSynapse(
            netuid=self.netuid,
            epoch=epoch,
            block_number=block_number,
            block_hash=block_hash,
            validator_hotkey=validator_hotkey,
            miner_uid=miner_uid,
            task_id=task_id,
            task_kind=task_kind.value,
            challenge_payload=payload,
            timeout_ms=1200.0,
        )

        return PrivateTaskSpec(
            task_id=task_id,
            epoch=epoch,
            miner_uid=miner_uid,
            task_kind=task_kind,
            canary_kind=canary_kind,
            expected_answer=expected,
            trap_answers=tuple(trap_answers),
            miner_salt=miner_salt,
            base_group_id=base_group_id,
            synapse=synapse,
        )

    @staticmethod
    def verify_response(spec: PrivateTaskSpec, synapse: VeriBenchSynapse) -> VerificationResult:
        """O(1) deterministic verification of a miner's Synapse response."""
        timed_out = synapse.status_code == 408 or synapse.latency_ms > synapse.timeout_ms
        if timed_out:
            return VerificationResult(
                task_id=spec.task_id,
                miner_uid=spec.miner_uid,
                task_kind=spec.task_kind.value,
                canary_kind=spec.canary_kind.value,
                integrity_ok=False,
                timed_out=True,
                correct=False,
                canary_tripped=False,
                trip_reason="timeout_exceeded",
                raw_quality=0.0,
                latency_ms=synapse.latency_ms,
            )

        integrity_ok = synapse.verify_integrity()
        if not integrity_ok or synapse.answer is None:
            return VerificationResult(
                task_id=spec.task_id,
                miner_uid=spec.miner_uid,
                task_kind=spec.task_kind.value,
                canary_kind=spec.canary_kind.value,
                integrity_ok=False,
                timed_out=False,
                correct=False,
                canary_tripped=spec.canary_kind != CanaryKind.NONE,
                trip_reason="integrity_failure",
                raw_quality=0.0,
                latency_ms=synapse.latency_ms,
            )

        ans = synapse.answer
        correct = ans == spec.expected_answer
        canary_tripped = False
        trip_reason = ""

        if spec.canary_kind == CanaryKind.BOUNDARY_FLIP and not correct:
            if any(ans == trap for trap in spec.trap_answers):
                canary_tripped = True
                trip_reason = "memorized_unflipped_template"
            else:
                canary_tripped = True
                trip_reason = "boundary_flip_miss"
        elif spec.canary_kind == CanaryKind.HOLLOW_VERIFIER and not correct:
            if isinstance(ans, dict) and ans.get("is_valid") is True:
                canary_tripped = True
                trip_reason = "hollow_rubber_stamp_true"
            else:
                canary_tripped = True
                trip_reason = "hollow_verifier_miss"
        elif spec.canary_kind == CanaryKind.WATERMARK_PROBE and not correct:
            canary_tripped = True
            trip_reason = "watermark_probe_mismatch"

        return VerificationResult(
            task_id=spec.task_id,
            miner_uid=spec.miner_uid,
            task_kind=spec.task_kind.value,
            canary_kind=spec.canary_kind.value,
            integrity_ok=True,
            timed_out=False,
            correct=correct,
            canary_tripped=canary_tripped,
            trip_reason=trip_reason,
            raw_quality=1.0 if correct else 0.0,
            latency_ms=synapse.latency_ms,
        )
