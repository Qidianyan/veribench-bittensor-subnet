"""Tests for deterministic cryptographic challenge generation & mutation canaries."""

from __future__ import annotations

from veribench.challenge import ChallengeGenerator, solve_challenge
from veribench.miner import (
    CabalSharedBus,
    ColludingCabalMiner,
    HonestSolverMiner,
    MemorizerMiner,
    TimeoutSpammerMiner,
)
from veribench.protocol import CanaryKind
from veribench.reward import RewardEngine


def test_challenge_generation_is_deterministic_per_seed() -> None:
    g1 = ChallengeGenerator(validator_secret="sec-alpha", netuid=42)
    g2 = ChallengeGenerator(validator_secret="sec-alpha", netuid=42)
    b1 = g1.generate_epoch_batch(epoch=5, block_number=1000, block_hash="0x99", validator_hotkey="5Val", miner_uids=[0, 1])
    b2 = g2.generate_epoch_batch(epoch=5, block_number=1000, block_hash="0x99", validator_hotkey="5Val", miner_uids=[0, 1])
    assert [s.task_id for s in b1] == [s.task_id for s in b2]
    assert [s.expected_answer for s in b1] == [s.expected_answer for s in b2]


def test_honest_miner_passes_all_domains_and_all_canaries() -> None:
    gen = ChallengeGenerator(validator_secret="sec-honest", netuid=42)
    specs = gen.generate_epoch_batch(
        epoch=2, block_number=2000, block_hash="0xaa", validator_hotkey="5Val", miner_uids=[0], tasks_per_miner=6
    )
    honest = HonestSolverMiner(uid=0, name="honest-0", hotkey="5Hm0")
    for sp in specs:
        resp = honest.forward(sp.synapse)
        vr = gen.verify_response(sp, resp)
        assert vr.integrity_ok is True
        assert vr.timed_out is False
        assert vr.correct is True
        assert vr.canary_tripped is False


def test_boundary_flip_canary_traps_memorizer_miner() -> None:
    gen = ChallengeGenerator(validator_secret="sec-mem", netuid=42)
    specs = gen.generate_epoch_batch(
        epoch=4, block_number=4000, block_hash="0xbb", validator_hotkey="5Val", miner_uids=[4], tasks_per_miner=6
    )
    mem = MemorizerMiner(uid=4, name="mem-01", hotkey="5HmMem")
    bf_specs = [s for s in specs if s.canary_kind == CanaryKind.BOUNDARY_FLIP]
    assert len(bf_specs) == 1

    resp = mem.forward(bf_specs[0].synapse)
    vr = gen.verify_response(bf_specs[0], resp)
    assert vr.correct is False
    assert vr.canary_tripped is True
    assert vr.trip_reason == "memorized_unflipped_template"


def test_hollow_verifier_canary_traps_spammer_rubber_stamp() -> None:
    gen = ChallengeGenerator(validator_secret="sec-hollow", netuid=42)
    # Run across multiple epochs so timeout_spammer hits non-timeout hollow path at least once
    caught_hollow = False
    caught_timeout = False
    spammer = TimeoutSpammerMiner(uid=8, name="spam-01", hotkey="5HmSpam")
    for ep in range(8):
        specs = gen.generate_epoch_batch(
            epoch=ep, block_number=5000 + ep * 360, block_hash=f"0x{ep:04x}", validator_hotkey="5Val", miner_uids=[8], tasks_per_miner=6
        )
        for sp in specs:
            if sp.canary_kind != CanaryKind.HOLLOW_VERIFIER:
                continue
            resp = spammer.forward(sp.synapse)
            vr = gen.verify_response(sp, resp)
            if vr.timed_out:
                caught_timeout = True
            elif vr.canary_tripped and vr.trip_reason == "hollow_rubber_stamp_true":
                caught_hollow = True
    assert caught_hollow is True
    assert caught_timeout is True

    # Malformed untrusted wire JSON (non-dict answer) must never crash verify_response
    hollow_spec = next(
        s
        for s in gen.generate_epoch_batch(
            epoch=1, block_number=5360, block_hash="0x0001", validator_hotkey="5Val", miner_uids=[8], tasks_per_miner=6
        )
        if s.canary_kind == CanaryKind.HOLLOW_VERIFIER
    )
    malformed = hollow_spec.synapse.attach_response(
        miner_hotkey="5HmMalformed",
        answer="not-a-dict",  # type: ignore[arg-type]
        proof_trace="0" * 64,
        latency_ms=12.0,
    )
    vr_bad = gen.verify_response(hollow_spec, malformed)
    assert vr_bad.correct is False
    assert vr_bad.canary_tripped is True
    assert vr_bad.trip_reason == "hollow_verifier_miss"


def test_foreign_salt_echo_proves_and_slashes_entire_colluding_cabal() -> None:
    gen = ChallengeGenerator(validator_secret="sec-cabal", netuid=42)
    specs = gen.generate_epoch_batch(
        epoch=3, block_number=3000, block_hash="0xcc", validator_hotkey="5Val", miner_uids=[0, 5, 6, 7], tasks_per_miner=6
    )
    bus = CabalSharedBus()
    miners = {
        0: HonestSolverMiner(uid=0, name="honest", hotkey="5Hm0"),
        5: ColludingCabalMiner(uid=5, name="cabal-lead", hotkey="5Hm5", shared_bus=bus, is_leader=True),
        6: ColludingCabalMiner(uid=6, name="cabal-echo-1", hotkey="5Hm6", shared_bus=bus, is_leader=False),
        7: ColludingCabalMiner(uid=7, name="cabal-echo-2", hotkey="5Hm7", shared_bus=bus, is_leader=False),
    }

    # Leader solves first, followers echo
    ordered = sorted(specs, key=lambda s: (0 if s.miner_uid == 5 else 1, s.miner_uid))
    responses = {}
    verifications = []
    for sp in ordered:
        resp = miners[sp.miner_uid].forward(sp.synapse)
        responses[sp.task_id] = resp
        verifications.append(gen.verify_response(sp, resp))

    reward_engine = RewardEngine()
    breakdowns, evidence = reward_engine.score_epoch([0, 5, 6, 7], specs, verifications, responses)
    by_uid = {b.miner_uid: b for b in breakdowns}

    assert len(evidence) > 0
    # Honest miner untouched and captures 100% of normalized weight
    assert by_uid[0].collusion_detected is False
    assert by_uid[0].normalized_weight == 1.0
    # ALL THREE cabal members — including cabal-lead (UID 5) — must be flagged and slashed to 0!
    for cabal_uid in (5, 6, 7):
        assert by_uid[cabal_uid].collusion_detected is True
        assert by_uid[cabal_uid].epoch_reward == 0.0
        assert by_uid[cabal_uid].normalized_weight == 0.0


def test_direct_solver_consistency_across_all_three_domains() -> None:
    gen = ChallengeGenerator(validator_secret="sec-all", netuid=42)
    specs = gen.generate_epoch_batch(
        epoch=9, block_number=9000, block_hash="0xdd", validator_hotkey="5Val", miner_uids=[0], tasks_per_miner=6
    )
    for sp in specs:
        ans, trace = solve_challenge(sp.task_kind.value, sp.synapse.challenge_payload)
        assert ans == sp.expected_answer
        assert len(trace) == 64
