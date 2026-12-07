"""Tests for Bittensor-compliant VeriBenchSynapse protocol & wire integrity."""

from __future__ import annotations

from veribench.challenge import ChallengeGenerator, solve_challenge
from veribench.protocol import VeriBenchSynapse


def test_synapse_request_hash_deterministic_and_tamper_evident() -> None:
    syn = VeriBenchSynapse(
        netuid=42,
        epoch=3,
        block_number=8_589_139,
        block_hash="0xabc123",
        validator_hotkey="5GrVal01",
        miner_uid=0,
        task_id="vb-0003-000-deadbeef",
        task_kind="modular_invariant",
        challenge_payload={"a": 7, "b": 13, "c": 29, "p": 10007, "x0": 42, "steps": 20, "mode": "signed_sum", "instance_tag": "m-1"},
    )
    original_hash = syn.request_hash
    assert original_hash == syn.compute_request_hash()

    ans, trace = solve_challenge(syn.task_kind, syn.challenge_payload)
    syn.attach_response(answer=ans, proof_trace=trace, latency_ms=82.5, miner_hotkey="5HmMin00")
    assert syn.verify_integrity() is True
    assert syn.deserialize() == ans

    # Mutating challenge payload after request_hash was computed must fail integrity
    syn.challenge_payload["steps"] = 1
    assert syn.verify_integrity() is False


def test_synapse_wire_payload_never_leaks_private_canary_or_truth() -> None:
    gen = ChallengeGenerator(validator_secret="unit-test-secret", netuid=42)
    specs = gen.generate_epoch_batch(
        epoch=1,
        block_number=8_589_500,
        block_hash="0xfeedface",
        validator_hotkey="5GrVal01",
        miner_uids=[0, 1],
        tasks_per_miner=6,
    )
    forbidden_keys = {"canary_kind", "is_canary", "expected_answer", "trap_answers", "miner_salt"}
    for sp in specs:
        wire = sp.synapse.to_miner_wire()
        assert forbidden_keys.isdisjoint(wire.keys())
        assert forbidden_keys.isdisjoint(wire["challenge_payload"].keys())


def test_response_digest_detects_answer_tampering() -> None:
    syn = VeriBenchSynapse(
        netuid=42,
        epoch=0,
        block_number=100,
        block_hash="0x01",
        validator_hotkey="5GrVal01",
        miner_uid=2,
        task_id="vb-0000-002-1234",
        task_kind="modular_invariant",
        challenge_payload={"a": 3, "b": 5, "c": 7, "p": 10007, "x0": 11, "steps": 18, "mode": "signed_sum", "instance_tag": "m-2"},
    )
    ans, trace = solve_challenge(syn.task_kind, syn.challenge_payload)
    syn.attach_response(answer=ans, proof_trace=trace, latency_ms=45.0, miner_hotkey="5HmMin02")
    assert syn.verify_integrity() is True

    # Tamper with answer without recomputing response_digest
    syn.answer = {"x_final": 999999, "checksum": 0}
    assert syn.verify_integrity() is False
