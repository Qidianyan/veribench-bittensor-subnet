"""Tests for Bittensor Commit-Reveal v4 (CRv4) Drand Timelock weight sealing."""

from __future__ import annotations

from dataclasses import replace
import pytest

from veribench.commit_reveal import (
    CommitRevealEnabledError,
    CommitRevealEngine,
    CommitVerificationError,
    DrandQuicknetBeacon,
    convert_weights_to_u16,
    u16_to_normalized_float,
)


def test_plaintext_set_weights_rejected_when_crv4_enabled() -> None:
    engine = CommitRevealEngine(netuid=42, reveal_delay_epochs=2, commit_reveal_enabled=True)
    with pytest.raises(CommitRevealEnabledError):
        engine.set_weights_plaintext("5Val01", epoch=0, uids=[0, 1], weights=[0.6, 0.4])


def test_legacy_crv3_version_rejected() -> None:
    engine = CommitRevealEngine(netuid=42, reveal_delay_epochs=2, commit_reveal_enabled=True)
    with pytest.raises(CommitVerificationError):
        engine.commit_timelocked_weights(
            validator_hotkey="5Val01",
            commit_epoch=0,
            uids=[0, 1],
            weights=[0.5, 0.5],
            version=3,
        )


def test_timelock_prevents_premature_decrypt_and_auto_reveals_at_maturity() -> None:
    beacon = DrandQuicknetBeacon("test-drand-seed")
    engine = CommitRevealEngine(netuid=42, reveal_delay_epochs=2, commit_reveal_enabled=True, beacon=beacon)

    commit = engine.commit_timelocked_weights(
        validator_hotkey="5Val01",
        commit_epoch=0,
        uids=[0, 1, 2],
        weights=[0.5, 0.3, 0.2],
        salt_hex="ab" * 16,
    )
    assert commit.version == 4
    assert commit.reveal_epoch == 2

    # Premature decryption at epoch 0 or 1 MUST fail
    beacon.advance_to_epoch(1)
    with pytest.raises(CommitVerificationError):
        engine.verify_and_decrypt_commit(commit)

    # Public revealed weights at epoch 1 MUST NOT expose the sealed commit
    assert engine.auto_reveal_for_epoch(1) == []
    assert engine.get_public_revealed_weights(up_to_epoch=1) == {}

    # At epoch 2, Drand round matures and commit auto-reveals cleanly
    revealed = engine.auto_reveal_for_epoch(2)
    assert len(revealed) == 1
    assert revealed[0].commit_hash == commit.commit_hash
    assert revealed[0].uids == (0, 1, 2)
    assert sum(revealed[0].normalized_weights) == pytest.approx(1.0, abs=1e-5)
    assert revealed[0].normalized_weights[0] == pytest.approx(0.5, abs=1e-4)
    assert engine.pending_count == 0


def test_tampered_commit_hash_or_ciphertext_rejected() -> None:
    beacon = DrandQuicknetBeacon("test-tamper-seed")
    engine = CommitRevealEngine(netuid=42, reveal_delay_epochs=1, commit_reveal_enabled=True, beacon=beacon)
    commit = engine.commit_timelocked_weights(
        validator_hotkey="5Val01",
        commit_epoch=0,
        uids=[0, 1],
        weights=[0.7, 0.3],
        salt_hex="cd" * 16,
    )
    beacon.advance_to_epoch(1)

    bad_hash = replace(commit, commit_hash="0" * 64)
    with pytest.raises(CommitVerificationError):
        engine.verify_and_decrypt_commit(bad_hash)

    flipped_ct = ("00" if commit.ciphertext_hex[:2] != "00" else "ff") + commit.ciphertext_hex[2:]
    bad_ct = replace(commit, ciphertext_hex=flipped_ct)
    with pytest.raises(CommitVerificationError):
        engine.verify_and_decrypt_commit(bad_ct)


def test_u16_quantization_preserves_weight_ratios() -> None:
    uids, u16 = convert_weights_to_u16([0, 1, 2], [0.5, 0.25, 0.0])
    assert uids == [0, 1, 2]
    assert u16[0] == 65535
    assert u16[2] == 0
    restored = u16_to_normalized_float(u16)
    assert restored[0] == pytest.approx(2.0 / 3.0, abs=1e-4)
    assert restored[1] == pytest.approx(1.0 / 3.0, abs=1e-4)
    assert restored[2] == 0.0
