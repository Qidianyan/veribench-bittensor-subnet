"""Tests for exact Bittensor Yuma Consensus, Liquid Alpha, and dTAO accounting."""

from __future__ import annotations

import pytest
from veribench.yuma_sim import YumaConsensusEngine


def test_yuma_consensus_clips_rogue_minority_validator_and_conserves_dtao() -> None:
    engine = YumaConsensusEngine(n_validators=3, n_miners=3, kappa=0.5)
    stakes = [4500.0, 3500.0, 2000.0]  # First 2 honest validators hold 80% > kappa=0.5
    # Rogue validator 2 tries to push 100% weight to attacker miner 2
    weights = [
        [0.6, 0.4, 0.0],
        [0.5, 0.5, 0.0],
        [0.0, 0.0, 1.0],
    ]
    res = engine.step(epoch=0, stakes=stakes, weights=weights, epoch_emission=2.5)

    # Attacker miner 2 has stake-weighted consensus = 0.0, so rogue weight is clipped to 0!
    assert res.consensus[2] == 0.0
    assert res.incentive[2] == 0.0
    assert res.miner_emissions[2] == 0.0

    # Rogue validator's vtrust collapses to 0.0 -> zero dividends!
    assert res.vtrust[2] == 0.0
    assert res.dividends[2] == 0.0
    assert res.validator_emissions[2] == 0.0

    # Exact dTAO 18% / 41% / 41% conservation
    assert res.owner_emission == pytest.approx(2.5 * 0.18, abs=1e-6)
    assert sum(res.miner_emissions) == pytest.approx(2.5 * 0.41, abs=1e-6)
    assert sum(res.validator_emissions) == pytest.approx(2.5 * 0.41, abs=1e-6)
    assert res.total_emission == pytest.approx(2.5, abs=1e-6)


def test_liquid_alpha_bounds_and_ema_bond_convergence() -> None:
    engine = YumaConsensusEngine(
        n_validators=2,
        n_miners=2,
        alpha_low=0.70,
        alpha_high=0.90,
        liquid_alpha_enabled=True,
    )
    stakes = [6000.0, 4000.0]
    for ep in range(10):
        res = engine.step(
            epoch=ep,
            stakes=stakes,
            weights=[[0.7, 0.3], [0.7, 0.3]],
            epoch_emission=1.0,
        )
        for row in res.liquid_alpha:
            for a in row:
                assert 0.70 <= a <= 0.90
    # Bonds should converge cleanly to proportional stakes (0.6 / 0.4)
    assert res.bonds[0][0] == pytest.approx(0.6, abs=1e-3)
    assert res.bonds[1][0] == pytest.approx(0.4, abs=1e-3)
    assert sum(res.incentive) == pytest.approx(1.0, abs=1e-5)
    assert sum(res.dividends) == pytest.approx(1.0, abs=1e-5)


def test_yuma_rejects_invalid_dtao_splits() -> None:
    with pytest.raises(ValueError):
        YumaConsensusEngine(n_validators=2, n_miners=2, dtao_owner_cut=0.5, dtao_miner_share=0.5, dtao_validator_share=0.5)
