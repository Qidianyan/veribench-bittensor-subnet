"""End-to-end adversarial arena tests: 4 attack classes + CRv4 ablation + sleeper betrayal."""

from __future__ import annotations

from veribench.arena import ArenaConfig, run_ablation_suite, run_arena
from veribench.challenge import ChallengeGenerator
from veribench.miner import HonestSolverMiner, MemorizerMiner
from veribench.reward import RewardEngine


def test_honest_miners_capture_over_95_pct_and_all_four_attacks_slashed_to_zero() -> None:
    res = run_arena(ArenaConfig(epochs=24, reveal_delay_epochs=2, commit_reveal_enabled=True))
    kpis = res["kpis"]
    archetypes = {a["archetype"]: a for a in res["archetypes"]}

    assert kpis["honest_emission_share_pct"] >= 95.0
    assert kpis["attacker_emission_share_pct"] <= 0.5

    for attack_class in ("weight_copier", "memorizer", "colluding_cabal", "timeout_spammer"):
        assert attack_class in archetypes
        assert archetypes[attack_class]["emission_share_pct"] <= 0.1

    # Verify cabal leader specifically was also slashed to 0% (Foreign-Salt Echo Proof!)
    miners_by_name = {m["name"]: m for m in res["miners"]}
    assert miners_by_name["cabal-lead"]["emission_share_pct"] == 0.0
    assert miners_by_name["cabal-lead"]["collusion_flags"] > 0
    assert kpis["canaries_tripped"] > 0
    assert kpis["collusion_slashes"] > 0


def test_crv4_timelock_ablation_penalizes_weight_copier_validator() -> None:
    ablation = run_ablation_suite(epochs=24)
    cr_on_eff = ablation["crv4_enabled"]["kpis"]["copier_validator_efficiency_pct"]
    cr_off_eff = ablation["crv4_disabled_baseline"]["copier_validator_efficiency_pct"]

    # Without CRv4, lazy copier achieves near-100% free-rider yield
    assert cr_off_eff >= 95.0
    # With CRv4 Timelock ON (delay=2), copier yield drops sharply (>30% penalty!)
    assert cr_on_eff <= 70.0
    assert (cr_off_eff - cr_on_eff) >= 30.0


def test_sleeper_attacker_turning_malicious_mid_run_is_slashed_immediately() -> None:
    gen = ChallengeGenerator(validator_secret="sec-sleeper", netuid=42)
    reward_engine = RewardEngine()
    honest = HonestSolverMiner(uid=0, name="honest-0", hotkey="5Hm0")
    sleeper_honest = HonestSolverMiner(uid=1, name="sleeper-1", hotkey="5Hm1")
    sleeper_evil = MemorizerMiner(uid=1, name="sleeper-1", hotkey="5Hm1")

    # Epochs 0..5: sleeper acts 100% honestly and builds high EMA score
    for ep in range(6):
        specs = gen.generate_epoch_batch(ep, 1000 + ep * 360, f"0x{ep:02x}", "5Val0", [0, 1])
        responses = {}
        verifs = []
        for sp in specs:
            miner = honest if sp.miner_uid == 0 else sleeper_honest
            resp = miner.forward(sp.synapse)
            responses[sp.task_id] = resp
            verifs.append(gen.verify_response(sp, resp))
        bds, _ = reward_engine.score_epoch([0, 1], specs, verifs, responses)
    pre_betrayal_ema = {b.miner_uid: b.ema_score for b in bds}[1]
    assert pre_betrayal_ema > 0.4

    # Epoch 6: sleeper switches to memorizer lookup -> canary trip slashes EMA by >= 95% instantly!
    specs6 = gen.generate_epoch_batch(6, 4000, "0x06", "5Val0", [0, 1])
    responses6 = {}
    verifs6 = []
    for sp in specs6:
        miner = honest if sp.miner_uid == 0 else sleeper_evil
        resp = miner.forward(sp.synapse)
        responses6[sp.task_id] = resp
        verifs6.append(gen.verify_response(sp, resp))
    bds6, _ = reward_engine.score_epoch([0, 1], specs6, verifs6, responses6)
    by_uid6 = {b.miner_uid: b for b in bds6}

    assert by_uid6[1].canaries_tripped >= 1
    assert by_uid6[1].epoch_reward == 0.0
    assert by_uid6[1].ema_score <= pre_betrayal_ema * 0.06
    assert by_uid6[0].normalized_weight >= 0.94
