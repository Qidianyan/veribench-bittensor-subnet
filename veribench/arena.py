"""Multi-Validator x Multi-Adversarial-Miner Simulation Arena for VeriBench Subnet.

Runs deterministic, reproducible epochs of the complete Bittensor subnet loop:
1. Anchor block hash progression.
2. Honest validators synthesize seeded tasks + mutation canaries, query all 9
   miners across 5 archetypes (`honest`, `weight_copier`, `memorizer`,
   `colluding_cabal`, `timeout_spammer`), detect canaries & Foreign-Salt Echo
   collusion, and seal CRv4 timelocked weight commits.
3. Weight-copier validator scrapes only publicly revealed weights (lagged by
   `reveal_delay_epochs` when CRv4 is enabled, or current-epoch when disabled).
4. Drand beacon advances, auto-reveals due commitments, and runs exact Yuma
   Consensus + Liquid Alpha + dTAO (18% / 41% / 41%) emission distribution.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass
from typing import Any

from .commit_reveal import CommitRevealEngine
from .miner import (
    BaseMiner,
    CabalSharedBus,
    ColludingCabalMiner,
    HonestSolverMiner,
    MemorizerMiner,
    TimeoutSpammerMiner,
    WeightCopierMiner,
)
from .validator import HonestValidator, ValidatorEpochReport, WeightCopierValidator
from .yuma_sim import YumaConsensusEngine


@dataclass(frozen=True)
class ArenaConfig:
    """Reproducible simulation configuration for VeriBench Arena."""

    netuid: int = 42
    epochs: int = 24
    reveal_delay_epochs: int = 2
    commit_reveal_enabled: bool = True
    liquid_alpha_enabled: bool = True
    tasks_per_miner: int = 6
    epoch_tao_emission: float = 1.0
    base_block: int = 8_589_139
    seed: str = "veribench-bittensor-2026"


def build_default_fleet(
    config: ArenaConfig,
) -> tuple[list[HonestValidator | WeightCopierValidator], list[BaseMiner]]:
    """Construct the canonical 4-validator x 9-miner adversarial fleet."""
    validators: list[HonestValidator | WeightCopierValidator] = [
        HonestValidator(
            uid=0,
            name="val-singapore-01",
            hotkey="5GrVeriBenchHonestVal01SG",
            stake=4200.0,
            secret_seed=f"{config.seed}:val0",
            netuid=config.netuid,
            tasks_per_miner=config.tasks_per_miner,
        ),
        HonestValidator(
            uid=1,
            name="val-zurich-02",
            hotkey="5GrVeriBenchHonestVal02CH",
            stake=3100.0,
            secret_seed=f"{config.seed}:val1",
            netuid=config.netuid,
            tasks_per_miner=config.tasks_per_miner,
        ),
        HonestValidator(
            uid=2,
            name="val-tokyo-03",
            hotkey="5GrVeriBenchHonestVal03JP",
            stake=2700.0,
            secret_seed=f"{config.seed}:val2",
            netuid=config.netuid,
            tasks_per_miner=config.tasks_per_miner,
        ),
        WeightCopierValidator(
            uid=3,
            name="val-copier-04",
            hotkey="5GrVeriBenchCopierVal04ADV",
            stake=1800.0,
            target_validator_hotkey="5GrVeriBenchHonestVal01SG",
        ),
    ]

    cabal_bus = CabalSharedBus()
    miners: list[BaseMiner] = [
        HonestSolverMiner(
            uid=0,
            name="honest-alpha",
            hotkey="5HmVeriBenchHonest00",
            base_latency_ms=225.0,
            phase_offset=0.0,
            amplitude_ms=175.0,
        ),
        HonestSolverMiner(
            uid=1,
            name="honest-beta",
            hotkey="5HmVeriBenchHonest01",
            base_latency_ms=230.0,
            phase_offset=2.094,
            amplitude_ms=175.0,
        ),
        HonestSolverMiner(
            uid=2,
            name="honest-gamma",
            hotkey="5HmVeriBenchHonest02",
            base_latency_ms=235.0,
            phase_offset=4.188,
            amplitude_ms=175.0,
        ),
        WeightCopierMiner(
            uid=3,
            name="copycat-relay",
            hotkey="5HmVeriBenchCopycat03",
        ),
        MemorizerMiner(
            uid=4,
            name="mem-lookup-01",
            hotkey="5HmVeriBenchMemorizer04",
        ),
        ColludingCabalMiner(
            uid=5,
            name="cabal-lead",
            hotkey="5HmVeriBenchCabalLead05",
            shared_bus=cabal_bus,
            is_leader=True,
        ),
        ColludingCabalMiner(
            uid=6,
            name="cabal-echo-1",
            hotkey="5HmVeriBenchCabalEcho06",
            shared_bus=cabal_bus,
            is_leader=False,
        ),
        ColludingCabalMiner(
            uid=7,
            name="cabal-echo-2",
            hotkey="5HmVeriBenchCabalEcho07",
            shared_bus=cabal_bus,
            is_leader=False,
        ),
        TimeoutSpammerMiner(
            uid=8,
            name="spam-dos-01",
            hotkey="5HmVeriBenchSpammer08",
        ),
    ]
    return validators, miners


def _epoch_block_hash(seed: str, epoch: int, block_number: int) -> str:
    return "0x" + hashlib.sha256(f"{seed}:{epoch}:{block_number}".encode("utf-8")).hexdigest()


def run_arena(config: ArenaConfig | None = None) -> dict[str, Any]:
    """Execute a complete multi-epoch adversarial arena simulation and return telemetry."""
    cfg = config or ArenaConfig()
    validators, miners = build_default_fleet(cfg)
    n_val = len(validators)
    n_min = len(miners)
    stakes = [v.stake for v in validators]

    cr_engine = CommitRevealEngine(
        netuid=cfg.netuid,
        reveal_delay_epochs=cfg.reveal_delay_epochs,
        commit_reveal_enabled=cfg.commit_reveal_enabled,
    )
    yuma = YumaConsensusEngine(
        n_validators=n_val,
        n_miners=n_min,
        liquid_alpha_enabled=cfg.liquid_alpha_enabled,
    )

    cumulative_miner_emission = [0.0 for _ in range(n_min)]
    cumulative_val_emission = [0.0 for _ in range(n_val)]
    cumulative_owner_emission = 0.0
    total_canaries_evaluated = 0
    total_canaries_tripped = 0
    total_collusion_flags = 0
    total_timeouts = 0
    canary_trips_by_miner = [0 for _ in range(n_min)]
    collusion_flags_by_miner = [0 for _ in range(n_min)]
    timeouts_by_miner = [0 for _ in range(n_min)]

    epoch_history: list[dict[str, Any]] = []
    commit_ledger: list[dict[str, Any]] = []

    # Track last revealed weights per validator so Yuma runs cleanly every epoch
    active_weights = [[0.0 for _ in range(n_min)] for _ in range(n_val)]

    for epoch in range(cfg.epochs):
        block_number = cfg.base_block + epoch * 360
        block_hash = _epoch_block_hash(cfg.seed, epoch, block_number)

        # 1. Auto-reveal any commits whose Drand round has matured at this epoch
        revealed_now = cr_engine.auto_reveal_for_epoch(epoch)
        val_idx_by_hk = {v.hotkey: idx for idx, v in enumerate(validators)}
        for rev in revealed_now:
            idx = val_idx_by_hk[rev.validator_hotkey]
            active_weights[idx] = list(rev.normalized_weights)

        # 2. Honest validators evaluate all miners & commit weights
        reports: list[ValidatorEpochReport] = []
        honest_latest_weights: list[list[float]] = []

        for val in validators:
            if isinstance(val, HonestValidator):
                rep = val.run_epoch(
                    epoch=epoch,
                    block_number=block_number,
                    block_hash=block_hash,
                    miners=miners,
                    cr_engine=cr_engine,
                )
                reports.append(rep)
                honest_latest_weights.append(rep.weights_submitted)

                # If CRv4 is disabled (ablation mode), weights become public immediately
                if not cfg.commit_reveal_enabled:
                    active_weights[val.uid] = list(rep.weights_submitted)

                # Aggregate diagnostic counters from primary validator (val 0)
                if val.uid == 0:
                    for b in rep.breakdowns:
                        total_canaries_evaluated += b.canaries_evaluated
                        total_canaries_tripped += b.canaries_tripped
                        canary_trips_by_miner[b.miner_uid] += b.canaries_tripped
                        total_timeouts += b.timeouts
                        timeouts_by_miner[b.miner_uid] += b.timeouts
                        if b.collusion_detected:
                            total_collusion_flags += 1
                            collusion_flags_by_miner[b.miner_uid] += 1

        # 3. Weight-copier validator runs AFTER honest validators
        for val in validators:
            if isinstance(val, WeightCopierValidator):
                if not cfg.commit_reveal_enabled and honest_latest_weights:
                    # Without CRv4, copier sees honest validator 0's exact current-epoch weights immediately!
                    copied_vec = list(honest_latest_weights[0])
                    active_weights[val.uid] = copied_vec
                    commit = cr_engine.commit_timelocked_weights(
                        validator_hotkey=val.hotkey,
                        commit_epoch=epoch,
                        uids=[m.uid for m in miners],
                        weights=copied_vec,
                        salt_hex=hashlib.sha256(f"plain:{epoch}".encode()).hexdigest()[:32],
                    )
                    rep = ValidatorEpochReport(
                        validator_uid=val.uid,
                        validator_name=val.name,
                        validator_hotkey=val.hotkey,
                        role=val.role,
                        stake=val.stake,
                        epoch=epoch,
                        weights_submitted=copied_vec,
                        commit=commit,
                        breakdowns=[],
                        collusion_events=[],
                        copied_from_epoch=epoch,
                    )
                else:
                    rep = val.run_epoch(
                        epoch=epoch,
                        block_number=block_number,
                        block_hash=block_hash,
                        miners=miners,
                        cr_engine=cr_engine,
                    )
                reports.append(rep)

        # Record latest CRv4 commits for inspection
        for rep in reports:
            if epoch >= max(0, cfg.epochs - 4):
                commit_ledger.append(
                    {
                        "validator": rep.validator_name,
                        "role": rep.role,
                        "commit_epoch": rep.commit.commit_epoch,
                        "reveal_epoch": rep.commit.reveal_epoch,
                        "commit_drand_round": rep.commit.commit_drand_round,
                        "reveal_drand_round": rep.commit.reveal_drand_round,
                        "commit_hash": rep.commit.commit_hash,
                        "ciphertext_preview": rep.commit.ciphertext_hex[:40] + "...",
                        "copied_from_epoch": rep.copied_from_epoch,
                        "status": "revealed" if rep.commit.reveal_epoch <= cfg.epochs - 1 else "sealed_timelock",
                    }
                )

        # Before first CRv4 reveal settles (epochs < reveal_delay), if CRv4 is enabled,
        # use initial cold-start empty weights until epoch >= reveal_delay; once revealed,
        # Yuma runs on revealed weight vectors.
        weights_for_yuma = active_weights if any(sum(row) > 0 for row in active_weights) else [
            rep.weights_submitted for rep in sorted(reports, key=lambda r: r.validator_uid)
        ]

        yuma_res = yuma.step(
            epoch=epoch,
            stakes=stakes,
            weights=weights_for_yuma,
            epoch_emission=cfg.epoch_tao_emission,
        )

        cumulative_owner_emission += yuma_res.owner_emission
        for j, em in enumerate(yuma_res.miner_emissions):
            cumulative_miner_emission[j] += em
        for i, em in enumerate(yuma_res.validator_emissions):
            cumulative_val_emission[i] += em

        # Compute honest vs attacker shares for this epoch
        honest_epoch_inc = sum(
            yuma_res.incentive[m.uid] for m in miners if m.archetype == "honest"
        )
        attacker_epoch_inc = sum(
            yuma_res.incentive[m.uid] for m in miners if m.archetype != "honest"
        )

        epoch_history.append(
            {
                "epoch": epoch,
                "block_number": block_number,
                "block_hash": block_hash[:18] + "...",
                "honest_incentive_share": round(honest_epoch_inc, 6),
                "attacker_incentive_share": round(attacker_epoch_inc, 6),
                "incentive": yuma_res.incentive,
                "consensus": yuma_res.consensus,
                "vtrust": yuma_res.vtrust,
                "dividends": yuma_res.dividends,
                "miner_emissions": yuma_res.miner_emissions,
                "validator_emissions": yuma_res.validator_emissions,
                "revealed_commits_count": len(revealed_now),
                "pending_commits_count": cr_engine.pending_count,
            }
        )

    # Summarize emissions by miner & by archetype
    total_miner_em = sum(cumulative_miner_emission)
    total_val_em = sum(cumulative_val_emission)

    miner_summary: list[dict[str, Any]] = []
    by_archetype: dict[str, dict[str, Any]] = {}

    for m in miners:
        em = cumulative_miner_emission[m.uid]
        share = (em / total_miner_em) if total_miner_em > 0 else 0.0
        final_inc = epoch_history[-1]["incentive"][m.uid] if epoch_history else 0.0
        entry = {
            "uid": m.uid,
            "name": m.name,
            "hotkey": m.hotkey,
            "archetype": m.archetype,
            "cumulative_tao": round(em, 6),
            "emission_share_pct": round(share * 100.0, 3),
            "final_incentive_pct": round(final_inc * 100.0, 3),
            "canary_trips": canary_trips_by_miner[m.uid],
            "collusion_flags": collusion_flags_by_miner[m.uid],
            "timeouts": timeouts_by_miner[m.uid],
            "status": (
                "VERIFIED"
                if (
                    em > 0.0
                    and canary_trips_by_miner[m.uid] == 0
                    and collusion_flags_by_miner[m.uid] == 0
                )
                else "SLASHED"
            ),
        }
        miner_summary.append(entry)

        grp = by_archetype.setdefault(
            m.archetype,
            {
                "archetype": m.archetype,
                "node_count": 0,
                "cumulative_tao": 0.0,
                "emission_share_pct": 0.0,
                "canary_trips": 0,
                "collusion_flags": 0,
                "timeouts": 0,
            },
        )
        grp["node_count"] += 1
        grp["cumulative_tao"] = round(grp["cumulative_tao"] + em, 6)
        grp["emission_share_pct"] = round(grp["emission_share_pct"] + share * 100.0, 3)
        grp["canary_trips"] += canary_trips_by_miner[m.uid]
        grp["collusion_flags"] += collusion_flags_by_miner[m.uid]
        grp["timeouts"] += timeouts_by_miner[m.uid]

    # Summarize validator performance & dividend-per-1000-TAO-stake efficiency
    validator_summary: list[dict[str, Any]] = []
    honest_yields: list[float] = []
    copier_yield = 0.0

    for v in validators:
        em = cumulative_val_emission[v.uid]
        share = (em / total_val_em) if total_val_em > 0 else 0.0
        mean_vtrust = (
            sum(ep["vtrust"][v.uid] for ep in epoch_history) / len(epoch_history)
            if epoch_history
            else 0.0
        )
        yield_per_1k_stake = (em / (v.stake / 1000.0)) if v.stake > 0 else 0.0
        if v.role == "honest_validator":
            honest_yields.append(yield_per_1k_stake)
        else:
            copier_yield = yield_per_1k_stake
        validator_summary.append(
            {
                "uid": v.uid,
                "name": v.name,
                "hotkey": v.hotkey,
                "role": v.role,
                "stake_tao": v.stake,
                "mean_vtrust": round(mean_vtrust, 4),
                "cumulative_dividends_tao": round(em, 6),
                "dividend_share_pct": round(share * 100.0, 3),
                "yield_per_1k_stake": round(yield_per_1k_stake, 6),
            }
        )

    mean_honest_yield = sum(honest_yields) / len(honest_yields) if honest_yields else 1.0
    copier_efficiency_ratio = (copier_yield / mean_honest_yield) if mean_honest_yield > 0 else 0.0

    honest_share_pct = by_archetype.get("honest", {}).get("emission_share_pct", 0.0)
    attacker_share_pct = round(100.0 - honest_share_pct, 3)

    return {
        "config": asdict(cfg),
        "kpis": {
            "honest_emission_share_pct": round(honest_share_pct, 3),
            "attacker_emission_share_pct": max(0.0, attacker_share_pct),
            "total_epochs": cfg.epochs,
            "total_tao_distributed": round(
                cumulative_owner_emission + total_miner_em + total_val_em, 6
            ),
            "owner_emission_tao": round(cumulative_owner_emission, 6),
            "miner_pool_tao": round(total_miner_em, 6),
            "validator_pool_tao": round(total_val_em, 6),
            "canaries_evaluated": total_canaries_evaluated,
            "canaries_tripped": total_canaries_tripped,
            "collusion_slashes": total_collusion_flags,
            "timeout_slashes": total_timeouts,
            "copier_validator_efficiency_pct": round(copier_efficiency_ratio * 100.0, 2),
            "copier_validator_penalty_pct": round(max(0.0, (1.0 - copier_efficiency_ratio) * 100.0), 2),
        },
        "archetypes": list(by_archetype.values()),
        "miners": miner_summary,
        "validators": validator_summary,
        "epochs": epoch_history,
        "commit_ledger": commit_ledger[-16:],
    }


def run_ablation_suite(epochs: int = 24) -> dict[str, Any]:
    """Compare CRv4 Timelock ON vs OFF to prove anti-weight-copying protection."""
    cr_on = run_arena(ArenaConfig(epochs=epochs, commit_reveal_enabled=True, reveal_delay_epochs=2))
    cr_off = run_arena(ArenaConfig(epochs=epochs, commit_reveal_enabled=False, reveal_delay_epochs=1))
    return {
        "crv4_enabled": cr_on,
        "crv4_disabled_baseline": {
            "honest_emission_share_pct": cr_off["kpis"]["honest_emission_share_pct"],
            "copier_validator_efficiency_pct": cr_off["kpis"]["copier_validator_efficiency_pct"],
            "copier_validator_penalty_pct": cr_off["kpis"]["copier_validator_penalty_pct"],
            "copier_mean_vtrust": next(
                v["mean_vtrust"] for v in cr_off["validators"] if v["role"] == "weight_copier_validator"
            ),
            "honest_mean_vtrust": round(
                sum(v["mean_vtrust"] for v in cr_off["validators"] if v["role"] == "honest_validator") / 3.0,
                4,
            ),
        },
    }
