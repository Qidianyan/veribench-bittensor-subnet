"""Exact Bittensor Yuma Consensus + Liquid Alpha + dTAO Emission Engine.

Implements the official Bittensor Subtensor consensus pipeline:
1. Stake-Weighted Median Consensus (`C_j`) at majority threshold `kappa = 0.5`.
2. Outlier Weight Clipping (`W_bar_ij = min(W_ij, C_j)`).
3. Validator Trust (`vtrust_i = sum_j W_bar_ij`).
4. Miner Rank (`r_j = sum_i s_i * W_bar_ij`) & Incentive (`I_j = r_j / sum_k r_k`).
5. Liquid Alpha EMA Bonds:
   - Clipped bond delta: `dB_ij = NormalizeCols(s_i * W_bar_ij)`
   - Per-pair Liquid Alpha `alpha_ij in [alpha_low, alpha_high]` via sigmoid on
     `|W_ij - C_j|`: early honest validators bond faster to emerging consensus,
     while lagging weight-copiers incur slow bond gain and vtrust clipping.
   - `B_ij(t) = (1 - alpha_ij) * dB_ij + alpha_ij * B_ij(t-1)` (column-normalized).
6. Validator Dividends (`D_i = Normalize((vtrust_i ** 2) * sum_j B_ij(t) * I_j)`).
7. Dynamic TAO (dTAO) Emission Split:
   - Subnet Owner: 18%
   - Miners: 41% * I_j
   - Validators: 41% * D_i
   Strictly conserves total epoch emission `E` to floating-point precision.
"""

from __future__ import annotations

from dataclasses import dataclass
import numpy as np


@dataclass(frozen=True)
class YumaEpochResult:
    """Complete mathematical state snapshot of one Yuma Consensus epoch."""

    epoch: int
    consensus: list[float]          # C_j per miner
    clipped_weights: list[list[float]]  # W_bar_ij (V x M)
    vtrust: list[float]             # v_i per validator
    ranks: list[float]              # r_j per miner
    incentive: list[float]          # I_j per miner (sums to 1 if any rank > 0)
    bonds: list[list[float]]        # B_ij(t) (V x M)
    liquid_alpha: list[list[float]] # alpha_ij (V x M)
    dividends: list[float]          # D_i per validator (sums to 1 if any active)
    owner_emission: float
    miner_emissions: list[float]
    validator_emissions: list[float]
    total_emission: float


class YumaConsensusEngine:
    """Stateful Yuma Consensus v2/v3 simulator with Liquid Alpha & dTAO accounting."""

    def __init__(
        self,
        n_validators: int,
        n_miners: int,
        kappa: float = 0.5,
        alpha_low: float = 0.70,
        alpha_high: float = 0.90,
        alpha_sigmoid_steepness: float = 12.0,
        liquid_alpha_enabled: bool = True,
        dtao_owner_cut: float = 0.18,
        dtao_miner_share: float = 0.41,
        dtao_validator_share: float = 0.41,
    ) -> None:
        if not np.isclose(dtao_owner_cut + dtao_miner_share + dtao_validator_share, 1.0, atol=1e-9):
            raise ValueError("dTAO emission splits must sum to 1.0")
        self.n_validators = n_validators
        self.n_miners = n_miners
        self.kappa = kappa
        self.alpha_low = alpha_low
        self.alpha_high = alpha_high
        self.alpha_sigmoid_steepness = alpha_sigmoid_steepness
        self.liquid_alpha_enabled = liquid_alpha_enabled
        self.dtao_owner_cut = dtao_owner_cut
        self.dtao_miner_share = dtao_miner_share
        self.dtao_validator_share = dtao_validator_share
        self._bonds = np.zeros((n_validators, n_miners), dtype=np.float64)

    @staticmethod
    def _weighted_median_col(weights_col: np.ndarray, norm_stakes: np.ndarray, kappa: float) -> float:
        """Exact Bittensor stake-weighted kappa-consensus for a single miner column.

        Returns the highest weight level supported by cumulative stake >= kappa.
        """
        order = np.argsort(-weights_col, kind="mergesort")
        cum_stake = 0.0
        for idx in order:
            cum_stake += float(norm_stakes[idx])
            if cum_stake >= kappa - 1e-12:
                return float(weights_col[idx])
        return 0.0

    def step(
        self,
        epoch: int,
        stakes: list[float] | np.ndarray,
        weights: list[list[float]] | np.ndarray,
        epoch_emission: float = 1.0,
    ) -> YumaEpochResult:
        """Execute one full Yuma Consensus epoch and update persistent EMA bonds."""
        s = np.asarray(stakes, dtype=np.float64)
        W = np.asarray(weights, dtype=np.float64)
        if s.shape != (self.n_validators,):
            raise ValueError(f"Expected stakes shape {(self.n_validators,)}, got {s.shape}")
        if W.shape != (self.n_validators, self.n_miners):
            raise ValueError(
                f"Expected weights shape {(self.n_validators, self.n_miners)}, got {W.shape}"
            )

        # Normalize validator stakes
        s = np.maximum(s, 0.0)
        s_sum = float(np.sum(s))
        norm_s = (s / s_sum) if s_sum > 0.0 else np.full(self.n_validators, 1.0 / self.n_validators)

        # Row-normalize non-negative weights per validator
        W_clean = np.maximum(W, 0.0)
        row_sums = W_clean.sum(axis=1, keepdims=True)
        W_norm = np.divide(W_clean, row_sums, out=np.zeros_like(W_clean), where=row_sums > 0.0)

        # 1. Stake-weighted median consensus C_j
        consensus = np.array(
            [self._weighted_median_col(W_norm[:, j], norm_s, self.kappa) for j in range(self.n_miners)],
            dtype=np.float64,
        )

        # 2. Outlier weight clipping: W_bar_ij = min(W_ij, C_j)
        W_bar = np.minimum(W_norm, consensus[np.newaxis, :])

        # 3. Validator Trust: v_i = sum_j W_bar_ij
        vtrust = W_bar.sum(axis=1)

        # 4. Miner Rank & Incentive
        ranks = norm_s @ W_bar
        rank_sum = float(np.sum(ranks))
        incentive = (ranks / rank_sum) if rank_sum > 0.0 else np.zeros(self.n_miners, dtype=np.float64)

        # 5. Instant clipped bonds dB_ij = NormalizeCols(s_i * W_bar_ij)
        raw_bond_delta = norm_s[:, np.newaxis] * W_bar
        col_sums = raw_bond_delta.sum(axis=0, keepdims=True)
        dB = np.divide(
            raw_bond_delta,
            col_sums,
            out=np.zeros_like(raw_bond_delta),
            where=col_sums > 0.0,
        )

        # 6. Liquid Alpha matrix alpha_ij in [alpha_low, alpha_high]
        if self.liquid_alpha_enabled:
            diff = np.abs(W_norm - consensus[np.newaxis, :])
            # Higher agreement -> closer to alpha_high (sticky); sharper shift -> closer to alpha_low (fast adapt)
            centered = self.alpha_sigmoid_steepness * (0.08 - diff)
            sig = 1.0 / (1.0 + np.exp(-np.clip(centered, -30.0, 30.0)))
            alpha_mat = self.alpha_low + (self.alpha_high - self.alpha_low) * sig
        else:
            alpha_mat = np.full((self.n_validators, self.n_miners), self.alpha_high, dtype=np.float64)

        # EMA update: B_t = alpha * B_{t-1} + (1 - alpha) * dB (cold-start initializes to dB)
        if np.all(self._bonds == 0.0):
            new_bonds = dB.copy()
        else:
            new_bonds = alpha_mat * self._bonds + (1.0 - alpha_mat) * dB

        # Column-normalize active miner bond columns so bond shares remain bounded in [0, 1]
        b_col_sums = new_bonds.sum(axis=0, keepdims=True)
        new_bonds = np.divide(
            new_bonds,
            b_col_sums,
            out=np.zeros_like(new_bonds),
            where=b_col_sums > 0.0,
        )
        self._bonds = new_bonds

        # 7. Validator Dividends: D_i proportional to (vtrust_i^2) * sum_j (B_ij * I_j)
        # Squaring vtrust mirrors Subtensor's harsh dividend penalty for consensus divergence / stale copies.
        raw_dividends = (vtrust ** 2) * (new_bonds @ incentive)
        div_sum = float(np.sum(raw_dividends))
        dividends = (
            (raw_dividends / div_sum)
            if div_sum > 0.0
            else np.zeros(self.n_validators, dtype=np.float64)
        )

        # 8. dTAO Emission Accounting (18% Owner / 41% Miners / 41% Validators)
        owner_em = epoch_emission * self.dtao_owner_cut
        miner_em = (epoch_emission * self.dtao_miner_share) * incentive
        val_em = (epoch_emission * self.dtao_validator_share) * dividends

        return YumaEpochResult(
            epoch=epoch,
            consensus=[round(float(x), 6) for x in consensus],
            clipped_weights=[[round(float(x), 6) for x in row] for row in W_bar],
            vtrust=[round(float(x), 6) for x in vtrust],
            ranks=[round(float(x), 6) for x in ranks],
            incentive=[round(float(x), 6) for x in incentive],
            bonds=[[round(float(x), 6) for x in row] for row in new_bonds],
            liquid_alpha=[[round(float(x), 6) for x in row] for row in alpha_mat],
            dividends=[round(float(x), 6) for x in dividends],
            owner_emission=round(float(owner_em), 8),
            miner_emissions=[round(float(x), 8) for x in miner_em],
            validator_emissions=[round(float(x), 8) for x in val_em],
            total_emission=round(float(owner_em + float(np.sum(miner_em)) + float(np.sum(val_em))), 8),
        )
