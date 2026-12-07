/** Typed REST client for VeriBench Subnet local Telemetry API. */

export interface MinerSummary {
  uid: number;
  name: string;
  hotkey: string;
  archetype: string;
  cumulative_tao: number;
  emission_share_pct: number;
  final_incentive_pct: number;
  canary_trips: number;
  collusion_flags: number;
  timeouts: number;
  status: string;
}

export interface ValidatorSummary {
  uid: number;
  name: string;
  hotkey: string;
  role: string;
  stake_tao: number;
  mean_vtrust: number;
  cumulative_dividends_tao: number;
  dividend_share_pct: number;
  yield_per_1k_stake: number;
}

export interface EpochSnapshot {
  epoch: number;
  block_number: number;
  block_hash: string;
  honest_incentive_share: number;
  attacker_incentive_share: number;
  incentive: number[];
  consensus: number[];
  vtrust: number[];
  dividends: number[];
  miner_emissions: number[];
  validator_emissions: number[];
  revealed_commits_count: number;
  pending_commits_count: number;
}

export interface ArenaResult {
  config: {
    netuid: number;
    epochs: number;
    reveal_delay_epochs: number;
    commit_reveal_enabled: boolean;
    liquid_alpha_enabled: boolean;
    seed: string;
  };
  kpis: {
    honest_emission_share_pct: number;
    attacker_emission_share_pct: number;
    total_epochs: number;
    total_tao_distributed: number;
    owner_emission_tao: number;
    miner_pool_tao: number;
    validator_pool_tao: number;
    canaries_evaluated: number;
    canaries_tripped: number;
    collusion_slashes: number;
    timeout_slashes: number;
    copier_validator_efficiency_pct: number;
    copier_validator_penalty_pct: number;
  };
  miners: MinerSummary[];
  validators: ValidatorSummary[];
  epochs: EpochSnapshot[];
}

export interface ArenaPayload {
  crv4_enabled: ArenaResult;
  crv4_disabled_baseline: {
    honest_emission_share_pct: number;
    copier_validator_efficiency_pct: number;
    copier_validator_penalty_pct: number;
    copier_mean_vtrust: number;
    honest_mean_vtrust: number;
  };
}

export interface PreflightResult {
  endpoint: string;
  reachable: boolean;
  latency_ms: number;
  chain: string;
  spec_name: string;
  spec_version: number;
  block_number: number;
  parent_hash: string;
  peers: number;
  is_syncing: boolean;
  error: string;
}

export interface Crv4VerifyResult {
  ok: boolean;
  commit: {
    version: number;
    netuid: number;
    validator_hotkey: string;
    commit_epoch: number;
    reveal_epoch: number;
    commit_drand_round: number;
    reveal_drand_round: number;
    commit_hash: string;
    ciphertext_hex: string;
  };
  proofs: {
    premature_decrypt_rejected: boolean;
    premature_error: string;
    tampered_hash_rejected: boolean;
    tampered_error: string;
    valid_reveal_verified: boolean;
  };
  revealed: {
    uids: number[];
    u16_weights: number[];
    normalized_weights: number[];
    salt_hex: string;
  };
}

export async function fetchArenaState(): Promise<ArenaPayload> {
  const res = await fetch("/api/arena/state");
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return (await res.json()) as ArenaPayload;
}

export async function runArenaSimulation(params: {
  epochs: number;
  reveal_delay_epochs: number;
  commit_reveal_enabled: boolean;
  liquid_alpha_enabled: boolean;
}): Promise<ArenaPayload> {
  const res = await fetch("/api/arena/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return (await res.json()) as ArenaPayload;
}

export async function fetchTestnetPreflight(fresh = false): Promise<PreflightResult> {
  const res = await fetch(`/api/testnet/preflight${fresh ? "?fresh=1" : ""}`);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return (await res.json()) as PreflightResult;
}

export async function verifyCrv4Envelope(params: {
  commit_epoch: number;
  reveal_delay: number;
  validator_hotkey: string;
  weights: number[];
}): Promise<Crv4VerifyResult> {
  const res = await fetch("/api/crv4/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return (await res.json()) as Crv4VerifyResult;
}
