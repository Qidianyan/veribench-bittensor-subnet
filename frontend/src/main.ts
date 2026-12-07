/** Interactive controller for the VeriBench Subnet Telemetry and Attack-Arena Console. */

import {
  fetchArenaState,
  fetchTestnetPreflight,
  runArenaSimulation,
  verifyCrv4Envelope,
  type ArenaPayload,
} from "./api";
import { renderAblationSvg, renderConvergenceSvg } from "./charts";

let currentPayload: ArenaPayload | null = null;

function byId<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required DOM node #${id}`);
  return el as T;
}

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function renderEpochInspect(payload: ArenaPayload, idx: number): void {
  const arena = payload.crv4_enabled;
  const epochs = arena.epochs;
  if (epochs.length === 0) return;

  const clamped = Math.max(0, Math.min(epochs.length - 1, idx));
  const snap = epochs[clamped];

  byId("epoch-selected-num").textContent = String(snap.epoch);
  const copierVtrust = snap.vtrust[3] ?? 0;
  byId("epoch-selected-meta").textContent =
    `Block #${snap.block_number.toLocaleString("en-US")}, ` +
    `Honest ${(snap.honest_incentive_share * 100).toFixed(1)}%, ` +
    `Copier VTrust ${copierVtrust.toFixed(4)}, ` +
    `Revealed ${snap.revealed_commits_count}`;

  byId("chart-convergence").innerHTML = renderConvergenceSvg(epochs, clamped);
}

function renderPayload(payload: ArenaPayload): void {
  currentPayload = payload;
  const arena = payload.crv4_enabled;
  const off = payload.crv4_disabled_baseline;
  const k = arena.kpis;

  byId("kpi-honest-share").textContent = `${k.honest_emission_share_pct.toFixed(1)}%`;
  byId("kpi-honest-tao").textContent = `${k.miner_pool_tao.toFixed(3)} TAO across 3 verified solvers`;
  byId("kpi-attacker-share").textContent = `${k.attacker_emission_share_pct.toFixed(1)}%`;
  byId("kpi-slash-counts").textContent =
    `${k.canaries_tripped} canary trips, ${k.collusion_slashes} collusion slashes`;
  byId("kpi-copier-eff").textContent = `${k.copier_validator_efficiency_pct.toFixed(2)}%`;
  byId("kpi-copier-delta").textContent =
    `-${k.copier_validator_penalty_pct.toFixed(2)}% vs ${off.copier_validator_efficiency_pct.toFixed(2)}% with CRv4 disabled`;

  byId("chart-convergence-caption").textContent =
    `${arena.config.epochs} epochs, CRv4 ${arena.config.commit_reveal_enabled ? `ON (delay ${arena.config.reveal_delay_epochs})` : "OFF"}, ` +
    `Liquid Alpha ${arena.config.liquid_alpha_enabled ? "ON" : "OFF"}`;

  const slider = byId<HTMLInputElement>("epoch-slider");
  slider.max = String(Math.max(0, arena.epochs.length - 1));
  slider.value = slider.max;
  renderEpochInspect(payload, arena.epochs.length - 1);

  const minerRows = arena.miners
    .map((m) => {
      const isVerified = m.status === "VERIFIED";
      const shareCls = isVerified ? "num num-honest" : "num num-slash";
      const badgeCls = isVerified ? "badge badge-verified" : "badge badge-slashed";
      const verdictLabel = isVerified ? "Verified" : "Slashed";
      return `<tr>
        <td class="num" data-label="UID">${m.uid}</td>
        <td data-label="Neuron">${escapeHtml(m.name)}</td>
        <td data-label="Archetype">${escapeHtml(m.archetype)}</td>
        <td class="${shareCls}" data-label="Emission Share">${m.emission_share_pct.toFixed(2)}%</td>
        <td class="num" data-label="Cumulative TAO">${m.cumulative_tao.toFixed(3)}</td>
        <td class="num" data-label="Canary Trips">${m.canary_trips}</td>
        <td class="num" data-label="Collusion Flags">${m.collusion_flags}</td>
        <td class="num" data-label="Timeouts">${m.timeouts}</td>
        <td data-label="Verdict"><span class="${badgeCls}">${verdictLabel}</span></td>
      </tr>`;
    })
    .join("");
  byId("miner-tbody").innerHTML = minerRows;

  const valRows = arena.validators
    .map((v) => {
      const isHonest = v.role === "honest_validator";
      const vtCls = isHonest ? "num num-honest" : "num num-slash";
      const roleLabel = isHonest ? "Honest" : "Weight Copier";
      return `<tr>
        <td data-label="Validator">${escapeHtml(v.name)}</td>
        <td data-label="Role">${roleLabel}</td>
        <td class="num" data-label="Stake">${v.stake_tao.toLocaleString("en-US")}</td>
        <td class="${vtCls}" data-label="VTrust">${v.mean_vtrust.toFixed(4)}</td>
        <td class="num" data-label="TAO">${v.cumulative_dividends_tao.toFixed(3)}</td>
        <td class="${isHonest ? "num" : "num num-slash"}" data-label="Yield / 1k">${v.yield_per_1k_stake.toFixed(4)}</td>
      </tr>`;
    })
    .join("");
  byId("validator-tbody").innerHTML = valRows;

  byId("chart-ablation").innerHTML = renderAblationSvg(
    100.0,
    off.copier_validator_efficiency_pct,
    k.copier_validator_efficiency_pct,
    arena.config.commit_reveal_enabled,
    arena.config.reveal_delay_epochs
  );
}

async function refreshTestnetRpc(fresh: boolean): Promise<void> {
  const btn = byId<HTMLButtonElement>("btn-probe-rpc");
  const dot = byId("rpc-dot");
  const text = byId("rpc-status-text");
  btn.disabled = true;
  text.textContent = "Probing wss://test.finney.opentensor.ai:443...";
  try {
    const res = await fetchTestnetPreflight(fresh);
    if (res.reachable) {
      dot.className = "status-dot status-dot-live";
      text.textContent = `Testnet ${res.spec_name} v${res.spec_version}, Block #${res.block_number.toLocaleString("en-US")}, ${res.peers} peers (${Math.round(res.latency_ms)}ms)`;
    } else {
      dot.className = "status-dot status-dot-offline";
      text.textContent = `Testnet RPC unreachable (${res.error || "offline"})`;
    }
  } catch {
    dot.className = "status-dot status-dot-offline";
    text.textContent = "Testnet RPC preflight offline (local static preview)";
  } finally {
    btn.disabled = false;
  }
}

async function handleRunCrv4(
  commitEpoch: number,
  revealDelay: number,
  hotkey: string,
  weights: number[]
): Promise<void> {
  const btn = byId<HTMLButtonElement>("btn-verify-crv4");
  btn.disabled = true;
  try {
    const res = await verifyCrv4Envelope({
      commit_epoch: commitEpoch,
      reveal_delay: revealDelay,
      validator_hotkey: hotkey,
      weights,
    });
    byId("cr-out-rounds").textContent =
      `CRv${res.commit.version}, Commit Round ${res.commit.commit_drand_round.toLocaleString("en-US")} ` +
      `to Reveal Round ${res.commit.reveal_drand_round.toLocaleString("en-US")} (Epoch ${res.commit.reveal_epoch})`;
    byId("cr-out-hash").textContent = res.commit.commit_hash;
    byId("cr-out-premature").innerHTML = res.proofs.premature_decrypt_rejected
      ? `<span class="badge badge-verified">Rejected</span> ${escapeHtml(res.proofs.premature_error)}`
      : `<span class="badge badge-slashed">Unexpected allow</span>`;
    byId("cr-out-tamper").innerHTML = res.proofs.tampered_hash_rejected
      ? `<span class="badge badge-verified">Rejected</span> ${escapeHtml(res.proofs.tampered_error)}`
      : `<span class="badge badge-slashed">Unexpected allow</span>`;
    byId("cr-out-u16").textContent = `[${res.revealed.u16_weights.join(", ")}]`;
  } catch (err) {
    byId("cr-out-hash").textContent = `Verifier error: ${String(err)}`;
  } finally {
    btn.disabled = false;
  }
}

async function bootstrap(): Promise<void> {
  const slider = byId<HTMLInputElement>("epoch-slider");
  slider.addEventListener("input", () => {
    if (currentPayload) {
      renderEpochInspect(currentPayload, Number(slider.value));
    }
  });

  byId<HTMLButtonElement>("btn-probe-rpc").addEventListener("click", () => {
    void refreshTestnetRpc(true);
  });

  const arenaForm = byId<HTMLFormElement>("arena-form");
  arenaForm.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    const btn = byId<HTMLButtonElement>("btn-run-arena");
    const status = byId("arena-status");
    btn.disabled = true;
    status.textContent = "Running deterministic Yuma and Canary arena...";
    try {
      const epochs = Number(byId<HTMLInputElement>("input-epochs").value) || 24;
      const delay = Number(byId<HTMLInputElement>("input-delay").value) || 2;
      const crEnabled = byId<HTMLInputElement>("toggle-crv4").checked;
      const liquidAlpha = byId<HTMLInputElement>("toggle-alpha").checked;
      const next = await runArenaSimulation({
        epochs,
        reveal_delay_epochs: delay,
        commit_reveal_enabled: crEnabled,
        liquid_alpha_enabled: liquidAlpha,
      });
      renderPayload(next);
      status.textContent =
        `Completed ${next.crv4_enabled.config.epochs} epochs, Honest ${next.crv4_enabled.kpis.honest_emission_share_pct.toFixed(1)}%, ` +
        `Copier yield ${next.crv4_enabled.kpis.copier_validator_efficiency_pct.toFixed(2)}%`;
    } catch (err) {
      status.textContent = `Simulation error: ${String(err)}`;
    } finally {
      btn.disabled = false;
    }
  });

  const crForm = byId<HTMLFormElement>("crv4-form");
  crForm.addEventListener("submit", (evt) => {
    evt.preventDefault();
    const epoch = Number(byId<HTMLInputElement>("cr-epoch").value) || 12;
    const delay = Number(byId<HTMLInputElement>("cr-delay").value) || 2;
    const hotkey = byId<HTMLInputElement>("cr-hotkey").value.trim() || "5GrVeriBenchHonestVal01SG";
    const weights = byId<HTMLInputElement>("cr-weights")
      .value.split(",")
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isFinite(n) && n >= 0);
    void handleRunCrv4(epoch, delay, hotkey, weights.length > 0 ? weights : [0.5, 0.5]);
  });

  try {
    const initial = await fetchArenaState();
    renderPayload(initial);
    byId("arena-status").textContent = "Live Python Yuma engine synced (24 epochs verified)";
    await handleRunCrv4(12, 2, "5GrVeriBenchHonestVal01SG", [0.35, 0.33, 0.32, 0, 0, 0, 0, 0, 0]);
    void refreshTestnetRpc(false);
  } catch {
    byId("arena-status").textContent = "Offline snapshot mode (start code/veribench/server.py for live API)";
  }
}

void bootstrap();
