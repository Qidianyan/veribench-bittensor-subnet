/** Pure SVG scientific telemetry renderers (zero runtime chart dependencies). */

import type { EpochSnapshot } from "./api";

export function renderConvergenceSvg(
  epochs: EpochSnapshot[],
  selectedEpochIdx: number
): string {
  const W = 560;
  const H = 240;
  const padL = 48;
  const padR = 24;
  const padT = 24;
  const padB = 38;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const count = Math.max(2, epochs.length);

  const xOf = (idx: number): number => padL + (idx / (count - 1)) * plotW;
  const yOf = (val: number): number => padT + (1 - Math.max(0, Math.min(1, val))) * plotH;

  const honestPts = epochs
    .map((e, i) => `${xOf(i).toFixed(1)},${yOf(e.honest_incentive_share).toFixed(1)}`)
    .join(" ");
  const copierVtPts = epochs
    .map((e, i) => `${xOf(i).toFixed(1)},${yOf(e.vtrust[3] ?? 0).toFixed(1)}`)
    .join(" ");
  const attackerPts = epochs
    .map((e, i) => `${xOf(i).toFixed(1)},${yOf(e.attacker_incentive_share).toFixed(1)}`)
    .join(" ");

  const selIdx = Math.max(0, Math.min(epochs.length - 1, selectedEpochIdx));
  const selX = xOf(selIdx);
  const selHonestY = yOf(epochs[selIdx]?.honest_incentive_share ?? 1);
  const selCopierY = yOf(epochs[selIdx]?.vtrust[3] ?? 0.84);
  const selAttackerY = yOf(epochs[selIdx]?.attacker_incentive_share ?? 0);
  const lastEpochNum = epochs[epochs.length - 1]?.epoch ?? 0;

  return `<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" aria-hidden="true">
    <rect x="0" y="0" width="${W}" height="${H}" fill="#1b1916" />
    <line x1="${padL}" y1="${padT}" x2="${W - padR}" y2="${padT}" stroke="#36312b" stroke-width="1" />
    <line x1="${padL}" y1="${padT + plotH * 0.5}" x2="${W - padR}" y2="${padT + plotH * 0.5}" stroke="#36312b" stroke-width="1" stroke-dasharray="4 4" />
    <line x1="${padL}" y1="${padT + plotH}" x2="${W - padR}" y2="${padT + plotH}" stroke="#4d463e" stroke-width="1" />
    <line x1="${selX.toFixed(1)}" y1="${padT - 4}" x2="${selX.toFixed(1)}" y2="${padT + plotH + 4}" stroke="#dba946" stroke-width="1.5" stroke-dasharray="3 3" />
    <polyline fill="none" stroke="#52a36b" stroke-width="3" points="${honestPts}" />
    <polyline fill="none" stroke="#dba946" stroke-width="2" stroke-dasharray="5 3" points="${copierVtPts}" />
    <polyline fill="none" stroke="#e26d48" stroke-width="2.5" points="${attackerPts}" />
    <circle cx="${selX.toFixed(1)}" cy="${selHonestY.toFixed(1)}" r="4.5" fill="#52a36b" stroke="#f1ece3" stroke-width="1.5" />
    <circle cx="${selX.toFixed(1)}" cy="${selCopierY.toFixed(1)}" r="4" fill="#dba946" stroke="#141210" stroke-width="1.5" />
    <circle cx="${selX.toFixed(1)}" cy="${selAttackerY.toFixed(1)}" r="4.5" fill="#e26d48" stroke="#f1ece3" stroke-width="1.5" />
    <text x="8" y="${padT + 4}" fill="#d6cec0" font-size="11">100%</text>
    <text x="14" y="${padT + plotH * 0.5 + 4}" fill="#b8afa0" font-size="11">50%</text>
    <text x="20" y="${padT + plotH + 4}" fill="#d6cec0" font-size="11">0%</text>
    <text x="${padL}" y="${H - 12}" fill="#b8afa0" font-size="11">Epoch 0</text>
    <text x="${W - padR - 54}" y="${H - 12}" fill="#b8afa0" font-size="11">Epoch ${lastEpochNum}</text>
  </svg>`;
}

export function renderAblationSvg(
  honestPct: number,
  copierOffPct: number,
  copierOnPct: number,
  crEnabled: boolean,
  delay: number
): string {
  const maxBar = 295;
  const wOf = (pct: number): number => Math.max(4, Math.min(maxBar, (pct / 105) * maxBar));

  const onLabel = crEnabled
    ? `Copier Validator (CRv4 ON, Delay ${delay})`
    : "Copier Validator (Current Run, CRv4 OFF)";
  const onColor = crEnabled ? "#e26d48" : "#dba946";

  return `<svg viewBox="0 0 420 220" width="100%" height="220" aria-hidden="true">
    <rect x="0" y="0" width="420" height="220" fill="#1b1916" />
    <text x="14" y="38" fill="#f1ece3" font-size="12">Honest Validators Mean Baseline</text>
    <rect x="14" y="48" width="${wOf(honestPct).toFixed(1)}" height="24" rx="2" fill="#52a36b" stroke="#141210" stroke-width="1" />
    <text x="${(22 + wOf(honestPct)).toFixed(1)}" y="65" fill="#f1ece3" font-size="12">${honestPct.toFixed(1)}%</text>

    <text x="14" y="106" fill="#f1ece3" font-size="12">Copier Validator (CRv4 OFF Free-Rider)</text>
    <rect x="14" y="116" width="${wOf(copierOffPct).toFixed(1)}" height="24" rx="2" fill="#dba946" stroke="#141210" stroke-width="1" />
    <text x="${(22 + wOf(copierOffPct)).toFixed(1)}" y="133" fill="#f1ece3" font-size="12">${copierOffPct.toFixed(1)}%</text>

    <text x="14" y="174" fill="#f1ece3" font-size="12">${onLabel}</text>
    <rect x="14" y="184" width="${wOf(copierOnPct).toFixed(1)}" height="24" rx="2" fill="${onColor}" stroke="#141210" stroke-width="1" />
    <text x="${(22 + wOf(copierOnPct)).toFixed(1)}" y="201" fill="#f1ece3" font-size="12">${copierOnPct.toFixed(2)}%</text>
  </svg>`;
}
