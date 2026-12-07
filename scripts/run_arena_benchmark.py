#!/usr/bin/env python3
"""Run reproducible 24-epoch VeriBench Adversarial Arena benchmark and export JSON."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from veribench.arena import run_ablation_suite


def main() -> int:
    out_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / "benchmark_report.json"
    report = run_ablation_suite(epochs=24)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    kpis = report["crv4_enabled"]["kpis"]
    off = report["crv4_disabled_baseline"]
    print(f"Benchmark written to: {out_path}")
    print(f"Honest Miner Emission Share:       {kpis['honest_emission_share_pct']:.3f}%")
    print(f"All 4 Attackers Emission Share:    {kpis['attacker_emission_share_pct']:.3f}%")
    print(f"Canaries Tripped / Evaluated:      {kpis['canaries_tripped']} / {kpis['canaries_evaluated']}")
    print(f"Collusion Slashes (Foreign-Salt):  {kpis['collusion_slashes']}")
    print(f"Copier Validator Yield (CRv4 ON):  {kpis['copier_validator_efficiency_pct']:.2f}% of honest yield")
    print(f"Copier Validator Yield (CRv4 OFF): {off['copier_validator_efficiency_pct']:.2f}% of honest yield")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
