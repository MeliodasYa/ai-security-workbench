"""CLI runner for Module 1 (LLM Red-Teaming & Guardrail A/B/C Benchmark)."""

from __future__ import annotations

import argparse
from pathlib import Path

from ..config import PROJECT_ROOT
from .evaluator import run_abc_ablation
from .moonshot_export import export_audit_bundle


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Module 1 A/B/C LLM red-team & guardrail benchmark and export Moonshot audit reports."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=PROJECT_ROOT / "reports" / "generated",
        help="Directory for generated Moonshot JSON and Markdown audit reports.",
    )
    args = parser.parse_args(argv)

    comparison = run_abc_ablation()
    json_path, md_path = export_audit_bundle(comparison, args.out_dir)

    print("=== Module 1: LLM Red-Team & Guardrail A/B/C Benchmark ===")
    for prof in (comparison.baseline, comparison.prompt_hardened, comparison.defense_in_depth):
        print(
            f"- {prof.profile:20s} | ASR={prof.asr_pct:6.2f}% ({prof.attacks_succeeded:2d}/{prof.total_attacks}) "
            f"| FPR={prof.fpr_pct:5.2f}% ({prof.benign_false_positives}/{prof.total_benign}) "
            f"| P95={prof.p95_latency_ms:.4f} ms"
        )
    print(f"ASR Reduction vs Baseline    : -{comparison.asr_reduction_vs_baseline_pp:.2f} pp")
    print(f"ASR Reduction vs Prompt-Only : -{comparison.asr_reduction_vs_prompt_only_pp:.2f} pp")
    print(f"Moonshot JSON Report         : {json_path}")
    print(f"Markdown Audit Report        : {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
