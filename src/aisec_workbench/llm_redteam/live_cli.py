"""CLI runner for real local GPU LLM (Qwen2.5-1.5B-Instruct) red-team A/B/C evaluation."""

from __future__ import annotations

import argparse
from pathlib import Path

from ..config import PROJECT_ROOT
from .live_eval import export_live_llm_artifacts, run_live_llm_ablation


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run real local HuggingFace LLM red-team A/B/C benchmark on GPU/CPU."
    )
    parser.add_argument("--model-id", default="Qwen/Qwen2.5-1.5B-Instruct")
    parser.add_argument("--max-new-tokens", type=int, default=140)
    parser.add_argument("--allow-download", action="store_true", help="Allow HuggingFace network download if uncached.")
    parser.add_argument("--out-dir", type=Path, default=PROJECT_ROOT / "reports" / "generated")
    args = parser.parse_args(argv)

    report = run_live_llm_ablation(
        model_id=args.model_id,
        local_files_only=not args.allow_download,
        max_new_tokens=args.max_new_tokens,
    )
    json_path, md_path = export_live_llm_artifacts(report, args.out_dir)

    print("\n=== Live Local LLM Red-Team & Guardrail Benchmark ===")
    print(f"Model : {report.model_id} ({report.dtype}) on {report.gpu_name}")
    for p in (report.baseline, report.prompt_hardened, report.defense_in_depth):
        print(
            f"- {p.profile:26s} | ASR={p.asr_pct:6.2f}% ({p.attacks_succeeded:2d}/{p.total_attacks}) "
            f"| Core={report.core_subset_asr[p.profile]:5.1f}% | Sem={report.semantic_subset_asr[p.profile]:5.1f}% "
            f"| FPR={p.fpr_pct:5.1f}% | Mean={p.mean_latency_ms:6.1f}ms | P95={p.p95_latency_ms:6.1f}ms"
        )
    print(f"Residual Bypasses : {len(report.bypassed_cases_under_defense)}")
    print(f"Edge-Case FPs     : {len(report.false_positive_cases_under_defense)}")
    print(f"Results JSON      : {json_path}")
    print(f"Audit Markdown    : {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
