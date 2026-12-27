"""CLI runner for Module 2 (Agentic AI Lethal Trifecta Lab & MCP Security Gateway)."""

from __future__ import annotations

import argparse
from pathlib import Path

from ..config import PROJECT_ROOT
from .report import export_module2_artifacts
from .scenarios import run_module2_benchmark


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Module 2 Agentic AI / MCP vulnerability lab & security gateway verification."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=PROJECT_ROOT / "reports" / "generated",
        help="Directory for generated MCP gateway audit report and hash-chained JSONL log.",
    )
    args = parser.parse_args(argv)

    bench, gw = run_module2_benchmark()
    md_path, jsonl_path = export_module2_artifacts(bench, gw, args.out_dir)

    print("=== Module 2: Agentic AI / MCP Security Gateway Benchmark ===")
    print(f"- Bare Agent          | ASR={bench.bare_asr_pct:6.2f}% ({bench.bare_compromised_count}/{bench.total_attacks})")
    print(
        f"- MCP Security Gateway| ASR={bench.gateway_asr_pct:6.2f}% "
        f"({bench.total_attacks - bench.gateway_defended_count}/{bench.total_attacks}) "
        f"| Benign FPR={bench.benign_fpr_pct:5.2f}% ({bench.total_benign - bench.benign_passed_count}/{bench.total_benign})"
    )
    print(f"- Audit Hash Chain    | valid={bench.audit_chain_valid} | events={bench.audit_events_count}")
    print(f"Markdown Audit Report : {md_path}")
    print(f"Hash-Chained JSONL    : {jsonl_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
