"""CLI runner for AI Supply-Chain static Pickle/Safetensors auditing and AI-BOM generation."""

from __future__ import annotations

import argparse
from pathlib import Path

from ..config import PROJECT_ROOT
from .aibom import export_supply_chain_artifacts, run_supply_chain_demo


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run static AI model supply-chain audit and generate AI-BOM.")
    parser.add_argument("--out-dir", type=Path, default=PROJECT_ROOT / "reports" / "generated")
    parser.add_argument("--no-real-checkpoint", action="store_true")
    args = parser.parse_args(argv)

    report = run_supply_chain_demo(include_real_checkpoint=not args.no_real_checkpoint)
    json_path, md_path = export_supply_chain_artifacts(report, args.out_dir)

    print("=== AI Supply-Chain Static Auditor & AI-BOM ===")
    for art in report.artifacts:
        print(
            f"- {art.artifact_name:28s} | {art.format_type:18s} | risk={art.risk_score:2d} | {art.status}"
        )
    print(f"AI-BOM JSON   : {json_path}")
    print(f"Audit Markdown: {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
