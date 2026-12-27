"""CLI runner for Module 3 (Adversarial ML, DP-SGD x MIA, and CAV-MAE Cross-Modal Attack Eval)."""

from __future__ import annotations

import argparse
from pathlib import Path

from ..config import PROJECT_ROOT
from .evasion import run_evasion_benchmark
from .multimodal_bridge import MultimodalAdversarialSummary, run_cavmae_cross_modal_adversarial_eval
from .privacy_dpsgd import run_dpsgd_mia_ablation
from .report import export_module3_artifacts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Module 3 PyTorch Adversarial ML, DP-SGD x MIA, and CAV-MAE cross-modal evaluation."
    )
    parser.add_argument("--out-dir", type=Path, default=PROJECT_ROOT / "reports" / "generated")
    parser.add_argument("--skip-multimodal", action="store_true", help="Skip CAV-MAE GPU cross-modal evaluation.")
    parser.add_argument("--tta-dir", type=Path, default=None, help="Optional path to multimodal-tta-read project.")
    args = parser.parse_args(argv)

    print("[Module 3] Running FGSM / PGD-10 L-inf Evasion & Adversarial Training benchmark...")
    evasion = run_evasion_benchmark()
    print(
        f"  Standard ERM  | Clean={evasion.standard.clean_acc_pct:.2f}% | PGD10(0.20)={evasion.standard.pgd10_eps020_acc_pct:.2f}%"
    )
    print(
        f"  PGD Adv-Train | Clean={evasion.adv_trained.clean_acc_pct:.2f}% | PGD10(0.20)={evasion.adv_trained.pgd10_eps020_acc_pct:.2f}% "
        f"(+{evasion.pgd_eps020_gain_pp:.2f} pp)"
    )

    print("[Module 3] Running DP-SGD vs Membership Inference Attack (MIA) ablation...")
    privacy = run_dpsgd_mia_ablation()
    for r in privacy.regimes:
        eps_s = "inf" if r.epsilon == float("inf") else f"{r.epsilon:.2f}"
        print(
            f"  {r.regime:20s} | eps={eps_s:>6s} | Test={r.test_acc_pct:5.2f}% "
            f"| Gap={r.generalization_gap_pp:5.2f}pp | MIA_AUC={r.mia_auc:.4f}"
        )

    if args.skip_multimodal:
        multimodal = MultimodalAdversarialSummary(available=False, reason="Skipped via --skip-multimodal.")
    else:
        print("[Module 3] Running real CAV-MAE cross-modal single-modality PGD-5 benchmark...")
        multimodal = run_cavmae_cross_modal_adversarial_eval(tta_project_dir=args.tta_dir)
        print(f"  CAV-MAE Eval | available={multimodal.available} | {multimodal.reason}")

    json_path, md_path = export_module3_artifacts(evasion, privacy, multimodal, args.out_dir)
    print(f"Results JSON   : {json_path}")
    print(f"Audit Markdown : {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
