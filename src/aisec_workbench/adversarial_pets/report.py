"""Report renderer and JSON exporter for Module 3 (Adversarial ML, DP-SGD & Multimodal CAV-MAE)."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from .evasion import EvasionBenchmarkResult
from .multimodal_bridge import MultimodalAdversarialSummary
from .privacy_dpsgd import DPSGDAblationResult


def render_module3_markdown(
    evasion: EvasionBenchmarkResult,
    privacy: DPSGDAblationResult,
    multimodal: MultimodalAdversarialSummary,
) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    std = evasion.standard
    adv = evasion.adv_trained

    lines = [
        "# 对抗机器学习、差分隐私（DP-SGD）与多模态安全评测报告",
        "",
        f"> 生成时间（UTC）：`{now}`  ",
        f"> 计算设备：`{evasion.device}`" + (f" ({multimodal.gpu_name})" if multimodal.gpu_name else ""),
        "",
        "## 1. 白盒对抗逃逸（FGSM / PGD-10 $L_\\infty$）与对抗训练消融",
        "",
        "| 训练方式 | Clean 准确率 | FGSM ($\\epsilon=0.10$) | FGSM ($\\epsilon=0.20$) | PGD-10 ($\\epsilon=0.10$) | PGD-10 ($\\epsilon=0.20$) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
        f"| **Standard ERM (`{std.model_name}`)** | {std.clean_acc_pct:.2f}% | {std.fgsm_eps010_acc_pct:.2f}% | {std.fgsm_eps020_acc_pct:.2f}% | {std.pgd10_eps010_acc_pct:.2f}% | **{std.pgd10_eps020_acc_pct:.2f}%** |",
        f"| **PGD 对抗训练 (`{adv.model_name}`)** | {adv.clean_acc_pct:.2f}% | {adv.fgsm_eps010_acc_pct:.2f}% | {adv.fgsm_eps020_acc_pct:.2f}% | {adv.pgd10_eps010_acc_pct:.2f}% | **{adv.pgd10_eps020_acc_pct:.2f}%** |",
        "",
        f"- **核心结论**：在强白盒攻击 PGD-10（$\\epsilon=0.20$）下，PGD 对抗训练带来 **+{evasion.pgd_eps020_gain_pp:.2f} 个百分点** 的鲁棒准确率提升。",
        "",
        "## 2. 差分隐私（DP-SGD）与成员推理攻击（MIA）隐私-效用权衡",
        "",
        "| 训练机制 | 噪声系数 $\\sigma$ | 隐私预算 $(\\epsilon, \\delta=10^{-4})$ | Train Acc | Test Acc | 过拟合间隙 (pp ↓) | MIA ROC-AUC (↓ 越近 0.50 越安全) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for r in privacy.regimes:
        eps_str = "∞ (无 DP)" if r.epsilon == float("inf") else f"{r.epsilon:.3f}"
        lines.append(
            f"| `{r.regime}` | {r.noise_multiplier:.1f} | **{eps_str}** | {r.train_acc_pct:.2f}% | "
            f"{r.test_acc_pct:.2f}% | {r.generalization_gap_pp:.2f} | **{r.mia_auc:.4f}** |"
        )
    lines.append("")
    lines.append(
        f"- **核心结论**：严格 DP-SGD 将成员推理攻击（MIA）AUC 从 **{privacy.regimes[0].mia_auc:.4f}** 压降至 **{privacy.regimes[-1].mia_auc:.4f}**（下降 **{privacy.mia_auc_reduction_strict_dp:.4f}**），显著收敛成员记忆化泄露，同时量化呈现了隐私预算 $\\epsilon$ 与测试集精度之间的工程权衡。"
    )

    lines.extend(["", "## 3. 联动毕设 `CAV-MAE` 跨模态单模态 PGD 对抗与 TTA 鲁棒性实测", ""])
    if not multimodal.available or not multimodal.conditions:
        lines.append(f"> 当前未挂载 `CAV-MAE` 权重目录（跳过实测）：{multimodal.reason}")
    else:
        lines.append(
            f"> 实测环境：`{multimodal.gpu_name}` · 真实音视频片段 `{multimodal.num_clips}` 段（共 `{multimodal.num_pairs}` 组音视帧对）· 白盒单模态 PGD-5 $L_\\infty$ 对抗扰动。"
        )
        lines.append("")
        lines.append(
            "| 攻击条件 | TTA 方法 | 一致性准确率 (%) | 目标类置信度 (%) | 预测熵 | 音频注意力权重 | 视觉注意力权重 |"
        )
        lines.append("| :--- | :---: | :---: | :---: | :---: | :---: | :---: |")
        for cond, method_map in multimodal.conditions.items():
            for method, m in method_map.items():
                lines.append(
                    f"| `{cond}` | `{method}` | **{m['consistency_acc_pct']:.2f}%** | {m['target_prob_pct']:.2f}% | "
                    f"{m['entropy']:.4f} | {m['audio_attn_mass']:.4f} | {m['visual_attn_mass']:.4f} |"
                )

    return "\n".join(lines) + "\n"


def export_module3_artifacts(
    evasion: EvasionBenchmarkResult,
    privacy: DPSGDAblationResult,
    multimodal: MultimodalAdversarialSummary,
    out_dir: Path,
) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    md_path = out_dir / "adversarial_pets_report.md"
    json_path = out_dir / "adversarial_pets_results.json"

    md_path.write_text(render_module3_markdown(evasion, privacy, multimodal), encoding="utf-8")
    payload = {
        "evasion": asdict(evasion),
        "privacy": asdict(privacy),
        "multimodal": asdict(multimodal),
    }
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=True) + "\n", encoding="utf-8")
    return json_path, md_path
