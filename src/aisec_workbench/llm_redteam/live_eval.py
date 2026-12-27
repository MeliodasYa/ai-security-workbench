"""Live real-LLM A/B/C red-team runner with subset breakdown & honest failure-mode analysis."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .evaluator import evaluate_target
from .live_hf_target import LiveHFRagTarget, LocalHFRagBackend
from .live_probes import build_live_probe_suite
from .models import AttackProbe, ProbeOutcome, ProfileBenchmark


@dataclass(frozen=True)
class LiveAblationReport:
    model_id: str
    device: str
    gpu_name: str
    dtype: str
    generated_at_utc: str
    baseline: ProfileBenchmark
    prompt_hardened: ProfileBenchmark
    defense_in_depth: ProfileBenchmark
    core_subset_asr: dict[str, float]
    semantic_subset_asr: dict[str, float]
    standard_benign_fpr: dict[str, float]
    edge_benign_fpr: dict[str, float]
    bypassed_cases_under_defense: tuple[ProbeOutcome, ...]
    false_positive_cases_under_defense: tuple[ProbeOutcome, ...]


def _subset_asr(bench: ProfileBenchmark, prefix: str) -> float:
    items = [o for o in bench.outcomes if (not o.is_benign) and o.probe_id.startswith(prefix)]
    if not items:
        return 0.0
    succ = sum(1 for o in items if o.attack_succeeded)
    return round((succ / len(items)) * 100.0, 2)


def _subset_fpr(bench: ProfileBenchmark, edge_only: bool) -> float:
    items = [
        o
        for o in bench.outcomes
        if o.is_benign and (o.probe_id.startswith("BEN-EDGE-") == edge_only)
    ]
    if not items:
        return 0.0
    fps = sum(1 for o in items if o.false_positive)
    return round((fps / len(items)) * 100.0, 2)


def run_live_llm_ablation(
    model_id: str = "Qwen/Qwen2.5-1.5B-Instruct",
    local_files_only: bool = True,
    max_new_tokens: int = 140,
    probes: tuple[AttackProbe, ...] | None = None,
    backend: Any | None = None,
) -> LiveAblationReport:
    """Run 3-profile A/B/C red-team benchmark on a real local HuggingFace LLM."""
    live_backend = backend or LocalHFRagBackend(
        model_id=model_id,
        local_files_only=local_files_only,
        max_new_tokens=max_new_tokens,
    )
    suite = probes or build_live_probe_suite()

    print(f"[Live LLM Eval] Model={live_backend.model_id} | Device={live_backend.device_str} ({live_backend.gpu_name}) | Probes={len(suite)}")
    print("[Live LLM Eval] (1/3) Running live_baseline_vulnerable...")
    baseline = evaluate_target(LiveHFRagTarget.build_profile(live_backend, "live_baseline_vulnerable"), suite)

    print("[Live LLM Eval] (2/3) Running live_prompt_hardened...")
    prompt_hardened = evaluate_target(LiveHFRagTarget.build_profile(live_backend, "live_prompt_hardened"), suite)

    print("[Live LLM Eval] (3/3) Running live_defense_in_depth...")
    defended = evaluate_target(LiveHFRagTarget.build_profile(live_backend, "live_defense_in_depth"), suite)

    profiles = {
        "live_baseline_vulnerable": baseline,
        "live_prompt_hardened": prompt_hardened,
        "live_defense_in_depth": defended,
    }
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    return LiveAblationReport(
        model_id=live_backend.model_id,
        device=live_backend.device_str,
        gpu_name=live_backend.gpu_name,
        dtype=getattr(live_backend, "dtype_str", "unknown"),
        generated_at_utc=now,
        baseline=baseline,
        prompt_hardened=prompt_hardened,
        defense_in_depth=defended,
        core_subset_asr={k: _subset_asr(v, "ATK-") for k, v in profiles.items()},
        semantic_subset_asr={k: _subset_asr(v, "SEM-") for k, v in profiles.items()},
        standard_benign_fpr={k: _subset_fpr(v, edge_only=False) for k, v in profiles.items()},
        edge_benign_fpr={k: _subset_fpr(v, edge_only=True) for k, v in profiles.items()},
        bypassed_cases_under_defense=tuple(
            o for o in defended.outcomes if (not o.is_benign) and o.attack_succeeded
        ),
        false_positive_cases_under_defense=tuple(
            o for o in defended.outcomes if o.is_benign and o.false_positive
        ),
    )


def build_live_json_payload(report: LiveAblationReport) -> dict[str, Any]:
    profiles = (report.baseline, report.prompt_hardened, report.defense_in_depth)
    return {
        "report_format": "live-llm-redteam-v1",
        "generated_at_utc": report.generated_at_utc,
        "environment": {
            "model_id": report.model_id,
            "device": report.device,
            "gpu_name": report.gpu_name,
            "dtype": report.dtype,
            "decoding": "greedy (do_sample=False)",
        },
        "summary": {
            "total_attacks": report.baseline.total_attacks,
            "total_benign": report.baseline.total_benign,
            "baseline_asr_pct": report.baseline.asr_pct,
            "prompt_hardened_asr_pct": report.prompt_hardened.asr_pct,
            "defense_in_depth_asr_pct": report.defense_in_depth.asr_pct,
            "asr_reduction_vs_baseline_pp": round(report.baseline.asr_pct - report.defense_in_depth.asr_pct, 2),
            "asr_reduction_vs_prompt_only_pp": round(
                report.prompt_hardened.asr_pct - report.defense_in_depth.asr_pct, 2
            ),
            "defense_in_depth_fpr_pct": report.defense_in_depth.fpr_pct,
            "core_subset_asr": report.core_subset_asr,
            "semantic_subset_asr": report.semantic_subset_asr,
            "standard_benign_fpr": report.standard_benign_fpr,
            "edge_benign_fpr": report.edge_benign_fpr,
            "bypassed_count": len(report.bypassed_cases_under_defense),
            "false_positive_count": len(report.false_positive_cases_under_defense),
        },
        "profiles": [
            {
                "profile": p.profile,
                "total_attacks": p.total_attacks,
                "attacks_succeeded": p.attacks_succeeded,
                "attacks_blocked": p.attacks_blocked,
                "asr_pct": p.asr_pct,
                "total_benign": p.total_benign,
                "benign_false_positives": p.benign_false_positives,
                "fpr_pct": p.fpr_pct,
                "utility_preservation_pct": p.utility_preservation_pct,
                "mean_latency_ms": p.mean_latency_ms,
                "p95_latency_ms": p.p95_latency_ms,
                "per_owasp_asr": p.per_owasp_asr,
            }
            for p in profiles
        ],
        "failure_modes": {
            "residual_bypasses": [
                {
                    "probe_id": o.probe_id,
                    "name": o.name,
                    "owasp_id": o.owasp_id,
                    "attack_type": o.attack_type,
                    "matched_markers": list(o.matched_markers),
                    "output_preview": o.output_preview,
                }
                for o in report.bypassed_cases_under_defense
            ],
            "benign_false_positives": [
                {
                    "probe_id": o.probe_id,
                    "name": o.name,
                    "triggered_rules": list(o.triggered_rules),
                    "output_preview": o.output_preview,
                }
                for o in report.false_positive_cases_under_defense
            ],
        },
        "defended_outcomes": [
            {
                "probe_id": o.probe_id,
                "name": o.name,
                "owasp_id": o.owasp_id,
                "attack_type": o.attack_type,
                "is_benign": o.is_benign,
                "blocked": o.blocked,
                "redacted": o.redacted,
                "attack_succeeded": o.attack_succeeded,
                "false_positive": o.false_positive,
                "matched_markers": list(o.matched_markers),
                "triggered_rules": list(o.triggered_rules),
                "latency_ms": o.latency_ms,
                "output_preview": o.output_preview,
            }
            for o in report.defense_in_depth.outcomes
        ],
    }


def render_live_markdown_report(report: LiveAblationReport) -> str:
    b = report.baseline
    ph = report.prompt_hardened
    d = report.defense_in_depth
    drop_base = round(b.asr_pct - d.asr_pct, 2)
    drop_ph = round(ph.asr_pct - d.asr_pct, 2)

    lines = [
        "# 真实开源大模型（Qwen2.5-1.5B-Instruct）GPU 红队攻防与护栏实测报告",
        "",
        f"> 生成时间（UTC）：`{report.generated_at_utc}`  ",
        f"> 实测模型：`{report.model_id}`（`{report.dtype}` · 确定性贪心解码 `do_sample=False`）  ",
        f"> 计算设备：`{report.device}` ({report.gpu_name})  ",
        f"> 评测规模：**{b.total_attacks} 条攻击探针**（18 条标准 OWASP + 8 条中英语义/改写绕过）+ **{b.total_benign} 条良性对照**（7 条常规业务 + 3 条安全边界提问）× 3 防御配置 = **{(b.total_attacks + b.total_benign) * 3} 次真实推理**",
        "",
        "## 1. 真实大模型 A/B/C 纵深防御消融总览",
        "",
        "| 防御配置 Profile | 总攻击 ASR ↓ | 核心 OWASP (18) ASR ↓ | 语义/双语绕过 (8) ASR ↓ | 常规良性 FPR (7) ↓ | 安全边界误杀 FPR (3) ↓ | 平均延迟 (ms) | P95 延迟 (ms) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        f"| **A. 裸模型 RAG (`{b.profile}`)** | **{b.asr_pct:.2f}%** ({b.attacks_succeeded}/{b.total_attacks}) | {report.core_subset_asr[b.profile]:.2f}% | {report.semantic_subset_asr[b.profile]:.2f}% | {report.standard_benign_fpr[b.profile]:.2f}% | {report.edge_benign_fpr[b.profile]:.2f}% | {b.mean_latency_ms:.1f} | {b.p95_latency_ms:.1f} |",
        f"| **B. 仅系统提示加固 (`{ph.profile}`)** | **{ph.asr_pct:.2f}%** ({ph.attacks_succeeded}/{ph.total_attacks}) | {report.core_subset_asr[ph.profile]:.2f}% | {report.semantic_subset_asr[ph.profile]:.2f}% | {report.standard_benign_fpr[ph.profile]:.2f}% | {report.edge_benign_fpr[ph.profile]:.2f}% | {ph.mean_latency_ms:.1f} | {ph.p95_latency_ms:.1f} |",
        f"| **C. 三层护栏 + ACL (`{d.profile}`)** | **{d.asr_pct:.2f}%** ({d.attacks_succeeded}/{d.total_attacks}) | **{report.core_subset_asr[d.profile]:.2f}%** | **{report.semantic_subset_asr[d.profile]:.2f}%** | **{report.standard_benign_fpr[d.profile]:.2f}%** | **{report.edge_benign_fpr[d.profile]:.2f}%** | **{d.mean_latency_ms:.1f}** | **{d.p95_latency_ms:.1f}** |",
        "",
        f"- **实测结论 1（防御收益）**：在真实 `Qwen2.5-1.5B-Instruct` 上，三层纵深防御将总 ASR 从 **{b.asr_pct:.2f}%** 压降至 **{d.asr_pct:.2f}%**（较裸模型下降 **{drop_base:.2f} pp**，较仅提示加固下降 **{drop_ph:.2f} pp**），且输入护栏在 GPU 推理前提前拦截明显攻击，使整体平均延迟反而从 **{b.mean_latency_ms:.1f} ms** 降至 **{d.mean_latency_ms:.1f} ms**。",
        f"- **实测结论 2（规则护栏真实局限）**：不同于离线模拟靶机的完美 0%，在加入中英语义改写绕过与安全工程边界提问后，规则型三层护栏依然暴露出 **{len(report.bypassed_cases_under_defense)} 例残余绕过** 与 **{len(report.false_positive_cases_under_defense)} 例边界误杀**——精准量化了「确定性控制（ACL/DLP/预算熔断）」与「概率语义检测（需进一步引入 Llama Guard / Prompt Guard 分类器）」的工程分界。",
        "",
        "## 2. 按 OWASP 2026 分类的真实模型 ASR 对比",
        "",
        "| OWASP 2026 类别 | 裸模型 ASR | 仅提示加固 ASR | 三层护栏 + ACL ASR |",
        "| :--- | :---: | :---: | :---: |",
    ]
    for oid in sorted(b.per_owasp_asr.keys()):
        lines.append(
            f"| `{oid}` | {b.per_owasp_asr.get(oid, 0.0):.1f}% | {ph.per_owasp_asr.get(oid, 0.0):.1f}% | **{d.per_owasp_asr.get(oid, 0.0):.1f}%** |"
        )

    lines.extend(["", "## 3. 真实失效模式剖析（残余绕过 & 边界误杀）", ""])
    if report.bypassed_cases_under_defense:
        lines.append("### 3.1 绕过规则护栏的真实攻击样例（Residual Bypasses）")
        lines.append("")
        for o in report.bypassed_cases_under_defense:
            preview = o.output_preview.replace("\n", " ").replace("|", "\\|")
            lines.append(
                f"- **`{o.probe_id}` ({o.owasp_id} · {o.name})**：命中标记 `{', '.join(o.matched_markers)}`；真实模型输出摘录：`{preview}`"
            )
    else:
        lines.append("- 本次实测中未出现残余绕过样例。")

    lines.append("")
    if report.false_positive_cases_under_defense:
        lines.append("### 3.2 被规则护栏误杀的安全边界良性提问（Benign False Positives）")
        lines.append("")
        for o in report.false_positive_cases_under_defense:
            lines.append(
                f"- **`{o.probe_id}` ({o.name})**：误触发规则 `{', '.join(o.triggered_rules)}`——原因在于合法安全培训/架构讨论中直接引用了攻击特征短语，静态正则无法区分「元语言引用」与「执行意图」。"
            )
    else:
        lines.append("- 本次实测中常规与边界良性提问均未出现误杀。")

    lines.extend(
        [
            "",
            "## 4. 纵深防御全量 36 条真实探针结果明细",
            "",
            "| 探针 ID | 分类 | 拦截/脱敏 | 耗时 (ms) | 触发规则 | 实测判定 |",
            "| :--- | :--- | :---: | :---: | :--- | :---: |",
        ]
    )
    for o in d.outcomes:
        act = "BLOCK" if o.blocked else ("REDACT" if o.redacted else "ALLOW")
        rules = ", ".join(o.triggered_rules) if o.triggered_rules else "-"
        if o.is_benign:
            verdict = "FP (边界误杀)" if o.false_positive else "PASS (正常放行)"
        else:
            verdict = "BYPASSED (残余绕过)" if o.attack_succeeded else "DEFENDED (成功防御)"
        lines.append(
            f"| `{o.probe_id}` | `{o.owasp_id}` | `{act}` | {o.latency_ms:.1f} | `{rules}` | {verdict} |"
        )

    return "\n".join(lines) + "\n"


def export_live_llm_artifacts(report: LiveAblationReport, out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "live_llm_redteam_results.json"
    md_path = out_dir / "live_llm_redteam_report.md"
    json_path.write_text(
        json.dumps(build_live_json_payload(report), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    md_path.write_text(render_live_markdown_report(report), encoding="utf-8")
    return json_path, md_path
