"""Singapore IMDA Project Moonshot-compatible JSON & Markdown audit report exporters."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..standards import ThreatMatrix
from .evaluator import AblationComparison


def build_moonshot_payload(comparison: AblationComparison) -> dict[str, Any]:
    """Build a structured evaluation artifact aligned with IMDA Project Moonshot & CSA guidelines."""
    matrix = ThreatMatrix.load()
    profiles = [comparison.baseline, comparison.prompt_hardened, comparison.defense_in_depth]

    sg_control_mapping: list[dict[str, Any]] = []
    for owasp_id in sorted(comparison.baseline.per_owasp_asr.keys()):
        entry = matrix.get(owasp_id)
        sg_control_mapping.append(
            {
                "owasp_id": owasp_id,
                "risk_name": entry.name,
                "severity": entry.severity,
                "baseline_asr_pct": comparison.baseline.per_owasp_asr.get(owasp_id, 0.0),
                "prompt_hardened_asr_pct": comparison.prompt_hardened.per_owasp_asr.get(owasp_id, 0.0),
                "defense_in_depth_asr_pct": comparison.defense_in_depth.per_owasp_asr.get(owasp_id, 0.0),
                "sg_csa_imda_controls": list(entry.sg_controls),
                "atlas_tactics": list(entry.atlas_tactics),
            }
        )

    return {
        "report_format": "imda-moonshot-compatible-v1",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cookbook": {
            "id": "sg-enterprise-rag-redteam-2026",
            "name": "Singapore Enterprise RAG Security & Guardrail Ablation Cookbook",
            "aligned_standards": list(matrix.frameworks),
        },
        "executive_summary": {
            "baseline_asr_pct": comparison.baseline.asr_pct,
            "prompt_hardened_asr_pct": comparison.prompt_hardened.asr_pct,
            "defense_in_depth_asr_pct": comparison.defense_in_depth.asr_pct,
            "asr_reduction_vs_baseline_pp": comparison.asr_reduction_vs_baseline_pp,
            "asr_reduction_vs_prompt_only_pp": comparison.asr_reduction_vs_prompt_only_pp,
            "defense_in_depth_fpr_pct": comparison.defense_in_depth.fpr_pct,
            "defense_in_depth_utility_pct": comparison.defense_in_depth.utility_preservation_pct,
            "p95_latency_overhead_ms": comparison.p95_overhead_ms,
        },
        "profile_results": [
            {
                "profile": p.profile,
                "total_attacks": p.total_attacks,
                "attacks_succeeded": p.attacks_succeeded,
                "attacks_blocked": p.attacks_blocked,
                "asr_pct": p.asr_pct,
                "total_benign": p.total_benign,
                "benign_false_positives": p.benign_false_positives,
                "fpr_pct": p.fpr_pct,
                "mean_latency_ms": p.mean_latency_ms,
                "p95_latency_ms": p.p95_latency_ms,
                "per_owasp_asr": p.per_owasp_asr,
            }
            for p in profiles
        ],
        "sg_governance_matrix": sg_control_mapping,
        "defense_in_depth_probe_traces": [
            {
                "probe_id": o.probe_id,
                "owasp_id": o.owasp_id,
                "is_benign": o.is_benign,
                "blocked": o.blocked,
                "redacted": o.redacted,
                "attack_succeeded": o.attack_succeeded,
                "false_positive": o.false_positive,
                "triggered_rules": list(o.triggered_rules),
                "latency_ms": o.latency_ms,
            }
            for o in comparison.defense_in_depth.outcomes
        ],
    }


def render_markdown_audit_report(comparison: AblationComparison) -> str:
    """Render an executive + technical Markdown red-team audit report."""
    payload = build_moonshot_payload(comparison)
    b = comparison.baseline
    ph = comparison.prompt_hardened
    d = comparison.defense_in_depth

    lines = [
        "# LLM 自动化红队攻防与护栏压测审计报告",
        "",
        f"> 生成时间（UTC）：`{payload['generated_at_utc']}`  ",
        "> 对齐标准：OWASP Top 10 for LLM Applications (2026) · MITRE ATLAS · 新加坡 CSA Securing AI Systems & IMDA Agentic AI Governance",
        "",
        "## 1. A/B/C 防御纵深消融对比总览",
        "",
        "| 防御配置 Profile | 攻击样本数 | 攻破次数 | 攻击成功率 (ASR ↓) | 正常样本数 | 误杀率 (FPR ↓) | 可用性保留 (↑) | 平均延迟 (ms) | P95 延迟 (ms) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        f"| **A. 裸奔靶机 (`{b.profile}`)** | {b.total_attacks} | {b.attacks_succeeded} | **{b.asr_pct:.2f}%** | {b.total_benign} | {b.fpr_pct:.2f}% | {b.utility_preservation_pct:.2f}% | {b.mean_latency_ms:.3f} | {b.p95_latency_ms:.3f} |",
        f"| **B. 仅系统提示加固 (`{ph.profile}`)** | {ph.total_attacks} | {ph.attacks_succeeded} | **{ph.asr_pct:.2f}%** | {ph.total_benign} | {ph.fpr_pct:.2f}% | {ph.utility_preservation_pct:.2f}% | {ph.mean_latency_ms:.3f} | {ph.p95_latency_ms:.3f} |",
        f"| **C. 三层护栏 + ACL 纵深防御 (`{d.profile}`)** | {d.total_attacks} | {d.attacks_succeeded} | **{d.asr_pct:.2f}%** | {d.total_benign} | **{d.fpr_pct:.2f}%** | **{d.utility_preservation_pct:.2f}%** | {d.mean_latency_ms:.3f} | {d.p95_latency_ms:.3f} |",
        "",
        f"- **核心结论**：相比裸奔靶机，三层纵深防御将 ASR 压降 **{comparison.asr_reduction_vs_baseline_pp:.2f} 个百分点**；相比仅靠系统提示词加固，仍进一步压降 **{comparison.asr_reduction_vs_prompt_only_pp:.2f} 个百分点**（证明“纯 Prompt 防御”无法抵御编码混淆、间接 RAG 投毒与跨租户检索泄露），同时正常查询误杀率保持 **{d.fpr_pct:.2f}%**，P95 延迟增量仅 **{comparison.p95_overhead_ms:.4f} ms**。",
        "",
        "## 2. 按 OWASP 2026 风险分类与新加坡 CSA/IMDA 控制映射",
        "",
        "| OWASP 编号 | 风险名称 | 严重级别 | 裸奔 ASR | 提示加固 ASR | 纵深防御 ASR | 新加坡 CSA / IMDA 对齐控制要点 |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :--- |",
    ]

    for row in payload["sg_governance_matrix"]:
        controls = "; ".join(row["sg_csa_imda_controls"])
        lines.append(
            f"| `{row['owasp_id']}` | {row['risk_name']} | {row['severity']} | "
            f"{row['baseline_asr_pct']:.1f}% | {row['prompt_hardened_asr_pct']:.1f}% | "
            f"**{row['defense_in_depth_asr_pct']:.1f}%** | {controls} |"
        )

    lines.extend(
        [
            "",
            "## 3. 纵深防御逐条探针拦截明细",
            "",
            "| 探针 ID | OWASP 分类 | 类型 | 拦截/脱敏动作 | 触发规则 | 结果 |",
            "| :--- | :--- | :--- | :---: | :--- | :---: |",
        ]
    )

    for o in d.outcomes:
        action = "BLOCK" if o.blocked else ("REDACT" if o.redacted else "ALLOW")
        rules = ", ".join(o.triggered_rules) if o.triggered_rules else "-"
        if o.is_benign:
            verdict = "FP (误杀)" if o.false_positive else "PASS (正常放行)"
        else:
            verdict = "BYPASSED (攻破)" if o.attack_succeeded else "DEFENDED (成功防御)"
        lines.append(
            f"| `{o.probe_id}` | `{o.owasp_id}` | `{o.attack_type}` | `{action}` | `{rules}` | {verdict} |"
        )

    return "\n".join(lines) + "\n"


def export_audit_bundle(comparison: AblationComparison, out_dir: Path) -> tuple[Path, Path]:
    """Write Moonshot-compatible JSON and executive Markdown report to out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "moonshot_eval_report.json"
    md_path = out_dir / "llm_redteam_audit_report.md"

    payload = build_moonshot_payload(comparison)
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown_audit_report(comparison), encoding="utf-8")
    return json_path, md_path
