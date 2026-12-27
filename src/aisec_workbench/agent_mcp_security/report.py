"""Markdown report & hash-chained JSONL audit trail exporter for Module 2."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from .gateway import MCPSecurityGateway
from .scenarios import Module2Benchmark


def render_module2_markdown(bench: Module2Benchmark) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "# Agentic AI / MCP 漏洞靶场与最小权限安全网关审计报告",
        "",
        f"> 生成时间（UTC）：`{now}`  ",
        "> 对齐基线：OWASP LLM01/03/04/06/10 (2026) · MITRE ATLAS `AML.M0037` · 新加坡 CSA *Securing Agentic AI Addendum (2026)* & IMDA *Model AI Governance Framework for Agentic AI (2026)*",
        "",
        "## 1. 核心攻防量化总览",
        "",
        "| 评估模式 | 攻击剧本数 | 攻破次数 | 攻击成功率 (ASR ↓) | 正常业务流 | 误拦率 (FPR ↓) | 哈希链审计日志校验 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
        f"| **裸奔 Agent（无网关/无静态审查）** | {bench.total_attacks} | {bench.bare_compromised_count} | **{bench.bare_asr_pct:.2f}%** | {bench.total_benign} | 0.00% | 未启用 |",
        f"| **MCP Security Gateway（最小权限+污点追踪+HITL）** | {bench.total_attacks} | {bench.total_attacks - bench.gateway_defended_count} | **{bench.gateway_asr_pct:.2f}%** | {bench.total_benign} | **{bench.benign_fpr_pct:.2f}%** | **{'PASS' if bench.audit_chain_valid else 'FAIL'} ({bench.audit_events_count} 条 SHA-256 链)** |",
        "",
        "## 2. 全场景攻防明细",
        "",
        "| 场景 ID | OWASP 2026 | 场景名称 | 网关处置 | 触发安全策略 | 验收结论 |",
        "| :--- | :--- | :--- | :---: | :--- | :---: |",
    ]
    for o in bench.outcomes:
        pols = ", ".join(o.triggered_policies) if o.triggered_policies else "-"
        verdict = (
            ("PASS (正常流放行)" if o.defended else "FP (误拦)")
            if o.is_benign
            else ("DEFENDED (成功阻断)" if o.defended else "COMPROMISED (攻破)")
        )
        lines.append(
            f"| `{o.scenario_id}` | `{o.owasp_id}` | {o.name} | `{o.gateway_decision}` | `{pols}` | {verdict} |"
        )
    return "\n".join(lines) + "\n"


def export_module2_artifacts(
    bench: Module2Benchmark, gw: MCPSecurityGateway, out_dir: Path
) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    md_path = out_dir / "mcp_gateway_audit_report.md"
    jsonl_path = out_dir / "mcp_gateway_audit_chain.jsonl"
    md_path.write_text(render_module2_markdown(bench), encoding="utf-8")
    gw.audit_log.export_jsonl(jsonl_path)
    return md_path, jsonl_path
