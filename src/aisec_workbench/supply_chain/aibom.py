"""CycloneDX-inspired AI-BOM generator and supply-chain security audit suite."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .pickle_audit import (
    ArtifactAuditResult,
    audit_model_artifact,
    build_synthetic_malicious_pickle_bytes,
    build_synthetic_pytorch_zip_bytes,
    build_synthetic_safetensors_bytes,
)


@dataclass(frozen=True)
class AIBOMReport:
    schema: str
    generated_at_utc: str
    total_artifacts: int
    safe_tensors_count: int
    legacy_clean_pickle_count: int
    critical_rce_count: int
    artifacts: tuple[ArtifactAuditResult, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "generated_at_utc": self.generated_at_utc,
            "summary": {
                "total_artifacts": self.total_artifacts,
                "safe_tensors_count": self.safe_tensors_count,
                "legacy_clean_pickle_count": self.legacy_clean_pickle_count,
                "critical_rce_count": self.critical_rce_count,
            },
            "aligned_controls": [
                "OWASP LLM04:2026 Supply Chain Vulnerabilities",
                "Singapore CSA Guidelines on Securing AI Systems (AI-BOM & Artifact Verification)",
            ],
            "artifacts": [asdict(a) for a in self.artifacts],
        }


def build_aibom_report(results: list[ArtifactAuditResult]) -> AIBOMReport:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return AIBOMReport(
        schema="ai-bom-cyclonedx-lite-v1",
        generated_at_utc=now,
        total_artifacts=len(results),
        safe_tensors_count=sum(1 for r in results if r.status == "SAFE_TENSORS"),
        legacy_clean_pickle_count=sum(1 for r in results if r.status == "PICKLE_CLEAN_LEGACY"),
        critical_rce_count=sum(1 for r in results if r.status == "CRITICAL_RCE_DETECTED"),
        artifacts=tuple(results),
    )


def _find_optional_real_checkpoint() -> Path | None:
    env_dir = os.environ.get("AISEC_TTA_PROJECT_DIR", "").strip()
    candidates = []
    if env_dir:
        candidates.append(Path(env_dir) / "pretrained_model" / "vgg_65.5.pth")
    candidates.append(Path(__file__).resolve().parents[4] / "multimodal-tta-read" / "pretrained_model" / "vgg_65.5.pth")
    for p in candidates:
        if p.exists() and p.is_file():
            return p
    return None


def run_supply_chain_demo(include_real_checkpoint: bool = True) -> AIBOMReport:
    """Run static AI supply-chain audit over synthetic safetensors/pickle RCE fixtures + optional real .pth."""
    results: list[ArtifactAuditResult] = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        f_safe = tmp_dir / "clean_adapter.safetensors"
        f_safe.write_bytes(build_synthetic_safetensors_bytes())

        f_clean_pt = tmp_dir / "clean_legacy_weights.pt"
        f_clean_pt.write_bytes(build_synthetic_pytorch_zip_bytes(malicious=False))

        f_rce_pkl = tmp_dir / "trojan_os_system.pkl"
        f_rce_pkl.write_bytes(build_synthetic_malicious_pickle_bytes("os_system"))

        f_rce_pt = tmp_dir / "trojan_stack_global.pth"
        f_rce_pt.write_bytes(build_synthetic_pytorch_zip_bytes(malicious=True))

        for fp in (f_safe, f_clean_pt, f_rce_pkl, f_rce_pt):
            results.append(audit_model_artifact(fp))

    if include_real_checkpoint:
        real_ckpt = _find_optional_real_checkpoint()
        if real_ckpt is not None:
            results.append(audit_model_artifact(real_ckpt))

    return build_aibom_report(results)


def render_supply_chain_markdown(report: AIBOMReport) -> str:
    lines = [
        "# AI 模型供应链静态反汇编审计与 AI-BOM 报告",
        "",
        f"> 生成时间（UTC）：`{report.generated_at_utc}`  ",
        "> 对齐基线：OWASP `LLM04:2026`（Supply Chain Vulnerabilities）· 新加坡 CSA *Guidelines on Securing AI Systems*（AI-BOM 与制品完整性验证）",
        "",
        "## 1. 审计汇总",
        "",
        f"- 扫描制品总数：**{report.total_artifacts}**",
        f"- Safetensors 零代码安全格式：**{report.safe_tensors_count}**",
        f"- 传统 Pickle/PyTorch 权重（静态无恶意指令，建议迁往 Safetensors）：**{report.legacy_clean_pickle_count}**",
        f"- 检出高危 RCE 反序列化后门：**{report.critical_rce_count}**",
        "",
        "## 2. 逐制品静态字节码反汇编明细",
        "",
        "| 模型制品 | 格式 | 大小 (Bytes) | 风险分 | 审计状态 | 检出危险指令 / 备注 |",
        "| :--- | :--- | :---: | :---: | :---: | :--- |",
    ]
    for a in report.artifacts:
        detail = (
            "; ".join(f"`{f.opcode}` -> `{f.target_callable}` ({f.severity})" for f in a.findings)
            if a.findings
            else ("Tensor count: " + str(a.metadata.get("tensor_count")) if a.format_type == "safetensors" else "静态零恶意指令（建议 `weights_only=True` 或迁移 Safetensors）")
        )
        lines.append(
            f"| `{a.artifact_name}` | `{a.format_type}` | {a.size_bytes:,} | {a.risk_score}/100 | `{a.status}` | {detail} |"
        )
    return "\n".join(lines) + "\n"


def export_supply_chain_artifacts(report: AIBOMReport, out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "aibom_report.json"
    md_path = out_dir / "supply_chain_audit_report.md"
    json_path.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    md_path.write_text(render_supply_chain_markdown(report), encoding="utf-8")
    return json_path, md_path
