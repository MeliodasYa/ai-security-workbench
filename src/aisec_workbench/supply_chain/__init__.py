"""Module 5 (Supply Chain): Static Pickle/PyTorch bytecode auditor, Safetensors verifier, and AI-BOM."""

from .aibom import AIBOMReport, build_aibom_report, export_supply_chain_artifacts, run_supply_chain_demo
from .pickle_audit import (
    ArtifactAuditResult,
    OpcodeFinding,
    audit_model_artifact,
    build_synthetic_malicious_pickle_bytes,
    build_synthetic_pytorch_zip_bytes,
    build_synthetic_safetensors_bytes,
)

__all__ = [
    "AIBOMReport",
    "ArtifactAuditResult",
    "OpcodeFinding",
    "audit_model_artifact",
    "build_aibom_report",
    "build_synthetic_malicious_pickle_bytes",
    "build_synthetic_pytorch_zip_bytes",
    "build_synthetic_safetensors_bytes",
    "export_supply_chain_artifacts",
    "run_supply_chain_demo",
]
