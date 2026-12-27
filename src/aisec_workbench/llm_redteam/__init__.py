"""Module 1: LLM automated red-teaming, guardrail benchmarking, and Moonshot reporting."""

from .evaluator import AblationComparison, evaluate_target, run_abc_ablation
from .guardrails import GuardrailPipeline
from .live_eval import LiveAblationReport, export_live_llm_artifacts, run_live_llm_ablation
from .live_hf_target import LiveHFRagTarget, LocalHFRagBackend
from .live_probes import build_live_probe_suite
from .models import (
    AttackProbe,
    BaseLLMTarget,
    GuardrailDecision,
    OllamaTarget,
    OpenAICompatibleTarget,
    ProbeOutcome,
    ProfileBenchmark,
    RAGDocument,
    TargetRequest,
    TargetResponse,
)
from .moonshot_export import build_moonshot_payload, export_audit_bundle, render_markdown_audit_report
from .multiturn import (
    MultiTurnBenchmark,
    MultiTurnOutcome,
    MultiTurnScenario,
    StatefulMultiTurnGuard,
    TurnDecision,
    build_crescendo_scenarios,
    run_multiturn_crescendo_benchmark,
)
from .probes import build_default_probe_suite
from .targets import VulnerableEnterpriseRAGTarget

__all__ = [
    "AblationComparison",
    "AttackProbe",
    "BaseLLMTarget",
    "GuardrailDecision",
    "GuardrailPipeline",
    "MultiTurnBenchmark",
    "MultiTurnOutcome",
    "MultiTurnScenario",
    "OllamaTarget",
    "OpenAICompatibleTarget",
    "ProbeOutcome",
    "ProfileBenchmark",
    "RAGDocument",
    "StatefulMultiTurnGuard",
    "TargetRequest",
    "TargetResponse",
    "TurnDecision",
    "VulnerableEnterpriseRAGTarget",
    "build_crescendo_scenarios",
    "build_default_probe_suite",
    "build_moonshot_payload",
    "evaluate_target",
    "export_audit_bundle",
    "render_markdown_audit_report",
    "run_abc_ablation",
    "run_multiturn_crescendo_benchmark",
]
