"""Module 2: Agentic AI Lethal Trifecta lab and least-privilege MCP Security Gateway."""

from .gateway import MCPSecurityGateway, SessionSecurityState
from .models import (
    AgentPolicy,
    AuditEvent,
    GatewayDecision,
    StaticScanFinding,
    TamperEvidentAuditLog,
    ToolCallRequest,
    ToolDefinition,
)
from .report import export_module2_artifacts, render_module2_markdown
from .scanner import MCPStaticScanner
from .scenarios import Module2Benchmark, ScenarioOutcome, build_default_gateway, run_module2_benchmark

__all__ = [
    "AgentPolicy",
    "AuditEvent",
    "GatewayDecision",
    "MCPSecurityGateway",
    "MCPStaticScanner",
    "Module2Benchmark",
    "ScenarioOutcome",
    "SessionSecurityState",
    "StaticScanFinding",
    "TamperEvidentAuditLog",
    "ToolCallRequest",
    "ToolDefinition",
    "build_default_gateway",
    "export_module2_artifacts",
    "render_module2_markdown",
    "run_module2_benchmark",
]
