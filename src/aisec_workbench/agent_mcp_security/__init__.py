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
from .proxy_eval import (
    ProxyStepResult,
    StdioProxyVerificationReport,
    export_stdio_proxy_artifacts,
    render_stdio_proxy_markdown,
    run_live_stdio_proxy_verification,
)
from .report import export_module2_artifacts, render_module2_markdown
from .scanner import MCPStaticScanner
from .scenarios import Module2Benchmark, ScenarioOutcome, build_default_gateway, run_module2_benchmark
from .stdio_proxy import MCPStdioSecurityProxy, infer_tool_capabilities, load_proxy_policy

__all__ = [
    "AgentPolicy",
    "AuditEvent",
    "GatewayDecision",
    "MCPSecurityGateway",
    "MCPStaticScanner",
    "MCPStdioSecurityProxy",
    "Module2Benchmark",
    "ProxyStepResult",
    "ScenarioOutcome",
    "SessionSecurityState",
    "StaticScanFinding",
    "StdioProxyVerificationReport",
    "TamperEvidentAuditLog",
    "ToolCallRequest",
    "ToolDefinition",
    "build_default_gateway",
    "export_module2_artifacts",
    "export_stdio_proxy_artifacts",
    "infer_tool_capabilities",
    "load_proxy_policy",
    "render_module2_markdown",
    "render_stdio_proxy_markdown",
    "run_live_stdio_proxy_verification",
    "run_module2_benchmark",
]
