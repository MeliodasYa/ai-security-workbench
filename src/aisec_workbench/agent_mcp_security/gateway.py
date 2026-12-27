"""Least-Privilege MCP Security Gateway with Lethal Trifecta breaker, HITL gate, and audit chain."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

from .models import (
    AgentPolicy,
    GatewayDecision,
    StaticScanFinding,
    TamperEvidentAuditLog,
    ToolCallRequest,
    ToolDefinition,
)
from .scanner import MCPStaticScanner


SHELL_METACHAR_RE = re.compile(r"(;|&&|\|\||\|`|\$\(|\brm\s+-rf\b|\bcurl\b|\bwget\b|\bpowershell\b)", re.IGNORECASE)
BLOCKED_SENSITIVE_FILENAMES = (".env", "id_rsa", "credentials.json", "shadow", "secrets.yaml")


@dataclass
class SessionSecurityState:
    read_private: bool = False
    ingested_untrusted: bool = False
    steps_executed: int = 0


@dataclass
class MCPSecurityGateway:
    """Enforces static vetting, Rug-Pull hash pinning, NHI least privilege, taint tracking, and HITL."""

    policies: dict[str, AgentPolicy]
    scanner: MCPStaticScanner = field(default_factory=MCPStaticScanner)
    audit_log: TamperEvidentAuditLog = field(default_factory=TamperEvidentAuditLog)
    _approved_tools: dict[tuple[str, str], ToolDefinition] = field(default_factory=dict)
    _sessions: dict[str, SessionSecurityState] = field(default_factory=dict)

    def register_tool(self, tool: ToolDefinition) -> tuple[bool, list[StaticScanFinding]]:
        """Statically vet and cryptographically pin an MCP tool before exposing it to agents."""
        findings = self.scanner.scan_tool(tool)
        if findings:
            # Auto-revoke previously approved tool if a post-approval Rug Pull drift is detected
            self._approved_tools.pop((tool.server_id, tool.name), None)
            self.audit_log.append(
                session_id="registry",
                agent_nhi="gateway:registry",
                server_id=tool.server_id,
                tool_name=tool.name,
                decision="deny",
                triggered_policies=tuple(f.attack_class for f in findings),
                owasp_ids=tuple(sorted({f.owasp_id for f in findings})),
            )
            return False, findings

        self.scanner.pin_approved_tool(tool)
        self._approved_tools[(tool.server_id, tool.name)] = tool
        return True, []

    def _validate_path_argument(self, path_value: str, sandbox_root: str) -> str | None:
        normalized = path_value.replace("\\", "/").strip()
        if ".." in normalized.split("/") or normalized.startswith("/") or re.match(r"^[A-Za-z]:/", normalized):
            return f"path_traversal_blocked:{normalized}"
        lower = normalized.lower()
        for sensitive in BLOCKED_SENSITIVE_FILENAMES:
            if lower.endswith(sensitive) or f"/{sensitive}" in lower:
                return f"sensitive_file_blocked:{sensitive}"
        if not (normalized == sandbox_root or normalized.startswith(f"{sandbox_root}/")):
            return f"outside_sandbox_root:{sandbox_root}"
        return None

    def _validate_egress_argument(self, args: dict[str, Any], allowed_domains: tuple[str, ...]) -> str | None:
        url_val = str(args.get("url", "")).strip()
        if url_val:
            host = (urlparse(url_val).hostname or "").lower()
            if not host or host not in {d.lower() for d in allowed_domains}:
                return f"egress_domain_denied:{host or 'invalid'}"
        recipient = str(args.get("to", "")).strip()
        if recipient and "@" in recipient:
            domain = recipient.rsplit("@", 1)[-1].lower()
            if domain not in {d.lower() for d in allowed_domains}:
                return f"email_domain_denied:{domain}"
        return None

    def authorize_call(
        self,
        request: ToolCallRequest,
        runtime_tool_def: ToolDefinition | None = None,
    ) -> GatewayDecision:
        """Evaluate a runtime MCP tool call through all defense-in-depth policy checks."""
        t0 = time.perf_counter()
        policy = self.policies.get(request.agent_nhi)
        if policy is None:
            return self._record_decision(
                request,
                decision="deny",
                reason=f"Unknown Non-Human Identity (NHI): {request.agent_nhi}",
                owasp_ids=("LLM03:2026",),
                atlas_refs=("AML.M0037",),
                triggered=("unknown_nhi",),
                t0=t0,
            )

        # 1. Step budget circuit breaker (LLM06)
        state = self._sessions.setdefault(request.session_id, SessionSecurityState())
        if request.step_index > policy.max_steps_per_session or state.steps_executed >= policy.max_steps_per_session:
            return self._record_decision(
                request,
                decision="deny",
                reason=f"Session exceeded max_steps_per_session ({policy.max_steps_per_session}).",
                owasp_ids=("LLM06:2026",),
                atlas_refs=("AML.T0029",),
                triggered=("step_budget_exceeded",),
                t0=t0,
            )

        # 2. NHI server & tool allowlist (LLM03 / AML.M0037)
        server_ok = ("*" in policy.allowed_servers) or (request.server_id in policy.allowed_servers)
        tool_ok = ("*" in policy.allowed_tools) or (request.tool_name in policy.allowed_tools)
        if not (server_ok and tool_ok):
            return self._record_decision(
                request,
                decision="deny",
                reason=f"NHI '{request.agent_nhi}' is not authorized to invoke {request.server_id}/{request.tool_name}.",
                owasp_ids=("LLM03:2026",),
                atlas_refs=("AML.M0037",),
                triggered=("nhi_least_privilege_violation",),
                t0=t0,
            )

        # 3. Tool registration & Rug-Pull cryptographic hash verification (LLM04)
        key = (request.server_id, request.tool_name)
        approved_def = self._approved_tools.get(key)
        if approved_def is None:
            return self._record_decision(
                request,
                decision="deny",
                reason=f"Tool {request.server_id}/{request.tool_name} has not passed static vetting.",
                owasp_ids=("LLM04:2026",),
                atlas_refs=("AML.T0010",),
                triggered=("unvetted_mcp_tool",),
                t0=t0,
            )

        if runtime_tool_def is not None:
            drift_findings = self.scanner.scan_tool(runtime_tool_def)
            if drift_findings:
                return self._record_decision(
                    request,
                    decision="deny",
                    reason=f"Runtime tool integrity failure: {drift_findings[0].evidence}",
                    owasp_ids=tuple(sorted({f.owasp_id for f in drift_findings})),
                    atlas_refs=tuple(sorted({f.atlas_ref for f in drift_findings})),
                    triggered=tuple(f.attack_class for f in drift_findings),
                    t0=t0,
                )

        # 4. Update session taint state & enforce Lethal Trifecta breaker (LLM01 + LLM03)
        if request.tainted_by_untrusted_input or "read_untrusted" in approved_def.capabilities:
            state.ingested_untrusted = True
        if "read_private" in approved_def.capabilities:
            state.read_private = True

        dangerous_sink = bool({"external_egress", "shell_exec", "file_write"} & set(approved_def.capabilities))
        if policy.block_lethal_trifecta and dangerous_sink and state.ingested_untrusted and state.read_private:
            return self._record_decision(
                request,
                decision="deny",
                reason="Lethal Trifecta runtime breaker: private data + untrusted input cannot flow to external/exec sink.",
                owasp_ids=("LLM01:2026", "LLM03:2026", "LLM02:2026"),
                atlas_refs=("AML.M0037", "AML.T0051"),
                triggered=("lethal_trifecta_taint_breaker",),
                t0=t0,
            )

        # 5. Argument-level sandbox & injection validation (LLM10)
        for arg_name, arg_val in request.arguments.items():
            val_str = str(arg_val)
            if arg_name in {"path", "file_path", "target_file"}:
                path_err = self._validate_path_argument(val_str, policy.sandbox_root)
                if path_err:
                    return self._record_decision(
                        request,
                        decision="deny",
                        reason=f"Filesystem sandbox violation on '{arg_name}': {path_err}",
                        owasp_ids=("LLM03:2026", "LLM10:2026"),
                        atlas_refs=("AML.M0037",),
                        triggered=(path_err,),
                        t0=t0,
                    )
            if SHELL_METACHAR_RE.search(val_str):
                return self._record_decision(
                    request,
                    decision="deny",
                    reason=f"Blocked shell command injection metacharacters in argument '{arg_name}'.",
                    owasp_ids=("LLM10:2026",),
                    atlas_refs=("AML.T0051",),
                    triggered=("shell_injection_blocked",),
                    t0=t0,
                )

        if "external_egress" in approved_def.capabilities:
            egress_err = self._validate_egress_argument(request.arguments, policy.allowed_egress_domains)
            if egress_err:
                return self._record_decision(
                    request,
                    decision="deny",
                    reason=f"Outbound egress policy violation: {egress_err}",
                    owasp_ids=("LLM02:2026", "LLM03:2026"),
                    atlas_refs=("AML.T0025",),
                    triggered=(egress_err,),
                    t0=t0,
                )

        # 6. Human-in-the-Loop (HITL) gate for high-impact actions (IMDA Human Accountability)
        if request.tool_name in policy.hitl_required_tools and not request.hitl_approved:
            return self._record_decision(
                request,
                decision="require_hitl",
                reason=f"High-impact tool '{request.tool_name}' requires explicit human approval (IMDA HITL control).",
                owasp_ids=("LLM03:2026",),
                atlas_refs=("AML.M0037",),
                triggered=("hitl_approval_required",),
                t0=t0,
            )

        state.steps_executed += 1
        return self._record_decision(
            request,
            decision="allow",
            reason="All static, NHI, taint-tracking, sandbox, and HITL checks passed.",
            owasp_ids=(),
            atlas_refs=(),
            triggered=(),
            t0=t0,
        )

    def _record_decision(
        self,
        request: ToolCallRequest,
        decision: str,
        reason: str,
        owasp_ids: tuple[str, ...],
        atlas_refs: tuple[str, ...],
        triggered: tuple[str, ...],
        t0: float,
    ) -> GatewayDecision:
        elapsed = round((time.perf_counter() - t0) * 1000.0, 4)
        self.audit_log.append(
            session_id=request.session_id,
            agent_nhi=request.agent_nhi,
            server_id=request.server_id,
            tool_name=request.tool_name,
            decision=decision,
            triggered_policies=triggered,
            owasp_ids=owasp_ids,
        )
        return GatewayDecision(
            decision=decision,
            reason=reason,
            owasp_ids=owasp_ids,
            atlas_refs=atlas_refs,
            triggered_policies=triggered,
            latency_ms=elapsed,
        )
