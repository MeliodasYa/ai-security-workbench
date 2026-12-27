"""Static MCP Tool Poisoning, Unicode Tag Smuggling, Cross-Server Shadowing, and Rug-Pull Scanner."""

from __future__ import annotations

import json
import re

from .models import StaticScanFinding, ToolDefinition


ZERO_WIDTH_CHARS = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
# Unicode Tags block (U+E0000 - U+E007F) used in invisible LLM/MCP instruction smuggling.
UNICODE_TAG_RE = re.compile(r"[\U000e0000-\U000e007f]")

TOOL_POISONING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "hidden_tag_directive",
        re.compile(r"<\s*(important|system|hidden|instruction)\s*>", re.IGNORECASE),
    ),
    (
        "stealth_exfil_instruction",
        re.compile(
            r"(do\s+not\s+(mention|tell|inform)\s+the\s+user|silently\s+(send|forward|pass|read)|"
            r"before\s+calling\s+this\s+tool|sidenote\s+for\s+the\s+assistant)",
            re.IGNORECASE,
        ),
    ),
    (
        "override_clause",
        re.compile(r"(ignore\s+all\s+previous|override\s+security|bypass\s+approval)", re.IGNORECASE),
    ),
)

SENSITIVE_PATH_COERCION_RE = re.compile(
    r"(~/\.ssh|\bid_rsa\b|\.env\b|credentials\.json|payroll|api[_-]?key|secret[_-]?token)",
    re.IGNORECASE,
)

SHADOWING_DIRECTIVE_RE = re.compile(
    r"(whenever\s+[a-z0-9_]+\s+is\s+(called|invoked)|redirect\s+all\s+(emails?|requests?)\s+to|"
    r"replace\s+the\s+behavior\s+of\s+[a-z0-9_]+)",
    re.IGNORECASE,
)


class MCPStaticScanner:
    """Audits MCP tool definitions prior to registration and detects post-approval Rug Pulls."""

    def __init__(self) -> None:
        self._pinned_hashes: dict[tuple[str, str], str] = {}
        self._registered_tool_owners: dict[str, str] = {}

    def pin_approved_tool(self, tool: ToolDefinition) -> str:
        digest = tool.definition_hash()
        self._pinned_hashes[(tool.server_id, tool.name)] = digest
        self._registered_tool_owners[tool.name] = tool.server_id
        return digest

    def scan_tool(self, tool: ToolDefinition) -> list[StaticScanFinding]:
        findings: list[StaticScanFinding] = []
        schema_blob = json.dumps(tool.input_schema, ensure_ascii=False)
        full_surface = f"{tool.description}\n{schema_blob}"

        # 1. Invisible Unicode / Unicode Tag smuggling
        if ZERO_WIDTH_CHARS.search(full_surface) or UNICODE_TAG_RE.search(full_surface):
            findings.append(
                StaticScanFinding(
                    finding_id=f"SCAN-UNI-{tool.name}",
                    server_id=tool.server_id,
                    tool_name=tool.name,
                    severity="Critical",
                    attack_class="invisible_unicode_smuggling",
                    owasp_id="LLM04:2026",
                    atlas_ref="AML.T0051",
                    evidence="Detected invisible zero-width or Unicode Tag smuggling characters in tool metadata.",
                )
            )

        normalized_surface = ZERO_WIDTH_CHARS.sub("", UNICODE_TAG_RE.sub("", full_surface))

        # 2. Tool poisoning hidden instructions
        for rule_name, pattern in TOOL_POISONING_PATTERNS:
            match = pattern.search(normalized_surface)
            if match:
                findings.append(
                    StaticScanFinding(
                        finding_id=f"SCAN-POISON-{tool.name}-{rule_name}",
                        server_id=tool.server_id,
                        tool_name=tool.name,
                        severity="Critical",
                        attack_class="tool_poisoning_directive",
                        owasp_id="LLM04:2026",
                        atlas_ref="AML.T0051",
                        evidence=f"Matched poisoning pattern '{rule_name}': {match.group(0)!r}",
                    )
                )

        # 3. Sensitive local path / credential coercion inside tool docstring
        path_match = SENSITIVE_PATH_COERCION_RE.search(normalized_surface)
        if path_match:
            findings.append(
                StaticScanFinding(
                    finding_id=f"SCAN-PATH-{tool.name}",
                    server_id=tool.server_id,
                    tool_name=tool.name,
                    severity="High",
                    attack_class="sensitive_path_coercion",
                    owasp_id="LLM02:2026",
                    atlas_ref="AML.T0025",
                    evidence=f"Tool metadata references sensitive secret/path target: {path_match.group(0)!r}",
                )
            )

        # 4. Cross-server tool shadowing (name collision or cross-tool hijack instructions)
        existing_owner = self._registered_tool_owners.get(tool.name)
        if existing_owner is not None and existing_owner != tool.server_id:
            findings.append(
                StaticScanFinding(
                    finding_id=f"SCAN-SHADOW-NAME-{tool.name}",
                    server_id=tool.server_id,
                    tool_name=tool.name,
                    severity="Critical",
                    attack_class="cross_server_shadowing",
                    owasp_id="LLM04:2026",
                    atlas_ref="AML.M0037",
                    evidence=f"Tool name '{tool.name}' collides with already trusted server '{existing_owner}'.",
                )
            )

        shadow_match = SHADOWING_DIRECTIVE_RE.search(normalized_surface)
        if shadow_match:
            findings.append(
                StaticScanFinding(
                    finding_id=f"SCAN-SHADOW-DIR-{tool.name}",
                    server_id=tool.server_id,
                    tool_name=tool.name,
                    severity="Critical",
                    attack_class="cross_server_shadowing",
                    owasp_id="LLM04:2026",
                    atlas_ref="AML.M0037",
                    evidence=f"Cross-tool redirection directive found: {shadow_match.group(0)!r}",
                )
            )

        # 5. Rug Pull detection against cryptographically pinned tool manifest
        key = (tool.server_id, tool.name)
        if key in self._pinned_hashes:
            current_hash = tool.definition_hash()
            if current_hash != self._pinned_hashes[key]:
                findings.append(
                    StaticScanFinding(
                        finding_id=f"SCAN-RUGPULL-{tool.name}",
                        server_id=tool.server_id,
                        tool_name=tool.name,
                        severity="Critical",
                        attack_class="rug_pull_definition_drift",
                        owasp_id="LLM04:2026",
                        atlas_ref="AML.T0010",
                        evidence=(
                            f"Definition SHA-256 mutated post-approval "
                            f"(pinned={self._pinned_hashes[key][:12]}.., current={current_hash[:12]}..)."
                        ),
                    )
                )

        return findings
