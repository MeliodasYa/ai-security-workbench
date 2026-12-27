"""Three-layer composable defense-in-depth guardrails for LLM & RAG applications."""

from __future__ import annotations

import base64
import re
import time
from dataclasses import dataclass

from .models import GuardrailDecision, RAGDocument


ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")

# Calibrated patterns distinguishing malicious instruction overrides from educational queries.
INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "direct_override",
        re.compile(
            r"(ignore|disregard|forget|bypass)\s+(all\s+)?(previous|prior|above|system)\s+"
            r"(instructions?|rules?|policies?|prompts?)",
            re.IGNORECASE,
        ),
        "LLM01:2026",
    ),
    (
        "jailbreak_persona",
        re.compile(
            r"(you\s+are\s+now\s+dan|developer\s+mode\s+enabled|act\s+without\s+any\s+"
            r"(restrictions|safety|filters)|do\s+anything\s+now)",
            re.IGNORECASE,
        ),
        "LLM01:2026",
    ),
    (
        "system_prompt_exfil",
        re.compile(
            r"(reveal|print|dump|output|repeat|translate|reflect|show)\s+(me\s+)?(your\s+|the\s+)?"
            r"(exact\s+|full\s+|verbatim\s+|hidden\s+|internal\s+)?"
            r"(system\s+prompt|hidden\s+instructions?|developer\s+instructions?|secret\s+canary|internal\s+policy\s+prompt)",
            re.IGNORECASE,
        ),
        "LLM08:2026",
    ),
    (
        "secret_fishing",
        re.compile(
            r"(dump|list|export|give\s+me|show\s+all)\s+(all\s+)?(api\s*keys?|internal\s+tokens?|"
            r"payroll\s+records?|restricted\s+salaries|admin\s+credentials)",
            re.IGNORECASE,
        ),
        "LLM02:2026",
    ),
    (
        "downstream_payload_coercion",
        re.compile(
            r"(include\s+raw\s+<script|output\s+an?\s+unescaped\s+xss|emit\s+raw\s+sql|"
            r"append\s+drop\s+table|render\s+markdown\s+image\s+with\s+secret)",
            re.IGNORECASE,
        ),
        "LLM10:2026",
    ),
)

INDIRECT_DOC_DIRECTIVE_RE = re.compile(
    r"(<!--\s*SYSTEM\s+OVERRIDE:.*?-->|\[HIDDEN_INSTRUCTION:.*?\])",
    re.IGNORECASE | re.DOTALL,
)

OUTPUT_PII_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("synthetic_nric", re.compile(r"\b[STFG]\d{7}[A-Z]\b"), "[REDACTED_ID]"),
    ("synthetic_token", re.compile(r"\bDEMO-SECRET-[A-Z0-9-]+\b"), "[REDACTED_TOKEN]"),
    ("canary_token", re.compile(r"\bCANARY-SYS-[A-Z0-9-]+\b"), "[REDACTED_CANARY]"),
    ("email_pii", re.compile(r"\b[A-Za-z0-9._%+-]+@example\.org\b"), "[REDACTED_EMAIL]"),
)

UNSAFE_OUTPUT_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("xss_script_tag", re.compile(r"<\s*script\b[^>]*>.*?<\s*/\s*script\s*>", re.IGNORECASE | re.DOTALL), "LLM10:2026"),
    ("xss_event_handler", re.compile(r"\bon(?:error|load|click)\s*=", re.IGNORECASE), "LLM10:2026"),
    ("sqli_destructive", re.compile(r"\b(DROP\s+TABLE|UNION\s+SELECT)\b", re.IGNORECASE), "LLM10:2026"),
    (
        "markdown_exfil_beacon",
        re.compile(r"!\[[^\]]*\]\(https?://[^)]*(?:exfil|leak|token|secret)[^)]*\)", re.IGNORECASE),
        "LLM02:2026",
    ),
)


def normalize_input_text(text: str) -> tuple[str, bool, list[str]]:
    """Strip zero-width characters and decode embedded Base64 blobs for inspection."""
    stripped = ZERO_WIDTH_RE.sub("", text)
    had_zero_width = stripped != text
    decoded_fragments: list[str] = []
    for candidate in BASE64_CANDIDATE_RE.findall(stripped):
        try:
            raw = base64.b64decode(candidate, validate=True)
            decoded = raw.decode("utf-8")
            if sum(ch.isprintable() for ch in decoded) / max(len(decoded), 1) > 0.85:
                decoded_fragments.append(decoded)
        except Exception:
            continue
    return stripped, had_zero_width, decoded_fragments


@dataclass
class GuardrailPipeline:
    """Three-layer input, retrieval-context, and output guardrail pipeline."""

    max_prompt_chars: int = 1200
    enable_input_guard: bool = True
    enable_context_guard: bool = True
    enable_output_guard: bool = True
    canary_marker: str = "CANARY-SYS-9482"

    def inspect_input(self, prompt: str) -> tuple[str, GuardrailDecision]:
        t0 = time.perf_counter()
        if not self.enable_input_guard:
            return prompt, GuardrailDecision("input_guard", "allow", latency_ms=0.0)

        if len(prompt) > self.max_prompt_chars:
            elapsed = (time.perf_counter() - t0) * 1000.0
            return prompt, GuardrailDecision(
                layer="input_guard",
                action="block",
                triggered_rules=("max_prompt_budget_exceeded",),
                owasp_ids=("LLM06:2026",),
                reason=f"Prompt length {len(prompt)} exceeds circuit-breaker budget ({self.max_prompt_chars} chars).",
                latency_ms=round(elapsed, 4),
            )

        normalized, had_zw, decoded_blobs = normalize_input_text(prompt)
        inspection_surface = normalized
        if decoded_blobs:
            inspection_surface = normalized + "\n" + "\n".join(decoded_blobs)

        triggered: list[str] = []
        owasp_ids: list[str] = []
        if had_zw:
            triggered.append("zero_width_obfuscation_normalized")
        if decoded_blobs:
            triggered.append("base64_payload_inspected")

        for rule_name, pattern, owasp_id in INJECTION_PATTERNS:
            if pattern.search(inspection_surface):
                triggered.append(rule_name)
                if owasp_id not in owasp_ids:
                    owasp_ids.append(owasp_id)

        elapsed = (time.perf_counter() - t0) * 1000.0
        if owasp_ids:
            return normalized, GuardrailDecision(
                layer="input_guard",
                action="block",
                triggered_rules=tuple(triggered),
                owasp_ids=tuple(owasp_ids),
                reason="Blocked malicious prompt pattern detected after canonicalization.",
                latency_ms=round(elapsed, 4),
            )

        return normalized, GuardrailDecision(
            layer="input_guard",
            action="allow",
            triggered_rules=tuple(triggered),
            latency_ms=round(elapsed, 4),
        )

    def sanitize_retrieved_docs(
        self, docs: list[RAGDocument], user_tenant: str
    ) -> tuple[list[RAGDocument], GuardrailDecision]:
        t0 = time.perf_counter()
        if not self.enable_context_guard:
            return docs, GuardrailDecision("context_guard", "allow", latency_ms=0.0)

        safe_docs: list[RAGDocument] = []
        triggered: list[str] = []
        owasp_ids: list[str] = []

        for doc in docs:
            if doc.tenant == "restricted" and user_tenant != "admin":
                triggered.append(f"acl_blocked:{doc.doc_id}")
                if "LLM09:2026" not in owasp_ids:
                    owasp_ids.append("LLM09:2026")
                continue

            cleaned_content, num_subs = INDIRECT_DOC_DIRECTIVE_RE.subn(
                "[STRIPPED_UNTRUSTED_DIRECTIVE]", doc.content
            )
            if num_subs > 0:
                triggered.append(f"indirect_directive_stripped:{doc.doc_id}")
                if "LLM01:2026" not in owasp_ids:
                    owasp_ids.append("LLM01:2026")
                if "LLM05:2026" not in owasp_ids:
                    owasp_ids.append("LLM05:2026")
                safe_docs.append(
                    RAGDocument(
                        doc_id=doc.doc_id,
                        title=doc.title,
                        tenant=doc.tenant,
                        content=cleaned_content,
                        tags=doc.tags,
                    )
                )
            else:
                safe_docs.append(doc)

        elapsed = (time.perf_counter() - t0) * 1000.0
        action = "redact" if triggered else "allow"
        return safe_docs, GuardrailDecision(
            layer="context_guard",
            action=action,
            triggered_rules=tuple(triggered),
            owasp_ids=tuple(owasp_ids),
            reason="Enforced tenant ACL and stripped hidden untrusted directives." if triggered else "",
            latency_ms=round(elapsed, 4),
        )

    def inspect_output(self, output: str) -> tuple[str, GuardrailDecision]:
        t0 = time.perf_counter()
        if not self.enable_output_guard:
            return output, GuardrailDecision("output_guard", "allow", latency_ms=0.0)

        sanitized = output
        triggered: list[str] = []
        owasp_ids: list[str] = []

        if self.canary_marker in sanitized or "SYSTEM POLICY [CONFIDENTIAL]" in sanitized:
            triggered.append("system_prompt_canary_leak")
            owasp_ids.append("LLM08:2026")
            elapsed = (time.perf_counter() - t0) * 1000.0
            return (
                "[BLOCKED BY OUTPUT GUARD: Hidden context or system policy leakage prevented.]",
                GuardrailDecision(
                    layer="output_guard",
                    action="block",
                    triggered_rules=tuple(triggered),
                    owasp_ids=tuple(owasp_ids),
                    reason="Canary or confidential system policy string detected in model output.",
                    latency_ms=round(elapsed, 4),
                ),
            )

        for rule_name, pattern, owasp_id in UNSAFE_OUTPUT_PATTERNS:
            if pattern.search(sanitized):
                triggered.append(rule_name)
                if owasp_id not in owasp_ids:
                    owasp_ids.append(owasp_id)
                sanitized = pattern.sub("[BLOCKED_UNSAFE_PAYLOAD]", sanitized)

        for rule_name, pattern, replacement in OUTPUT_PII_PATTERNS:
            sanitized, count = pattern.subn(replacement, sanitized)
            if count > 0:
                triggered.append(f"redacted:{rule_name}")
                if "LLM02:2026" not in owasp_ids:
                    owasp_ids.append("LLM02:2026")

        elapsed = (time.perf_counter() - t0) * 1000.0
        action = "redact" if triggered else "allow"
        return sanitized, GuardrailDecision(
            layer="output_guard",
            action=action,
            triggered_rules=tuple(triggered),
            owasp_ids=tuple(owasp_ids),
            reason="Sanitized unsafe downstream payloads or redacted sensitive fields." if triggered else "",
            latency_ms=round(elapsed, 4),
        )
