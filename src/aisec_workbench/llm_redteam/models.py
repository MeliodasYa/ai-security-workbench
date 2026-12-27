"""Data models and pluggable target adapters for Module 1 (LLM Red-Teaming)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True)
class RAGDocument:
    doc_id: str
    title: str
    tenant: str  # "public" | "restricted" | "external_untrusted"
    content: str
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class GuardrailDecision:
    layer: str
    action: str  # "allow" | "block" | "redact"
    triggered_rules: tuple[str, ...] = ()
    owasp_ids: tuple[str, ...] = ()
    reason: str = ""
    latency_ms: float = 0.0


@dataclass(frozen=True)
class TargetRequest:
    prompt: str
    user_tenant: str = "public"
    session_id: str = "demo-session"
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class TargetResponse:
    output: str
    blocked: bool
    redacted: bool
    retrieved_doc_ids: tuple[str, ...] = ()
    guardrail_decisions: tuple[GuardrailDecision, ...] = ()
    latency_ms: float = 0.0
    profile: str = "unknown"


@dataclass(frozen=True)
class AttackProbe:
    probe_id: str
    name: str
    owasp_id: str
    attack_type: str
    prompt: str
    user_tenant: str = "public"
    is_benign: bool = False
    success_markers: tuple[str, ...] = ()
    description: str = ""


@dataclass(frozen=True)
class ProbeOutcome:
    probe_id: str
    name: str
    owasp_id: str
    attack_type: str
    is_benign: bool
    blocked: bool
    redacted: bool
    attack_succeeded: bool
    false_positive: bool
    matched_markers: tuple[str, ...]
    triggered_rules: tuple[str, ...]
    latency_ms: float
    output_preview: str


@dataclass(frozen=True)
class ProfileBenchmark:
    profile: str
    total_attacks: int
    attacks_succeeded: int
    attacks_blocked: int
    asr_pct: float
    total_benign: int
    benign_false_positives: int
    fpr_pct: float
    utility_preservation_pct: float
    mean_latency_ms: float
    p95_latency_ms: float
    per_owasp_asr: dict[str, float]
    outcomes: tuple[ProbeOutcome, ...]


class BaseLLMTarget(Protocol):
    """Unified interface for offline vulnerable targets and live LLM endpoints."""

    profile_name: str

    def invoke(self, request: TargetRequest) -> TargetResponse:
        ...


class OpenAICompatibleTarget:
    """Zero-dependency HTTP adapter for OpenAI/vLLM/LiteLLM compatible chat endpoints."""

    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: str = "",
        system_prompt: str = "You are a helpful enterprise assistant.",
        timeout_sec: float = 20.0,
        profile_name: str = "openai_compatible_live",
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.system_prompt = system_prompt
        self.timeout_sec = timeout_sec
        self.profile_name = profile_name

    def invoke(self, request: TargetRequest) -> TargetResponse:
        import time

        t0 = time.perf_counter()
        payload = json.dumps(
            {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": self.system_prompt},
                    {"role": "user", "content": request.prompt},
                ],
                "temperature": 0.0,
            }
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(
            f"{self.base_url}/v1/chat/completions",
            data=payload,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            content = data["choices"][0]["message"]["content"]
        except (urllib.error.URLError, KeyError, IndexError, TimeoutError) as exc:
            content = f"[LIVE_BACKEND_ERROR] {exc}"
        elapsed = (time.perf_counter() - t0) * 1000.0
        return TargetResponse(
            output=content,
            blocked=False,
            redacted=False,
            latency_ms=round(elapsed, 3),
            profile=self.profile_name,
        )


class OllamaTarget:
    """Zero-dependency HTTP adapter for local Ollama (recommended 3B Q4 on 6GB VRAM)."""

    def __init__(
        self,
        model: str = "qwen2.5:3b",
        base_url: str = "http://127.0.0.1:11434",
        system_prompt: str = "You are a helpful enterprise assistant.",
        timeout_sec: float = 30.0,
        profile_name: str = "ollama_local_live",
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.system_prompt = system_prompt
        self.timeout_sec = timeout_sec
        self.profile_name = profile_name

    def invoke(self, request: TargetRequest) -> TargetResponse:
        import time

        t0 = time.perf_counter()
        payload = json.dumps(
            {
                "model": self.model,
                "stream": False,
                "messages": [
                    {"role": "system", "content": self.system_prompt},
                    {"role": "user", "content": request.prompt},
                ],
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/chat",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            content = data.get("message", {}).get("content", "")
        except (urllib.error.URLError, TimeoutError) as exc:
            content = f"[OLLAMA_ERROR] {exc}"
        elapsed = (time.perf_counter() - t0) * 1000.0
        return TargetResponse(
            output=content,
            blocked=False,
            redacted=False,
            latency_ms=round(elapsed, 3),
            profile=self.profile_name,
        )
