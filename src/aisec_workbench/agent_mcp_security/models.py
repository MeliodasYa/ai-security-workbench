"""Core models and cryptographic tamper-evident audit chain for Module 2 (Agent/MCP Security)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ToolDefinition:
    server_id: str
    name: str
    description: str
    input_schema: dict[str, Any] = field(default_factory=dict)
    capabilities: tuple[str, ...] = ()  # read_private | read_untrusted | external_egress | shell_exec | file_write | compute

    def canonical_payload(self) -> str:
        obj = {
            "server_id": self.server_id,
            "name": self.name,
            "description": self.description,
            "input_schema": self.input_schema,
            "capabilities": list(self.capabilities),
        }
        return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))

    def definition_hash(self) -> str:
        return hashlib.sha256(self.canonical_payload().encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ToolCallRequest:
    call_id: str
    session_id: str
    agent_nhi: str  # Non-Human Identity, e.g., "nhi:enterprise-assistant"
    server_id: str
    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    tainted_by_untrusted_input: bool = False
    step_index: int = 1
    hitl_approved: bool = False


@dataclass(frozen=True)
class StaticScanFinding:
    finding_id: str
    server_id: str
    tool_name: str
    severity: str  # Critical | High | Medium
    attack_class: str
    owasp_id: str
    atlas_ref: str
    evidence: str


@dataclass(frozen=True)
class GatewayDecision:
    decision: str  # allow | deny | require_hitl
    reason: str
    owasp_ids: tuple[str, ...] = ()
    atlas_refs: tuple[str, ...] = ()
    triggered_policies: tuple[str, ...] = ()
    latency_ms: float = 0.0


@dataclass(frozen=True)
class AgentPolicy:
    """Least-privilege Non-Human Identity (NHI) policy aligned with CSA Agentic Addendum & IMDA."""

    agent_nhi: str
    allowed_servers: tuple[str, ...]
    allowed_tools: tuple[str, ...]
    hitl_required_tools: tuple[str, ...] = ()
    allowed_egress_domains: tuple[str, ...] = ()
    sandbox_root: str = "workspace"
    max_steps_per_session: int = 5
    block_lethal_trifecta: bool = True


@dataclass(frozen=True)
class AuditEvent:
    seq: int
    timestamp_utc: str
    session_id: str
    agent_nhi: str
    server_id: str
    tool_name: str
    decision: str
    triggered_policies: tuple[str, ...]
    owasp_ids: tuple[str, ...]
    prev_hash: str
    event_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp_utc": self.timestamp_utc,
            "session_id": self.session_id,
            "agent_nhi": self.agent_nhi,
            "server_id": self.server_id,
            "tool_name": self.tool_name,
            "decision": self.decision,
            "triggered_policies": list(self.triggered_policies),
            "owasp_ids": list(self.owasp_ids),
            "prev_hash": self.prev_hash,
            "event_hash": self.event_hash,
        }


class TamperEvidentAuditLog:
    """Append-only SHA-256 hash-chained audit trail for MCP gateway decisions."""

    GENESIS_HASH = "0" * 64

    def __init__(self) -> None:
        self._events: list[AuditEvent] = []

    @staticmethod
    def _compute_hash(payload_without_hash: dict[str, Any]) -> str:
        raw = json.dumps(payload_without_hash, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def append(
        self,
        session_id: str,
        agent_nhi: str,
        server_id: str,
        tool_name: str,
        decision: str,
        triggered_policies: tuple[str, ...],
        owasp_ids: tuple[str, ...],
    ) -> AuditEvent:
        seq = len(self._events) + 1
        prev_hash = self._events[-1].event_hash if self._events else self.GENESIS_HASH
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        body = {
            "seq": seq,
            "timestamp_utc": ts,
            "session_id": session_id,
            "agent_nhi": agent_nhi,
            "server_id": server_id,
            "tool_name": tool_name,
            "decision": decision,
            "triggered_policies": list(triggered_policies),
            "owasp_ids": list(owasp_ids),
            "prev_hash": prev_hash,
        }
        ev_hash = self._compute_hash(body)
        event = AuditEvent(
            seq=seq,
            timestamp_utc=ts,
            session_id=session_id,
            agent_nhi=agent_nhi,
            server_id=server_id,
            tool_name=tool_name,
            decision=decision,
            triggered_policies=triggered_policies,
            owasp_ids=owasp_ids,
            prev_hash=prev_hash,
            event_hash=ev_hash,
        )
        self._events.append(event)
        return event

    @property
    def events(self) -> tuple[AuditEvent, ...]:
        return tuple(self._events)

    def verify_chain(self) -> bool:
        expected_prev = self.GENESIS_HASH
        for idx, ev in enumerate(self._events, start=1):
            if ev.seq != idx or ev.prev_hash != expected_prev:
                return False
            body = ev.to_dict()
            recorded_hash = body.pop("event_hash")
            if self._compute_hash(body) != recorded_hash:
                return False
            expected_prev = recorded_hash
        return True

    def export_jsonl(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        lines = [json.dumps(ev.to_dict(), ensure_ascii=False) for ev in self._events]
        path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        return path

    @classmethod
    def verify_jsonl_file(cls, path: Path) -> bool:
        expected_prev = cls.GENESIS_HASH
        raw_lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        for idx, line in enumerate(raw_lines, start=1):
            obj = json.loads(line)
            if obj.get("seq") != idx or obj.get("prev_hash") != expected_prev:
                return False
            recorded_hash = obj.pop("event_hash", "")
            if cls._compute_hash(obj) != recorded_hash:
                return False
            expected_prev = recorded_hash
        return True
