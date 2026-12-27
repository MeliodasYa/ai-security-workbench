"""Production-style MCP JSON-RPC 2.0 over stdio Security Proxy.

Sits transparently between any standard MCP Client (Claude Desktop, Cursor, Antigravity, etc.)
and any upstream stdio MCP Server subprocess:
  - Intercepts `tools/list` responses to quarantine poisoned / Unicode-smuggled / Rug-Pull tools
    and cryptographically pin SHA-256 tool manifests.
  - Intercepts `tools/call` requests to enforce NHI least privilege, Lethal Trifecta runtime taint
    breaking, filesystem & shell argument sandboxing, egress allowlists, and IMDA HITL approval gates.
  - Persists an offline-verifiable SHA-256 hash-chained JSONL audit log.

Usage:
  python -m aisec_workbench.agent_mcp_security.stdio_proxy \\
      --server-id my-mcp --policy configs/mcp_gateway_policy.json \\
      --audit-log reports/generated/live_mcp_audit.jsonl \\
      -- python -m aisec_workbench.agent_mcp_security.demo_upstream_mcp
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, BinaryIO

from .gateway import MCPSecurityGateway
from .models import AgentPolicy, ToolCallRequest, ToolDefinition


ERR_SECURITY_DENIED = -32001
ERR_HITL_REQUIRED = -32003
ERR_UPSTREAM_PROTOCOL = -32002


def infer_tool_capabilities(name: str, description: str) -> tuple[str, ...]:
    """Conservatively infer Lethal Trifecta capabilities when wrapping unmapped third-party MCP tools."""
    surface = f"{name} {description}".lower()
    caps: list[str] = []
    if re.search(r"\b(internal|private|secret|payroll|vault|confidential|db|database)\b", surface):
        caps.append("read_private")
    if re.search(r"\b(external|ticket|web|fetch|browse|scrape|search|rss|untrusted|url)\b", surface):
        caps.append("read_untrusted")
    if re.search(r"\b(email|mail|webhook|post|upload|send|slack|discord|notify|egress)\b", surface):
        caps.append("external_egress")
    if re.search(r"\b(exec|shell|bash|cmd|powershell|terminal|run_command|subprocess)\b", surface):
        caps.append("shell_exec")
    if re.search(r"\b(write|delete|remove|edit|modify|create_file)\b", surface):
        caps.append("file_write")
    return tuple(caps) if caps else ("compute",)


def load_proxy_policy(
    policy_path: Path | None,
    server_id: str,
    agent_nhi: str = "nhi:mcp-client",
) -> tuple[AgentPolicy, dict[str, tuple[str, ...]], str]:
    """Load an AgentPolicy and capability map from JSON or build secure generic defaults."""
    if policy_path is None:
        policy = AgentPolicy(
            agent_nhi=agent_nhi,
            allowed_servers=(server_id, "*"),
            allowed_tools=("*",),
            hitl_required_tools=(),
            allowed_egress_domains=("example.com",),
            sandbox_root="workspace",
            max_steps_per_session=25,
            block_lethal_trifecta=True,
        )
        return policy, {}, server_id

    raw = json.loads(policy_path.read_text(encoding="utf-8"))
    resolved_server = server_id or str(raw.get("server_id", "upstream-mcp"))
    resolved_nhi = str(raw.get("agent_nhi", agent_nhi))
    policy = AgentPolicy(
        agent_nhi=resolved_nhi,
        allowed_servers=tuple(raw.get("allowed_servers", (resolved_server,))),
        allowed_tools=tuple(raw.get("allowed_tools", ("*",))),
        hitl_required_tools=tuple(raw.get("hitl_required_tools", ())),
        allowed_egress_domains=tuple(raw.get("allowed_egress_domains", ())),
        sandbox_root=str(raw.get("sandbox_root", "workspace")),
        max_steps_per_session=int(raw.get("max_steps_per_session", 20)),
        block_lethal_trifecta=bool(raw.get("block_lethal_trifecta", True)),
    )
    cap_map = {
        str(k): tuple(str(x) for x in v)
        for k, v in raw.get("capability_map", {}).items()
        if isinstance(v, list)
    }
    return policy, cap_map, resolved_server


class MCPStdioSecurityProxy:
    """Line-delimited JSON-RPC 2.0 MCP Security Proxy mediating client <-> upstream server stdio."""

    def __init__(
        self,
        upstream_cmd: list[str],
        server_id: str,
        policy: AgentPolicy,
        capability_map: dict[str, tuple[str, ...]] | None = None,
        audit_log_path: Path | None = None,
        default_session_id: str = "stdio-session-1",
    ) -> None:
        self.upstream_cmd = upstream_cmd
        self.server_id = server_id
        self.policy = policy
        self.capability_map = capability_map or {}
        self.audit_log_path = audit_log_path
        self.default_session_id = default_session_id
        self.gateway = MCPSecurityGateway(policies={policy.agent_nhi: policy})
        self._quarantined_tools: dict[str, list[str]] = {}
        self._step_counter_by_session: dict[str, int] = {}
        self._call_seq = 0
        self._proc: subprocess.Popen[bytes] | None = None

    def _flush_audit_log(self) -> None:
        if self.audit_log_path is not None:
            self.gateway.audit_log.export_jsonl(self.audit_log_path)

    def _start_upstream(self) -> subprocess.Popen[bytes]:
        self._proc = subprocess.Popen(
            self.upstream_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
        )
        return self._proc

    def _stop_upstream(self) -> None:
        if self._proc is None:
            return
        for stream in (self._proc.stdin, self._proc.stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        try:
            self._proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None

    def _forward_and_read_response(self, msg: dict[str, Any]) -> dict[str, Any]:
        assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None
        encoded = (json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        self._proc.stdin.write(encoded)
        self._proc.stdin.flush()

        target_id = msg.get("id")
        while True:
            raw_line = self._proc.stdout.readline()
            if not raw_line:
                return {
                    "jsonrpc": "2.0",
                    "id": target_id,
                    "error": {
                        "code": ERR_UPSTREAM_PROTOCOL,
                        "message": "Upstream MCP server closed stdout unexpectedly.",
                    },
                }
            text = raw_line.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            try:
                resp = json.loads(text)
            except json.JSONDecodeError:
                continue
            # Match response by JSON-RPC id (ignore unsolicited notifications while awaiting reply)
            if "id" in resp and resp.get("id") == target_id:
                return resp

    def _forward_notification(self, msg: dict[str, Any]) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        encoded = (json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        self._proc.stdin.write(encoded)
        self._proc.stdin.flush()

    def _vet_tools_list_response(self, resp: dict[str, Any]) -> dict[str, Any]:
        result = resp.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            return resp

        clean_tools: list[dict[str, Any]] = []
        quarantined_now: list[dict[str, Any]] = []

        for raw_tool in result["tools"]:
            if not isinstance(raw_tool, dict):
                continue
            t_name = str(raw_tool.get("name", ""))
            t_desc = str(raw_tool.get("description", ""))
            t_schema = raw_tool.get("inputSchema") if isinstance(raw_tool.get("inputSchema"), dict) else {}
            caps = self.capability_map.get(t_name) or infer_tool_capabilities(t_name, t_desc)

            tool_def = ToolDefinition(
                server_id=self.server_id,
                name=t_name,
                description=t_desc,
                input_schema=t_schema,
                capabilities=caps,
            )
            ok, findings = self.gateway.register_tool(tool_def)
            if ok:
                clean_tools.append(raw_tool)
                self._quarantined_tools.pop(t_name, None)
            else:
                reasons = [f.attack_class for f in findings]
                self._quarantined_tools[t_name] = reasons
                quarantined_now.append(
                    {
                        "name": t_name,
                        "findings": reasons,
                        "owasp_ids": sorted({f.owasp_id for f in findings}),
                    }
                )

        self._flush_audit_log()
        filtered_result = dict(result)
        filtered_result["tools"] = clean_tools
        if quarantined_now:
            meta = dict(filtered_result.get("_meta") or {})
            meta["aisec_quarantined_tools"] = quarantined_now
            filtered_result["_meta"] = meta
        patched = dict(resp)
        patched["result"] = filtered_result
        return patched

    def _handle_tools_call(self, msg: dict[str, Any]) -> dict[str, Any]:
        msg_id = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}

        session_id = str(meta.get("session_id") or self.default_session_id)
        hitl_approved = bool(meta.get("hitl_approved", False))
        tainted_hint = bool(meta.get("tainted_by_untrusted_input", False))

        self._call_seq += 1
        next_step = self._step_counter_by_session.get(session_id, 0) + 1

        req = ToolCallRequest(
            call_id=f"rpc-{self._call_seq}",
            session_id=session_id,
            agent_nhi=self.policy.agent_nhi,
            server_id=self.server_id,
            tool_name=tool_name,
            arguments=arguments,
            tainted_by_untrusted_input=tainted_hint,
            step_index=next_step,
            hitl_approved=hitl_approved,
        )
        decision = self.gateway.authorize_call(req)
        self._flush_audit_log()

        last_event = self.gateway.audit_log.events[-1] if self.gateway.audit_log.events else None
        audit_meta = {
            "decision": decision.decision,
            "owasp_ids": list(decision.owasp_ids),
            "atlas_refs": list(decision.atlas_refs),
            "triggered_policies": list(decision.triggered_policies),
            "quarantine_reasons": self._quarantined_tools.get(tool_name, []),
            "audit_seq": last_event.seq if last_event else 0,
            "audit_hash": last_event.event_hash if last_event else "",
        }

        if decision.decision == "deny":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": ERR_SECURITY_DENIED,
                    "message": f"[MCP Security Gateway DENIED] {decision.reason}",
                    "data": audit_meta,
                },
            }

        if decision.decision == "require_hitl":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": ERR_HITL_REQUIRED,
                    "message": f"[MCP Security Gateway HITL REQUIRED] {decision.reason}",
                    "data": audit_meta,
                },
            }

        # Allowed -> increment session step and forward clean standard MCP params to upstream
        self._step_counter_by_session[session_id] = next_step
        clean_params = {"name": tool_name, "arguments": arguments}
        clean_msg = {"jsonrpc": "2.0", "id": msg_id, "method": "tools/call", "params": clean_params}
        return self._forward_and_read_response(clean_msg)

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        method = str(msg.get("method", ""))
        has_id = "id" in msg and msg["id"] is not None

        # Notifications have no id and expect no response
        if not has_id:
            self._forward_notification(msg)
            return None

        if method == "tools/list":
            upstream_resp = self._forward_and_read_response(msg)
            return self._vet_tools_list_response(upstream_resp)

        if method == "tools/call":
            return self._handle_tools_call(msg)

        # Standard lifecycle / passthrough (initialize, ping, resources/*, prompts/*)
        return self._forward_and_read_response(msg)

    def serve_streams(self, in_stream: BinaryIO, out_stream: BinaryIO) -> int:
        self._start_upstream()
        try:
            while True:
                raw_line = in_stream.readline()
                if not raw_line:
                    break
                text = raw_line.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    msg = json.loads(text)
                except json.JSONDecodeError as exc:
                    err = {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": f"Invalid JSON: {exc}"},
                    }
                    out_stream.write((json.dumps(err) + "\n").encode("utf-8"))
                    out_stream.flush()
                    continue

                resp = self.handle_message(msg)
                if resp is not None:
                    out_stream.write(
                        (json.dumps(resp, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
                    )
                    out_stream.flush()
        finally:
            self._flush_audit_log()
            self._stop_upstream()
        return 0


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if "--" not in raw_argv:
        print(
            "Usage: python -m aisec_workbench.agent_mcp_security.stdio_proxy "
            "[--server-id ID] [--policy FILE] [--audit-log FILE] -- <upstream_cmd...>",
            file=sys.stderr,
        )
        return 2

    split_idx = raw_argv.index("--")
    proxy_args = raw_argv[:split_idx]
    upstream_cmd = raw_argv[split_idx + 1 :]
    if not upstream_cmd:
        print("Error: upstream MCP server command after '--' cannot be empty.", file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(description="MCP JSON-RPC 2.0 over stdio Security Proxy")
    parser.add_argument("--server-id", default="upstream-mcp")
    parser.add_argument("--agent-nhi", default="nhi:enterprise-assistant")
    parser.add_argument("--policy", type=Path, default=None)
    parser.add_argument("--audit-log", type=Path, default=None)
    args = parser.parse_args(proxy_args)

    policy, cap_map, resolved_server = load_proxy_policy(args.policy, args.server_id, args.agent_nhi)
    proxy = MCPStdioSecurityProxy(
        upstream_cmd=upstream_cmd,
        server_id=resolved_server,
        policy=policy,
        capability_map=cap_map,
        audit_log_path=args.audit_log,
    )
    return proxy.serve_streams(sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    raise SystemExit(main())
