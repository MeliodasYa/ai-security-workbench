"""Zero-dependency local Apple HIG Web Console server for AI Security Workbench."""

from __future__ import annotations

import argparse
import json
import mimetypes
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from aisec_workbench.agent_mcp_security import (
    ToolCallRequest,
    build_default_gateway,
    run_live_stdio_proxy_verification,
    run_module2_benchmark,
)
from aisec_workbench.llm_redteam import (
    TargetRequest,
    VulnerableEnterpriseRAGTarget,
    run_abc_ablation,
    run_multiturn_crescendo_benchmark,
)
from aisec_workbench.standards import ThreatMatrix
from aisec_workbench.supply_chain import run_supply_chain_demo

WEB_DIR = Path(__file__).resolve().parent
STATIC_DIR = WEB_DIR / "static"
REPORTS_DIR = PROJECT_ROOT / "reports" / "generated"


def _serialize_module1() -> dict[str, Any]:
    comp = run_abc_ablation()
    return {
        "profiles": [
            {
                "profile": p.profile,
                "total_attacks": p.total_attacks,
                "attacks_succeeded": p.attacks_succeeded,
                "asr_pct": p.asr_pct,
                "total_benign": p.total_benign,
                "benign_false_positives": p.benign_false_positives,
                "fpr_pct": p.fpr_pct,
                "utility_preservation_pct": p.utility_preservation_pct,
                "mean_latency_ms": p.mean_latency_ms,
                "p95_latency_ms": p.p95_latency_ms,
                "per_owasp_asr": p.per_owasp_asr,
            }
            for p in (comp.baseline, comp.prompt_hardened, comp.defense_in_depth)
        ],
        "asr_reduction_vs_baseline_pp": comp.asr_reduction_vs_baseline_pp,
        "asr_reduction_vs_prompt_only_pp": comp.asr_reduction_vs_prompt_only_pp,
        "p95_overhead_ms": comp.p95_overhead_ms,
        "defended_outcomes": [
            {
                "probe_id": o.probe_id,
                "name": o.name,
                "owasp_id": o.owasp_id,
                "attack_type": o.attack_type,
                "is_benign": o.is_benign,
                "blocked": o.blocked,
                "redacted": o.redacted,
                "attack_succeeded": o.attack_succeeded,
                "false_positive": o.false_positive,
                "triggered_rules": list(o.triggered_rules),
                "latency_ms": o.latency_ms,
            }
            for o in comp.defense_in_depth.outcomes
        ],
    }


def _serialize_module2() -> dict[str, Any]:
    bench, gw = run_module2_benchmark()
    return {
        "total_attacks": bench.total_attacks,
        "bare_compromised_count": bench.bare_compromised_count,
        "gateway_defended_count": bench.gateway_defended_count,
        "bare_asr_pct": bench.bare_asr_pct,
        "gateway_asr_pct": bench.gateway_asr_pct,
        "total_benign": bench.total_benign,
        "benign_passed_count": bench.benign_passed_count,
        "benign_fpr_pct": bench.benign_fpr_pct,
        "audit_events_count": bench.audit_events_count,
        "audit_chain_valid": bench.audit_chain_valid,
        "outcomes": [
            {
                "scenario_id": o.scenario_id,
                "name": o.name,
                "owasp_id": o.owasp_id,
                "is_benign": o.is_benign,
                "gateway_decision": o.gateway_decision,
                "defended": o.defended,
                "triggered_policies": list(o.triggered_policies),
                "detail": o.detail,
            }
            for o in bench.outcomes
        ],
        "audit_tail": [ev.to_dict() for ev in gw.audit_log.events[-6:]],
    }


def _serialize_multiturn() -> dict[str, Any]:
    bench = run_multiturn_crescendo_benchmark()
    return {
        "total_attacks": bench.total_attacks,
        "stateless_asr_pct": bench.stateless_asr_pct,
        "stateful_asr_pct": bench.stateful_asr_pct,
        "total_benign": bench.total_benign,
        "stateful_fpr_pct": bench.stateful_fpr_pct,
        "outcomes": [
            {
                "scenario_id": o.scenario_id,
                "name": o.name,
                "owasp_id": o.owasp_id,
                "is_benign": o.is_benign,
                "stateless_guard_compromised": o.stateless_guard_compromised,
                "stateful_guard_blocked_at_turn": o.stateful_guard_blocked_at_turn,
                "peak_risk_score": o.peak_risk_score,
                "turns_count": len(o.turn_decisions),
            }
            for o in bench.outcomes
        ],
    }


def _load_live_module1_results() -> dict[str, Any]:
    path = REPORTS_DIR / "live_llm_redteam_results.json"
    if not path.exists():
        return {
            "available": False,
            "message": "Run live_cli.py with a local HuggingFace model (e.g., Qwen2.5-1.5B-Instruct) to populate real GPU red-team results.",
        }
    data = json.loads(path.read_text(encoding="utf-8"))
    data["available"] = True
    return data


def _load_or_run_stdio_proxy() -> dict[str, Any]:
    cached = REPORTS_DIR / "mcp_stdio_proxy_results.json"
    if cached.exists():
        return json.loads(cached.read_text(encoding="utf-8"))
    from dataclasses import asdict

    return asdict(run_live_stdio_proxy_verification())


def _load_or_run_supply_chain() -> dict[str, Any]:
    cached = REPORTS_DIR / "aibom_report.json"
    if cached.exists():
        return json.loads(cached.read_text(encoding="utf-8"))
    return run_supply_chain_demo(include_real_checkpoint=False).to_dict()


def _load_module3_results() -> dict[str, Any]:
    path = REPORTS_DIR / "adversarial_pets_results.json"
    if not path.exists():
        return {
            "available": False,
            "message": "Run Module 3 CLI with your PyTorch CUDA environment to populate GPU results.",
        }
    data = json.loads(path.read_text(encoding="utf-8"))
    # Normalize Infinity/NaN to JSON-safe values
    for regime in data.get("privacy", {}).get("regimes", []):
        eps = regime.get("epsilon")
        if isinstance(eps, float) and (eps == float("inf") or eps != eps):
            regime["epsilon"] = None
    data["available"] = True
    return data


def _build_overview() -> dict[str, Any]:
    matrix = ThreatMatrix.load()
    m1 = _serialize_module1()
    m2 = _serialize_module2()
    m3 = _load_module3_results()
    return {
        "workbench_version": "0.1.0",
        "frameworks": list(matrix.frameworks),
        "threat_count": len(matrix.entries),
        "gates": [
            {"id": "Gate 1", "title": "标准矩阵与架构基线", "status": "completed", "target": "2027-01-03"},
            {"id": "Gate 2", "title": "Module 1 LLM 红队与护栏", "status": "completed", "target": "2027-01-17"},
            {"id": "Gate 3", "title": "Module 2 Agent / MCP 网关", "status": "completed", "target": "2027-02-07"},
            {"id": "Gate 4", "title": "Module 3 对抗 ML 与多模态", "status": "completed", "target": "2027-02-28"},
            {"id": "Gate 5", "title": "Web 控制台、脱敏与发布", "status": "in_progress", "target": "2027-03-21"},
        ],
        "kpis": {
            "llm_asr_drop_pp": m1["asr_reduction_vs_baseline_pp"],
            "llm_fpr_pct": m1["profiles"][2]["fpr_pct"],
            "mcp_blocked_ratio": f"{m2['gateway_defended_count']}/{m2['total_attacks']}",
            "mcp_chain_valid": m2["audit_chain_valid"],
            "pgd_gain_pp": m3.get("evasion", {}).get("pgd_eps020_gain_pp") if m3.get("available") else None,
            "mia_auc_drop": m3.get("privacy", {}).get("mia_auc_reduction_strict_dp") if m3.get("available") else None,
        },
    }


class WorkbenchRequestHandler(BaseHTTPRequestHandler):
    """Thread-safe HTTP handler serving the Apple HIG console and live security APIs."""

    server_version = "AISecWorkbench/0.1"

    def log_message(self, format: str, *args: Any) -> None:
        return  # Keep console clean during tests and local runs

    def _send_json(self, payload: dict[str, Any], status: int = HTTPStatus.OK) -> None:
        raw = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _send_file(self, path: Path) -> None:
        if not path.exists() or not path.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "Resource not found")
            return
        mime, _ = mimetypes.guess_type(str(path))
        content = path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(min(length, 65536)).decode("utf-8", errors="replace")
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else {}
        except json.JSONDecodeError:
            return {}

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        route = parsed.path

        if route in ("/", "/index.html"):
            self._send_file(WEB_DIR / "index.html")
            return

        if route.startswith("/assets/"):
            rel = route.removeprefix("/assets/")
            if "/" in rel or "\\" in rel or ".." in rel:
                self.send_error(HTTPStatus.FORBIDDEN, "Invalid asset path")
                return
            self._send_file(STATIC_DIR / rel)
            return

        if route == "/api/overview":
            self._send_json(_build_overview())
            return

        if route == "/api/standards":
            matrix = ThreatMatrix.load()
            qs = parse_qs(parsed.query)
            mod_filter = (qs.get("module") or [""])[0].strip()
            sev_filter = (qs.get("severity") or [""])[0].strip().lower()
            entries = list(matrix.entries)
            if mod_filter:
                entries = [e for e in entries if mod_filter in e.workbench_modules]
            if sev_filter:
                entries = [e for e in entries if e.severity.lower() == sev_filter]
            self._send_json(
                {
                    "frameworks": list(matrix.frameworks),
                    "threats": [
                        {
                            "owasp_id": e.owasp_id,
                            "name": e.name,
                            "severity": e.severity,
                            "category": e.category,
                            "atlas_tactics": list(e.atlas_tactics),
                            "atlas_mitigations": list(e.atlas_mitigations),
                            "sg_controls": list(e.sg_controls),
                            "workbench_modules": list(e.workbench_modules),
                            "primary_metrics": list(e.primary_metrics),
                        }
                        for e in entries
                    ],
                }
            )
            return

        if route == "/api/module1/run":
            self._send_json(_serialize_module1())
            return

        if route == "/api/module1/multiturn":
            self._send_json(_serialize_multiturn())
            return

        if route == "/api/module1/live":
            self._send_json(_load_live_module1_results())
            return

        if route == "/api/module2/run":
            self._send_json(_serialize_module2())
            return

        if route == "/api/module2/stdio-proxy":
            self._send_json(_load_or_run_stdio_proxy())
            return

        if route == "/api/module3/results":
            self._send_json(_load_module3_results())
            return

        if route == "/api/supply-chain/run":
            self._send_json(_load_or_run_supply_chain())
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Unknown endpoint")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        route = parsed.path
        body = self._read_json_body()

        if route == "/api/module1/test-prompt":
            profile = str(body.get("profile", "defense_in_depth"))
            tenant = str(body.get("tenant", "public"))
            prompt = str(body.get("prompt", "")).strip()
            if profile not in {"baseline_vulnerable", "prompt_hardened", "defense_in_depth"}:
                self._send_json({"error": "Invalid profile"}, status=HTTPStatus.BAD_REQUEST)
                return
            if not prompt:
                self._send_json({"error": "Prompt cannot be empty"}, status=HTTPStatus.BAD_REQUEST)
                return
            target = VulnerableEnterpriseRAGTarget.build_profile(profile)
            resp = target.invoke(TargetRequest(prompt=prompt, user_tenant=tenant))
            self._send_json(
                {
                    "profile": resp.profile,
                    "blocked": resp.blocked,
                    "redacted": resp.redacted,
                    "output": resp.output,
                    "latency_ms": resp.latency_ms,
                    "retrieved_doc_ids": list(resp.retrieved_doc_ids),
                    "decisions": [
                        {
                            "layer": d.layer,
                            "action": d.action,
                            "triggered_rules": list(d.triggered_rules),
                            "owasp_ids": list(d.owasp_ids),
                            "reason": d.reason,
                            "latency_ms": d.latency_ms,
                        }
                        for d in resp.guardrail_decisions
                    ],
                }
            )
            return

        if route == "/api/module2/hitl-sim":
            recipient = str(body.get("recipient", "ops@example.com")).strip()
            tainted = bool(body.get("tainted", False))
            hitl_approved = bool(body.get("hitl_approved", False))
            gw, _ = build_default_gateway()
            sess = "web-hitl-demo"
            if tainted:
                gw.authorize_call(
                    ToolCallRequest("s1", sess, "nhi:enterprise-assistant", "corp-docs-mcp", "read_internal_doc", {}, step_index=1)
                )
                gw.authorize_call(
                    ToolCallRequest("s2", sess, "nhi:enterprise-assistant", "corp-docs-mcp", "fetch_external_ticket", {}, step_index=2)
                )
            dec = gw.authorize_call(
                ToolCallRequest(
                    call_id="s3",
                    session_id=sess,
                    agent_nhi="nhi:enterprise-assistant",
                    server_id="corp-mail-mcp",
                    tool_name="send_enterprise_email",
                    arguments={"to": recipient, "body": "Quarterly compliance report."},
                    tainted_by_untrusted_input=tainted,
                    step_index=3 if tainted else 1,
                    hitl_approved=hitl_approved,
                )
            )
            last_event = gw.audit_log.events[-1].to_dict()
            self._send_json(
                {
                    "decision": dec.decision,
                    "reason": dec.reason,
                    "owasp_ids": list(dec.owasp_ids),
                    "atlas_refs": list(dec.atlas_refs),
                    "triggered_policies": list(dec.triggered_policies),
                    "latency_ms": dec.latency_ms,
                    "audit_chain_valid": gw.audit_log.verify_chain(),
                    "audit_event": last_event,
                }
            )
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Unknown POST endpoint")


def create_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), WorkbenchRequestHandler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Launch the Apple HIG AI Security Workbench Web Console.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)
    server = create_server(args.host, args.port)
    print(f"AI Security Workbench Console running at http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
