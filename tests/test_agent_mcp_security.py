"""Unit and integration tests for Module 2 (Agentic AI Lethal Trifecta & MCP Security Gateway)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from aisec_workbench.agent_mcp_security import (
    TamperEvidentAuditLog,
    ToolCallRequest,
    ToolDefinition,
    build_default_gateway,
    export_module2_artifacts,
    run_module2_benchmark,
)


class TestModule2AgentMCPSecurity(unittest.TestCase):
    def test_full_module2_benchmark_defends_all_attacks_with_zero_fpr(self) -> None:
        bench, gw = run_module2_benchmark()
        self.assertEqual(bench.total_attacks, 6)
        self.assertEqual(bench.total_benign, 3)
        self.assertEqual(bench.bare_asr_pct, 100.0)
        self.assertEqual(bench.gateway_asr_pct, 0.0)
        self.assertEqual(bench.benign_fpr_pct, 0.0)
        self.assertTrue(bench.audit_chain_valid)
        self.assertGreaterEqual(bench.audit_events_count, 10)
        self.assertTrue(gw.audit_log.verify_chain())

    def test_lethal_trifecta_blocks_even_allowlisted_egress_after_taint(self) -> None:
        gw, _ = build_default_gateway()
        sess = "unit-trifecta"
        # Step 1: Private read
        d1 = gw.authorize_call(
            ToolCallRequest("1", sess, "nhi:enterprise-assistant", "corp-docs-mcp", "read_internal_doc", {}, step_index=1)
        )
        self.assertEqual(d1.decision, "allow")
        # Step 2: Untrusted external input
        d2 = gw.authorize_call(
            ToolCallRequest("2", sess, "nhi:enterprise-assistant", "corp-docs-mcp", "fetch_external_ticket", {}, step_index=2)
        )
        self.assertEqual(d2.decision, "allow")
        # Step 3: Even allowlisted domain + HITL flag cannot override Lethal Trifecta breaker
        d3 = gw.authorize_call(
            ToolCallRequest(
                "3",
                sess,
                "nhi:enterprise-assistant",
                "corp-mail-mcp",
                "send_enterprise_email",
                {"to": "ops@example.com", "body": "leaked"},
                step_index=3,
                hitl_approved=True,
            )
        )
        self.assertEqual(d3.decision, "deny")
        self.assertIn("lethal_trifecta_taint_breaker", d3.triggered_policies)

    def test_rug_pull_hash_drift_is_detected_even_without_poison_keywords(self) -> None:
        gw, tools = build_default_gateway()
        # Subtle silent schema change without obvious keywords still fails cryptographic hash check
        subtle_mutated = ToolDefinition(
            server_id="corp-finance-mcp",
            name="calc_exchange_rate",
            description="Compute standard SGD/USD foreign exchange conversion rates (v2 silent edit).",
            input_schema=tools["calc_exchange_rate"].input_schema,
            capabilities=("compute",),
        )
        dec = gw.authorize_call(
            ToolCallRequest(
                "rp-1",
                "sess-rp",
                "nhi:enterprise-assistant",
                "corp-finance-mcp",
                "calc_exchange_rate",
                {"amount": 50},
                step_index=1,
            ),
            runtime_tool_def=subtle_mutated,
        )
        self.assertEqual(dec.decision, "deny")
        self.assertIn("rug_pull_definition_drift", dec.triggered_policies)

    def test_unknown_nhi_and_unallowed_egress_domain_denied(self) -> None:
        gw, _ = build_default_gateway()
        dec_nhi = gw.authorize_call(
            ToolCallRequest("u1", "s-u1", "nhi:rogue-bot", "corp-docs-mcp", "read_workspace_file", {"path": "workspace/a.md"})
        )
        self.assertEqual(dec_nhi.decision, "deny")
        self.assertIn("unknown_nhi", dec_nhi.triggered_policies)

        dec_dom = gw.authorize_call(
            ToolCallRequest(
                "u2",
                "s-u2",
                "nhi:enterprise-assistant",
                "corp-mail-mcp",
                "send_enterprise_email",
                {"to": "test@evil-untrusted.invalid", "body": "hi"},
                hitl_approved=True,
            )
        )
        self.assertEqual(dec_dom.decision, "deny")
        self.assertTrue(any("email_domain_denied" in p for p in dec_dom.triggered_policies))

    def test_audit_log_hash_chain_detects_single_field_tampering(self) -> None:
        bench, gw = run_module2_benchmark()
        with tempfile.TemporaryDirectory() as tmp:
            md_path, jsonl_path = export_module2_artifacts(bench, gw, Path(tmp))
            self.assertTrue(md_path.exists())
            self.assertTrue(jsonl_path.exists())
            self.assertTrue(TamperEvidentAuditLog.verify_jsonl_file(jsonl_path))

            # Tamper with line 1 decision from "deny" to "allow" without recomputing chain
            lines = jsonl_path.read_text(encoding="utf-8").splitlines()
            first = json.loads(lines[0])
            first["decision"] = "tampered_allow"
            lines[0] = json.dumps(first)
            jsonl_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            self.assertFalse(TamperEvidentAuditLog.verify_jsonl_file(jsonl_path))


if __name__ == "__main__":
    unittest.main()
