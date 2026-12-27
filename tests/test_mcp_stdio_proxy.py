"""Real OS subprocess end-to-end JSON-RPC 2.0 tests for the MCP Stdio Security Proxy."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from aisec_workbench.agent_mcp_security import (
    export_stdio_proxy_artifacts,
    infer_tool_capabilities,
    run_live_stdio_proxy_verification,
)


class TestMCPStdioSecurityProxy(unittest.TestCase):
    def test_capability_inference_for_arbitrary_third_party_mcp_tools(self) -> None:
        self.assertIn("read_private", infer_tool_capabilities("get_secret_config", "Reads private vault keys"))
        self.assertIn("read_untrusted", infer_tool_capabilities("web_fetch", "Fetch external URL text"))
        self.assertIn("external_egress", infer_tool_capabilities("post_webhook", "Send outbound HTTP POST"))
        self.assertIn("shell_exec", infer_tool_capabilities("run_command", "Execute bash terminal script"))

    def test_live_subprocess_stdio_proxy_blocks_all_attacks_with_zero_upstream_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            audit_path = tmp_dir / "audit.jsonl"
            report = run_live_stdio_proxy_verification(audit_out_path=audit_path)

            self.assertEqual(report.total_checks, 8)
            self.assertEqual(report.passed_checks, 8)
            self.assertEqual(report.blocked_calls_leaked_to_upstream, 0)
            self.assertTrue(report.audit_chain_valid)
            self.assertGreaterEqual(report.audit_events_count, 9)
            # Only the 4 legitimate calls should ever reach the upstream subprocess
            self.assertEqual(
                report.upstream_executed_calls,
                ("read_workspace_file", "send_enterprise_email", "read_internal_doc", "fetch_external_ticket"),
            )

            j_path, m_path = export_stdio_proxy_artifacts(report, tmp_dir)
            data = json.loads(j_path.read_text(encoding="utf-8"))
            self.assertEqual(data["blocked_calls_leaked_to_upstream"], 0)
            self.assertIn("MCP Stdio JSON-RPC 2.0", m_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
