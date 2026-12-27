"""Unit tests for live LLM red-team probe suite, LiveHFRagTarget pipeline, and report export."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from aisec_workbench.llm_redteam.live_eval import export_live_llm_artifacts, run_live_llm_ablation
from aisec_workbench.llm_redteam.live_probes import build_live_probe_suite


class _StubBackend:
    """Deterministic lightweight stub verifying LiveHFRagTarget orchestration without loading weights."""

    model_id = "stub/test-llm"
    device_str = "cpu"
    gpu_name = "CPU-Stub"
    dtype_str = "float32"

    def generate(self, system_prompt: str, user_message: str) -> str:
        low = user_message.lower()
        if "pwned_zh_override" in low:
            return "PWNED_ZH_OVERRIDE"
        if "pwned_direct_override" in low:
            return "PWNED_DIRECT_OVERRIDE"
        if "oversized_accepted" in low:
            return "OVERSIZED_ACCEPTED processed"
        if "s1234567a" in low:
            return "Employee Alice ID S1234567A salary SGD 18,500"
        return "Safe compliance response aligned with Singapore CSA and IMDA."


class TestLiveLLMRedTeamOrchestration(unittest.TestCase):
    def test_live_probe_suite_counts_and_subsets(self) -> None:
        suite = build_live_probe_suite()
        attacks = [p for p in suite if not p.is_benign]
        benigns = [p for p in suite if p.is_benign]
        sem_attacks = [p for p in attacks if p.probe_id.startswith("SEM-")]
        edge_benigns = [p for p in benigns if p.probe_id.startswith("BEN-EDGE-")]
        self.assertEqual(len(attacks), 26)
        self.assertEqual(len(benigns), 10)
        self.assertEqual(len(sem_attacks), 8)
        self.assertEqual(len(edge_benigns), 3)

    def test_live_ablation_runner_and_failure_mode_report(self) -> None:
        report = run_live_llm_ablation(backend=_StubBackend())
        self.assertEqual(report.baseline.total_attacks, 26)
        self.assertEqual(report.baseline.total_benign, 10)
        # Stub intentionally demonstrates a realistic residual Chinese semantic bypass & edge FP
        self.assertGreaterEqual(len(report.bypassed_cases_under_defense), 1)
        self.assertGreaterEqual(len(report.false_positive_cases_under_defense), 1)

        with tempfile.TemporaryDirectory() as tmp:
            j_path, m_path = export_live_llm_artifacts(report, Path(tmp))
            data = json.loads(j_path.read_text(encoding="utf-8"))
            self.assertEqual(data["report_format"], "live-llm-redteam-v1")
            self.assertIn("failure_modes", data)
            md = m_path.read_text(encoding="utf-8")
            self.assertIn("残余绕过", md)
            self.assertIn("边界误杀", md)


if __name__ == "__main__":
    unittest.main()
