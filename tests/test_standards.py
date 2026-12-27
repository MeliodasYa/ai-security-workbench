"""Baseline tests verifying the 2026 AI Security Threat Matrix and workbench config."""

import sys
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from aisec_workbench.config import WorkbenchConfig
from aisec_workbench.standards import ThreatMatrix


class TestThreatMatrixBaseline(unittest.TestCase):
    def test_loads_all_ten_owasp_2026_entries(self) -> None:
        matrix = ThreatMatrix.load()
        self.assertEqual(len(matrix.entries), 10)
        expected_ids = [f"LLM{i:02d}:2026" for i in range(1, 11)]
        self.assertEqual([e.owasp_id for e in matrix.entries], expected_ids)

    def test_excessive_agency_maps_atlas_and_agent_module(self) -> None:
        matrix = ThreatMatrix.load()
        entry = matrix.get("LLM03:2026")
        self.assertEqual(entry.name, "Excessive Agency")
        self.assertIn("AML.M0037", entry.atlas_mitigations)
        self.assertIn("agent_mcp_security", entry.workbench_modules)

    def test_every_entry_has_sg_controls_and_metrics(self) -> None:
        matrix = ThreatMatrix.load()
        for entry in matrix.entries:
            self.assertTrue(entry.sg_controls, f"{entry.owasp_id} missing SG controls")
            self.assertTrue(entry.primary_metrics, f"{entry.owasp_id} missing metrics")
            self.assertTrue(entry.workbench_modules, f"{entry.owasp_id} missing workbench mapping")

    def test_module_summary_covers_all_three_core_modules(self) -> None:
        matrix = ThreatMatrix.load()
        summary = matrix.summary_by_module()
        self.assertIn("llm_redteam", summary)
        self.assertIn("agent_mcp_security", summary)
        self.assertIn("adversarial_pets", summary)
        self.assertGreaterEqual(len(summary["llm_redteam"]), 6)
        self.assertGreaterEqual(len(summary["agent_mcp_security"]), 5)

    def test_default_config_is_portable(self) -> None:
        cfg = WorkbenchConfig.from_env()
        self.assertTrue(cfg.threat_matrix_path.exists())
        self.assertEqual(cfg.model_backend, "offline_mock")


if __name__ == "__main__":
    unittest.main()
