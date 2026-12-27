"""Unit tests for AI Supply-Chain static Pickle/PyTorch/Safetensors auditor and AI-BOM."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from aisec_workbench.supply_chain import (
    audit_model_artifact,
    build_synthetic_malicious_pickle_bytes,
    build_synthetic_pytorch_zip_bytes,
    build_synthetic_safetensors_bytes,
    export_supply_chain_artifacts,
    run_supply_chain_demo,
)


class TestSupplyChainAudit(unittest.TestCase):
    def test_safetensors_validates_with_zero_risk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "adapter.safetensors"
            p.write_bytes(build_synthetic_safetensors_bytes())
            res = audit_model_artifact(p)
            self.assertEqual(res.status, "SAFE_TENSORS")
            self.assertEqual(res.risk_score, 0)
            self.assertEqual(res.metadata["tensor_count"], 1)

    def test_detects_os_system_and_stack_global_subprocess_rce_without_executing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p_raw = Path(tmp) / "evil.pkl"
            p_raw.write_bytes(build_synthetic_malicious_pickle_bytes("os_system"))
            res_raw = audit_model_artifact(p_raw)
            self.assertEqual(res_raw.status, "CRITICAL_RCE_DETECTED")
            self.assertTrue(any(f.target_callable == "os.system" for f in res_raw.findings))

            p_zip = Path(tmp) / "evil.pth"
            p_zip.write_bytes(build_synthetic_pytorch_zip_bytes(malicious=True))
            res_zip = audit_model_artifact(p_zip)
            self.assertEqual(res_zip.status, "CRITICAL_RCE_DETECTED")
            self.assertEqual(res_zip.format_type, "pytorch_zip_pickle")
            self.assertTrue(any(f.target_callable == "subprocess.Popen" for f in res_zip.findings))

    def test_clean_pytorch_zip_marked_legacy_clean(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "clean.pt"
            p.write_bytes(build_synthetic_pytorch_zip_bytes(malicious=False))
            res = audit_model_artifact(p)
            self.assertEqual(res.status, "PICKLE_CLEAN_LEGACY")
            self.assertEqual(len(res.findings), 0)

    def test_demo_and_aibom_export(self) -> None:
        report = run_supply_chain_demo(include_real_checkpoint=False)
        self.assertEqual(report.total_artifacts, 4)
        self.assertEqual(report.safe_tensors_count, 1)
        self.assertEqual(report.legacy_clean_pickle_count, 1)
        self.assertEqual(report.critical_rce_count, 2)

        with tempfile.TemporaryDirectory() as tmp:
            j_path, m_path = export_supply_chain_artifacts(report, Path(tmp))
            data = json.loads(j_path.read_text(encoding="utf-8"))
            self.assertEqual(data["schema"], "ai-bom-cyclonedx-lite-v1")
            self.assertIn("LLM04:2026", m_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
