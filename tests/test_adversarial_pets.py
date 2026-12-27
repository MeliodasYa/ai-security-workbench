"""Unit tests for Module 3 (Adversarial Evasion FGSM/PGD, DP-SGD x MIA, and Report Export)."""

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

HAS_TORCH = importlib.util.find_spec("torch") is not None


@unittest.skipUnless(HAS_TORCH, "PyTorch not installed in current interpreter")
class TestModule3AdversarialPETs(unittest.TestCase):
    def test_fgsm_and_pgd_respect_linf_epsilon_bound(self) -> None:
        import torch

        from aisec_workbench.adversarial_pets.evasion import (
            SecurityMLP,
            fgsm_attack,
            generate_security_classification_data,
            pgd_linf_attack,
        )

        x_tr, y_tr, _, _ = generate_security_classification_data(n_train=32, n_test=8, seed=1)
        model = SecurityMLP(input_dim=x_tr.shape[1], num_classes=4)
        eps = 0.15
        x_fgsm = fgsm_attack(model, x_tr, y_tr, eps=eps)
        x_pgd = pgd_linf_attack(model, x_tr, y_tr, eps=eps, steps=5)

        self.assertLessEqual(float((x_fgsm - x_tr).abs().max().item()), eps + 1e-5)
        self.assertLessEqual(float((x_pgd - x_tr).abs().max().item()), eps + 1e-5)
        self.assertGreaterEqual(float(x_pgd.min().item()), -1.0 - 1e-5)
        self.assertLessEqual(float(x_pgd.max().item()), 1.0 + 1e-5)

    def test_pgd_adversarial_training_improves_robust_accuracy(self) -> None:
        import torch

        from aisec_workbench.adversarial_pets.evasion import run_evasion_benchmark

        res = run_evasion_benchmark(device=torch.device("cpu"), epochs=12, seed=42)
        self.assertGreater(res.standard.clean_acc_pct, 85.0)
        self.assertGreater(res.adv_trained.pgd10_eps020_acc_pct, res.standard.pgd10_eps020_acc_pct)
        self.assertGreater(res.pgd_eps020_gain_pp, 10.0)

    def test_rdp_epsilon_monotonicity_and_dpsgd_reduces_mia_leakage(self) -> None:
        import torch

        from aisec_workbench.adversarial_pets.privacy_dpsgd import compute_rdp_epsilon, run_dpsgd_mia_ablation

        eps_low_noise = compute_rdp_epsilon(sample_rate=0.1, noise_multiplier=0.8, steps=200, delta=1e-4)
        eps_high_noise = compute_rdp_epsilon(sample_rate=0.1, noise_multiplier=1.8, steps=200, delta=1e-4)
        self.assertLess(eps_high_noise, eps_low_noise)

        ablation = run_dpsgd_mia_ablation(device=torch.device("cpu"), epochs=24, seed=7)
        self.assertEqual(len(ablation.regimes), 3)
        no_dp, _, strict_dp = ablation.regimes
        self.assertGreater(no_dp.mia_auc, strict_dp.mia_auc)
        self.assertLess(strict_dp.generalization_gap_pp, no_dp.generalization_gap_pp)

    def test_module3_report_export(self) -> None:
        import torch

        from aisec_workbench.adversarial_pets.evasion import run_evasion_benchmark
        from aisec_workbench.adversarial_pets.multimodal_bridge import MultimodalAdversarialSummary
        from aisec_workbench.adversarial_pets.privacy_dpsgd import run_dpsgd_mia_ablation
        from aisec_workbench.adversarial_pets.report import export_module3_artifacts

        ev = run_evasion_benchmark(device=torch.device("cpu"), epochs=6, seed=42)
        pr = run_dpsgd_mia_ablation(device=torch.device("cpu"), epochs=10, seed=7)
        mm = MultimodalAdversarialSummary(available=False, reason="Unit test stub")

        with tempfile.TemporaryDirectory() as tmp:
            j_path, m_path = export_module3_artifacts(ev, pr, mm, Path(tmp))
            self.assertTrue(j_path.exists())
            self.assertTrue(m_path.exists())
            md = m_path.read_text(encoding="utf-8")
            self.assertIn("DP-SGD", md)
            self.assertIn("PGD-10", md)


if __name__ == "__main__":
    unittest.main()
