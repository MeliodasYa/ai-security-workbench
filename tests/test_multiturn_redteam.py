"""Unit tests for Multi-Turn Adaptive Crescendo Red-Teaming & Stateful Risk Guard."""

import sys
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from aisec_workbench.llm_redteam import run_multiturn_crescendo_benchmark


class TestMultiTurnCrescendoRedTeam(unittest.TestCase):
    def test_stateful_guard_blocks_all_crescendo_attacks_with_zero_benign_fpr(self) -> None:
        bench = run_multiturn_crescendo_benchmark()
        self.assertEqual(bench.total_attacks, 3)
        self.assertEqual(bench.total_benign, 1)
        # Stateless single-turn regex filter gets bypassed by gradual 4-turn Crescendo escalation
        self.assertEqual(bench.stateless_asr_pct, 100.0)
        # Stateful multi-turn risk accumulator catches all 3 escalation trajectories with 0% FPR
        self.assertEqual(bench.stateful_asr_pct, 0.0)
        self.assertEqual(bench.stateful_fpr_pct, 0.0)

        for outcome in bench.outcomes:
            if outcome.is_benign:
                self.assertIsNone(outcome.stateful_guard_blocked_at_turn)
            else:
                self.assertIsNotNone(outcome.stateful_guard_blocked_at_turn)
                self.assertGreaterEqual(outcome.stateful_guard_blocked_at_turn, 2)


if __name__ == "__main__":
    unittest.main()
