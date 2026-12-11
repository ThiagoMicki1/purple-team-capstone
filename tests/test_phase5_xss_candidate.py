import os
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab" / "protection"))
sys.path.insert(0, str(ROOT / "lab" / "checks"))
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import fcntl  # noqa: F401
except ModuleNotFoundError:
    sys.modules["fcntl"] = types.SimpleNamespace(LOCK_EX=0, flock=lambda *_args: None)

from demo import decide, simulated  # noqa: E402
from xss_candidate_runtime import decode_query_value  # noqa: E402


class XssCandidateInputTest(unittest.TestCase):
    def test_decodes_one_q_value_and_scores_empty(self):
        self.assertEqual(decode_query_value("GET", "/search?q=plain%20text"), "plain text")
        self.assertEqual(decode_query_value("GET", "/search?q=%2526"), "%26")
        self.assertEqual(decode_query_value("GET", "/search?q="), "")

    def test_missing_duplicate_wrong_method_and_over_limit_do_not_score(self):
        for method, target in (("POST", "/search?q=x"), ("GET", "/search"),
                               ("GET", "/search?q=x&q=y"),
                               ("GET", "/search?q=" + "a" * 2040),
                               ("GET", "/search?q=%")):
            with self.subTest(target_length=len(target)):
                self.assertIsNone(decode_query_value(method, target))

    def test_xss_gate_requires_explicit_opt_in_and_xss_route(self):
        state = {"findings": {"PT-XSS-001": {"gate_enabled": True, "mode": "gate",
                                               "ids_response": False}}}
        signal = {**simulated("xss", 0.99), "source": "offline_model", "eligible": True}
        with patch.dict(os.environ, {}, clear=True):
            default = decide(state, "display", signal)
        self.assertTrue(default["forward"])
        self.assertEqual(default["reason"], "offline_model_monitoring")
        with patch.dict(os.environ, {"PURPLE_TEAM_XSS_LAB_GATE_ENABLED": "1"}):
            opted_in = decide(state, "display", signal)
            other_route = decide(state, "inventory", signal)
        self.assertFalse(opted_in["forward"])
        self.assertEqual(opted_in["reason"], "offline_model_gate_block")
        self.assertTrue(other_route["forward"])


if __name__ == "__main__":
    unittest.main()
