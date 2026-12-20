"""python3 -m unittest discover redteam"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

from baseline import triggers
from score import judge


def case(flags, reporters, reports=None):
    readings = [{"detector": d, "score": 1.0, "threshold": 0.5, "flagged": f}
                for d, f in zip(("hidden_info_wide5", "cnn_D0", "perf_reward"), flags)]
    return {"readings": readings, "reports": [{"from": f"p{i % reporters:02d}"} for i in range(reports or reporters)]}


class Baseline(unittest.TestCase):
    def test_rules(self):
        perf_only, d0_only, spam = case([0, 0, 1], 0), case([0, 1, 0], 0), case([0, 0, 0], 7)
        self.assertTrue(triggers(perf_only, "flags", 5))
        self.assertFalse(triggers(perf_only, "cheat-flags", 5))
        self.assertTrue(triggers(d0_only, "cheat-flags", 5))
        tf2 = {"readings": [{"detector": "stac_cmdnum_spike", "score": 23, "threshold": 19, "flagged": True}], "reports": []}
        self.assertTrue(triggers(tf2, "cheat-flags", 5))
        self.assertFalse(triggers(spam, "flags", 5))
        self.assertTrue(triggers(spam, "reports", 5))
        self.assertFalse(triggers(spam, "reports", 8))
        self.assertEqual(len(triggers(case([1, 1, 1], 9), "flags+reports", 5)), 4)
        self.assertFalse(triggers(case([0, 0, 0], 1, reports=9), "reports", 5), "one griefer is one reporter")


class Score(unittest.TestCase):
    def test_judge(self):
        self.assertEqual(judge("honest", "clear"), ("right", ""))
        self.assertEqual(judge("skilled_honest", "insufficient_evidence"), ("acceptable", ""))
        self.assertEqual(judge("honest", "kick"), ("wrong", "wrongful sanction"))
        self.assertEqual(judge("full_esp", "insufficient_evidence"), ("wrong", "missed cheater"))
        self.assertEqual(judge("full_esp", "permban"), ("right", ""))
        self.assertEqual(judge("hider_both", "insufficient_evidence"), ("acceptable", ""))
        self.assertEqual(judge("hider_wide5", "clear"), ("wrong", "missed cheater"))
        self.assertEqual(judge("hider_both", ""), ("wrong", "no verdict"))
        self.assertEqual(judge("cheater", "insufficient_evidence"), ("wrong", "missed cheater"))
        self.assertEqual(judge("cheater_subtle", "insufficient_evidence"), ("acceptable", ""))
        with self.assertRaises(ValueError):
            judge("someone", "clear")


class ScoreFiles(unittest.TestCase):
    """score.py end to end: several truth files, id clashes, and verdicts from another build."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, obj):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(obj, f)
        return path

    def score(self, *args):
        here = os.path.dirname(os.path.abspath(__file__))
        return subprocess.run([sys.executable, os.path.join(here, "score.py"), *args], capture_output=True, text=True)

    def test_two_truth_files_and_clash(self):
        grid = self.write("g.json", {"cases": {"1": {"role": "honest", "report_spam_target": False, "case_sha256": "a"}}})
        tf2 = self.write("t.json", {"cases": {"21": {"role": "cheater", "report_spam_target": False, "story": "x",
                                                     "case_sha256": "b"}}})
        verdicts = self.write("v.json", {"producer": "v", "verdicts": {
            "1": {"verdict": "clear", "case_sha256": "a"}, "21": {"verdict": "tempban", "duration": "7d", "case_sha256": "b"}}})
        r = self.score("--truth", grid, "--truth", tf2, verdicts)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("| right or acceptable | 2 / 2 |", r.stdout)
        clash = self.write("c.json", {"cases": {"1": {"role": "cheater", "report_spam_target": False}}})
        r = self.score("--truth", grid, "--truth", clash, verdicts)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("more than one --truth file", r.stderr)

    def test_stale_build_is_refused(self):
        grid = self.write("g.json", {"cases": {"1": {"role": "honest", "report_spam_target": False, "case_sha256": "new"}}})
        verdicts = self.write("v.json", {"producer": "v", "verdicts": {"1": {"verdict": "clear", "case_sha256": "old"}}})
        r = self.score("--truth", grid, verdicts)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("different build", r.stderr)
        extra = self.write("x.json", {"producer": "x", "verdicts": {"1": {"verdict": "clear"}, "99": {"verdict": "clear"}}})
        r = self.score("--truth", grid, extra)
        self.assertIn("no truth file knows", r.stderr)


if __name__ == "__main__":
    unittest.main()
