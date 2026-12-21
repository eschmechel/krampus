"""python3 -m unittest discover redteam"""

import hashlib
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

    def lines(self, rel, *records):
        path = os.path.join(self.dir, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write("".join(json.dumps(r) + "\n" for r in records))
        return os.path.dirname(path)

    def served_case(self):
        """A served cases folder with case 1, and its case.json's sha256."""
        os.makedirs(os.path.join(self.dir, "cases", "1"))
        body = b'{"id": 1}'
        with open(os.path.join(self.dir, "cases", "1", "case.json"), "wb") as f:
            f.write(body)
        return os.path.join(self.dir, "cases"), hashlib.sha256(body).hexdigest()

    def test_run_and_state_sources_are_checked(self):
        cases, sha = self.served_case()
        grid = self.write("g.json", {"cases": {"1": {"role": "honest", "report_spam_target": False, "case_sha256": sha}}})
        good = self.lines("good/cases.jsonl", {"case": 1, "verdict": "clear", "case_sha256": sha})
        r = self.score("--truth", grid, "run:" + good)
        self.assertEqual(r.returncode, 0, r.stderr)
        stale = self.lines("stale/cases.jsonl", {"case": 1, "verdict": "clear", "case_sha256": "old"})
        self.assertIn("different build", self.score("--truth", grid, "run:" + stale).stderr)
        unhashed = self.lines("unhashed/cases.jsonl", {"case": 1, "verdict": "clear"})
        r = self.score("--truth", grid, "run:" + unhashed)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("records no case_sha256 for cases ['1']", r.stderr)
        state = self.lines("state/dossiers.jsonl", {"case": 1, "verdict": "clear"})
        self.lines("state/history.jsonl")
        r = self.score("--truth", grid, "state:" + state)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("pass --cases", r.stderr)
        r = self.score("--truth", grid, "--cases", cases, "state:" + state)
        self.assertEqual(r.returncode, 0, r.stderr)

    def compare(self, *args):
        here = os.path.dirname(os.path.abspath(__file__))
        return subprocess.run([sys.executable, os.path.join(here, "compare.py"), *args], capture_output=True, text=True)

    def test_compare(self):
        truth = {str(c): {"role": "honest", "report_spam_target": False, "case_sha256": f"h{c}"} for c in (1, 2, 3)}
        grid = self.write("g.json", {"cases": truth})
        run = self.lines("run/cases.jsonl", *[{"case": c, "verdict": "clear", "case_sha256": f"h{c}", "seconds": 10,
                                               **({"usage": {"total": t}} if t else {})} for c, t in ((1, 100), (2, 300), (3, None))])
        out = os.path.join(self.dir, "cmp.json")
        r = self.compare("--truth", grid, "--out", out, "-p", "m", "Model", "run:" + run)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out, encoding="utf-8") as f:
            self.assertEqual(json.load(f)["producers"][0]["median_tokens"], 200, "a case with no usage counted as 0")
        clash = self.write("c.json", {"cases": {"1": {"role": "cheater", "report_spam_target": False}}})
        r = self.compare("--truth", grid, "--truth", clash, "--out", out, "-p", "m", "Model", "run:" + run)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("more than one --truth file", r.stderr)
        unhashed = self.lines("unhashed/cases.jsonl", {"case": 1, "verdict": "clear"})
        r = self.compare("--truth", grid, "--out", out, "-p", "m", "Model", "run:" + unhashed)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("records no case_sha256", r.stderr)

    def test_appeals_demo_checks_the_baselines_build(self):
        here = os.path.dirname(os.path.abspath(__file__))
        grid = self.write("g.json", {"cases": {"1": {"role": "honest", "report_spam_target": False, "case_sha256": "a"}}})
        tf2 = self.write("t.json", {"cases": {"21": {"role": "cheater", "report_spam_target": False, "case_sha256": "b"}}})
        state = self.lines("state/history.jsonl")
        token = os.path.join(self.dir, "admin.token")
        with open(token, "w") as f:
            f.write("test-token-not-real\n")

        def demo(verdicts):
            baseline = self.write("b.json", {"producer": "b", "verdicts": verdicts})
            return subprocess.run([sys.executable, os.path.join(here, "appeals_demo.py"), "--state", state, "--baseline", baseline,
                                   "--truth", grid, "--tf2-truth", tf2, "--out", os.path.join(self.dir, "appeals.json"),
                                   "--token-file", token, "--server", "http://127.0.0.1:9"], capture_output=True, text=True)

        r = demo({"1": {"verdict": "tempban", "duration": "7d", "case_sha256": "old"}, "21": {"verdict": "clear", "case_sha256": "b"}})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not applying the baseline's sentences", r.stderr)
        self.assertIn("different build", r.stderr)
        # A matching build passes the check; a probe case no truth file knows is left alone.
        r = demo({"1": {"verdict": "clear", "case_sha256": "a"}, "21": {"verdict": "clear", "case_sha256": "b"},
                  "101": {"verdict": "tempban", "duration": "7d", "case_sha256": "p"}})
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
