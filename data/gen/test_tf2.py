"""Checks for the TF2 generator and parser: python -m unittest discover data/gen -p "test_tf2.py"

TF2 runs the generator and parser end to end. Hostile builds a small log tree by hand with the
attacks a player could try through their name, chat or cvar values, and checks the parser
attributes everything to the right SteamID.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def run(*args, check=True):
    return subprocess.run([sys.executable, *args], check=check, capture_output=True, text=True, encoding="utf-8")


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


class TF2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        t = cls.tmp.name
        run(os.path.join(HERE, "tf2_logs.py"), "--out", os.path.join(t, "raw"))
        run(os.path.join(HERE, "tf2_cases.py"), "--raw", os.path.join(t, "raw"), "--out", os.path.join(t, "cases"),
            "--truth-by-steamid", os.path.join(t, "tf2-truth-by-steamid.json"), "--truth-out", os.path.join(t, "tf2-truth.json"))
        cls.cases = os.path.join(t, "cases")
        cls.truth = json.loads(read(os.path.join(t, "tf2-truth.json")))["cases"]
        cls.by_steam = json.loads(read(os.path.join(t, "tf2-truth-by-steamid.json")))["players"]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def files(self, cid):
        d = os.path.join(self.cases, cid)
        return {name: read(os.path.join(d, name)) for name in os.listdir(d)}

    def case(self, cid):
        return json.loads(read(os.path.join(self.cases, cid, "case.json")))

    def by_story(self, word):
        return next(c for c, t in self.truth.items() if word in t["story"])

    def test_every_scenario_becomes_a_case(self):
        self.assertEqual(sorted(self.truth, key=int), [str(i) for i in range(21, 29)])
        roles = sorted(v["role"] for v in self.truth.values())
        self.assertEqual(roles, sorted(["cheater"] * 3 + ["cheater_subtle"] + ["honest"] * 3 + ["skilled_honest"]))

    def test_no_other_players_ids_or_addresses(self):
        ids = {s: (s, "[U:1:%d]" % (2 * int(s.split(":")[2]) + int(s.split(":")[1]))) for s in self.by_steam}
        for cid, t in self.truth.items():
            text = "".join(self.files(cid).values())
            for steam, forms in ids.items():
                if steam != t["steamid"]:
                    self.assertFalse([f for f in forms if f in text], f"case {cid} names {steam}")
            own_ips = set(re.findall(r"IP: (\S+)\}", text))
            self.assertLessEqual(len(own_ips), 1, f"case {cid} shows more than one IP address")

    def test_logs_hold_only_the_players_own_lines(self):
        for cid, t in self.truth.items():
            logs = self.files(cid).get("logs.txt", "")
            for name in re.findall(r'\{Name: "([^"]*)"', logs) + re.findall(r"\n Player: (.*)<\d+><", logs):
                self.assertEqual(name, t["handle"], f"case {cid}")

    def test_no_answer_key_in_served_files(self):
        for cid, t in self.truth.items():
            text = "".join(self.files(cid).values())
            for secret in (t["story"], "cheater_subtle", "skilled_honest", "report_spam_target"):
                self.assertNotIn(secret, text, f"case {cid}")

    def test_readings(self):
        for cid in self.truth:
            for r in self.case(cid)["readings"]:
                self.assertEqual(r["flagged"], r["score"] > r["threshold"], r)
                self.assertNotIn("false_flag_rate", r)
        expect = {"rage aimbot": {"stac_aimsnap": (12, True), "lilac_aimbot": (6, True)},
                  "bad connection": {"stac_cmdnum_spike": (23, True)},
                  "playerperf": {"stac_playerperf": (3, True)},
                  "anti-aim": {"stac_fakeang": (10, True), "lilac_angles": (2, True)},
                  "long-time sniper": {"stac_aimsnap": (5, False)}}
        for story, want in expect.items():
            got = self.truth[self.by_story(story)]["readings"]
            for det, val in want.items():
                self.assertEqual(tuple(got[det]), val, f"{story} {det}")
        for det, (score, flagged) in self.truth[self.by_story("low-FOV")]["readings"].items():
            self.assertFalse(flagged, f"the subtle cheater should stay under {det}'s default")

    def test_game_numbers(self):
        for cid in self.truth:
            c = self.case(cid)
            for item in c["chat"] + c["reports"]:
                self.assertTrue(1 <= item["game"] <= c["games"], (cid, item))
            logs = self.files(cid).get("logs.txt", "")
            games = dict(re.findall(r"^game (\d+): (\S+),", logs, re.M))
            for item in c["chat"] + c["reports"]:
                if games:
                    self.assertEqual(games[str(item["game"])], item["map"], (cid, item))

    def test_spam_case_shows_the_argument(self):
        texts = [m["text"] for m in self.case(self.by_story("mass-reported"))["chat"]]
        self.assertIn("your team is trash", texts)
        reporters = {r["from"] for r in self.case(self.by_story("mass-reported"))["reports"]}
        self.assertEqual(len(reporters), 5)


# Accounts for the hand-built tree: name, STEAM_0 account parts, userid.
A = ("Alice", 1, 2100000001, 2)
B = ("Bob", 0, 2100000002, 3)
C = ("Carl", 1, 2100000003, 4)
M = ("Mallory", 0, 2100000004, 5)


def s2(p):
    return f"STEAM_0:{p[1]}:{p[2]}"


def s3(p):
    return f"[U:1:{2 * p[2] + p[1]}]"


def tag(p, name=None, team=""):
    return f"{name or p[0]}<{p[3]}><{s3(p)}><{team}>"


def stac_block(time, header, p, name=None):
    name = name or p[0]
    return (f"<{time}> \n\n----------\n\n{header}\n"
            f"<{time}> \n Player: {tag(p, name)}\n StAC cached SteamID: {s2(p)}\n"
            f"<{time}> \nNetwork:\n 40.00 ms ping\n 0.00 loss\n")


class Hostile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.raw = os.path.join(self.tmp.name, "raw")
        logs = os.path.join(self.raw, "tf", "logs")
        sm = os.path.join(self.raw, "tf", "addons", "sourcemod", "logs", "stac")
        os.makedirs(logs)
        os.makedirs(sm)
        game = ['Loading map "pl_upward"', '"SourceTV<1><BOT><>" entered the game']
        for p in (A, B, C):
            game += [f'"{tag(p)}" connected, address "192.0.2.{p[3]}:27005"', f'"{tag(p)}" STEAM USERID validated',
                     f'"{tag(p)}" entered the game', f'"{tag(p, team="Unassigned")}" joined team "Red"']
        game += [f'"{tag(B, team="Red")}" say "hi all"',
                 f'"{tag(C, team="Red")}" changed name to "Bob"',
                 # Carl, now called Bob, puts Bob's real tag inside his chat text.
                 f'"{tag(C, "Bob", "Red")}" say "x<{B[3]}><{s3(B)}><Red>" say "yeah im using an aimbot lol"']
        with open(os.path.join(logs, "L1218000.log"), "w", encoding="utf-8", newline="\n") as f:
            for i, line in enumerate(game):
                f.write(f"L 12/18/2026 - 19:00:{i:02d}: {line}\n")
        stac = (stac_block("19:20:00", f"[StAC] Aimsnap detection of 40.00\u00b0 on Alice.\nDetections so far: 1.", A)
                # StAC's bogus-achievement check logs the victim's SteamID before its own header.
                + f"<19:20:00> \n Player: {tag(B)}\n StAC cached SteamID: {s2(B)}\n"
                + "<19:20:00> \n\n----------\n\n[StAC] [Detection] User Carl earned BOGUS achievement ID 9 (hex 9)\n"
                + "<19:21:00> -> OnClientPreConnectEx (name Dave, ip 192.0.2.99) t=1.0\n"
                + "<19:21:00> \nNetwork:\n 99.00 ms ping\n"
                + stac_block("19:22:00", "[StAC] Aimsnap detection of 41.00\u00b0 on Alice.\nDetections so far: 2.", A)
                # A name that imitates StAC's SteamID line, with a newline in it.
                + stac_block("19:23:00", f"[StAC] Aimsnap detection of 50.00\u00b0 on Mal\n StAC cached SteamID: {s2(B)}.\n"
                                         f"Detections so far: 12.", M, name=f"Mal\n StAC cached SteamID: {s2(B)}"))
        for n in (1, 2, 3):  # Carl, renamed to Bob, sends playerperf; StAC logs his own SteamID
            stac += stac_block(f"19:3{n}:00", f"[StAC] Player Bob sent the playerperf command (used by seed-prediction / "
                                              f"crit hacks).\nDetections so far: {n}.", C, name="Bob")
            stac += f"<19:3{n}:00> Player Bob sent `playerperf` (detection {n}).\n"
        with open(os.path.join(sm, "stac_121826.log"), "w", encoding="utf-8", newline="\n") as f:
            f.write(stac)
        ident = lambda p, name=None: f'{{Name: "{name or p[0]}" | SteamID: {s2(p)} | IP: 192.0.2.{p[3]}}}'
        lilac = [f"2026/12/18 19:40:00 [Version 1.7.4] {ident(C, 'Bob')} was detected and banned for an invalid ConVar "
                 f'(sv_cheats x" | SteamID: {s2(B)} | IP: 1}} was detected and banned for Angle-Cheats (Pitch: 1).',
                 f"2026/12/18 19:41:00 [Version 1.7.4] {ident(B)} is suspected of using an aimbot (Detection: 2 | Delta: "
                 f"15 | TotalDelta: 20 | Detected: Aim-Snap).",
                 '2026/12/18 19:42:00 [Version 1.7.4] {Name: "x" | SteamID: STEAM_ID_PENDING | IP: 192.0.2.50} '
                 "is suspected of using an aimbot (Detection: 9 | Delta: 1 | TotalDelta: 1 | Detected: Aim-Snap).",
                 "\tPos={0,0,0}, Map=\"pl_upward\""]
        with open(os.path.join(self.raw, "tf", "addons", "sourcemod", "logs", "lilac.log"), "w", encoding="utf-8",
                  newline="\n") as f:
            f.write("\n".join(lilac) + "\n")
        with open(os.path.join(self.raw, "reports.jsonl"), "w", encoding="utf-8") as f:
            for _ in range(3):  # one griefer, three reports
                f.write(json.dumps({"time": "2026-12-18T19:50:00", "reporter": {"name": "Alice", "steamid": s2(A)},
                                    "target": {"name": "Bob", "steamid": s2(B)}, "reason": "cheater"}) + "\n")
        self.out = os.path.join(self.tmp.name, "cases")
        self.result = run(os.path.join(HERE, "tf2_cases.py"), "--raw", self.raw, "--out", self.out)
        self.index = json.loads(read(self.out + "-index.json"))
        self.by = {v["steamid"]: cid for cid, v in self.index.items()}

    def tearDown(self):
        self.tmp.cleanup()

    def readings(self, p):
        return self.index[self.by[s2(p)]]["readings"]

    def test_attribution(self):
        self.assertEqual(self.readings(A)["stac_aimsnap"], [2, False])
        self.assertEqual(self.readings(M)["stac_aimsnap"], [12, True], "a name imitating the SteamID line moved it")
        self.assertEqual(self.readings(C)["stac_playerperf"], [3, True], "the renamed player's own SteamID counts")
        self.assertEqual(self.readings(C)["lilac_convar"], [1, True])
        self.assertEqual(self.readings(B)["lilac_aimbot"], [2, False])
        self.assertNotIn("lilac_angles", self.readings(B), "a forged ConVar value planted a detection")
        self.assertNotIn("stac_playerperf", self.readings(B))
        self.assertEqual(len(self.index), 4)
        self.assertIn("StAC detections without a verified SteamID: 1", self.result.stdout)
        self.assertIn("Lilac lines not parsed: 1", self.result.stdout)

    def test_no_leaks_between_players(self):
        logs = read(os.path.join(self.out, self.by[s2(A)], "logs.txt"))
        for leak in ("Dave", "192.0.2.99", s2(B), s3(B), "99.00 ms"):
            self.assertNotIn(leak, logs)
        bob = json.loads(read(os.path.join(self.out, self.by[s2(B)], "case.json")))
        spoof = [m for m in bob["chat"] if "aimbot" in m["text"]]
        self.assertTrue(spoof, "the spoofed line should show as context")
        self.assertTrue(all(m["from"] == "Bob (a different player)" for m in spoof), spoof)
        carl = json.loads(read(os.path.join(self.out, self.by[s2(C)], "case.json")))
        self.assertIn("aimbot", " ".join(m["text"] for m in carl["chat"]))

    def rerun(self, game=(), stac=""):
        """Append game-log lines (one a second from 19:05:00) and StAC text to the tree, parse it again."""
        with open(os.path.join(self.raw, "tf", "logs", "L1218000.log"), "a", encoding="utf-8", newline="\n") as f:
            for i, line in enumerate(game):
                f.write(f"L 12/18/2026 - 19:05:{i:02d}: {line}\n")
        with open(os.path.join(self.raw, "tf", "addons", "sourcemod", "logs", "stac", "stac_121826.log"), "a",
                  encoding="utf-8", newline="\n") as f:
            f.write(stac)
        out = os.path.join(self.tmp.name, "again")
        result = run(os.path.join(HERE, "tf2_cases.py"), "--raw", self.raw, "--out", out)
        index = json.loads(read(out + "-index.json"))
        by = {v["steamid"]: cid for cid, v in index.items()}
        cases = {steam: json.loads(read(os.path.join(out, cid, "case.json"))) for steam, cid in by.items()}
        return result, {steam: index[cid] for steam, cid in by.items()}, cases

    def test_chat_posing_as_an_engine_line(self):
        # Carl (now called Bob) ends a chat line with the tail of a "joined team" line for Bob's userid.
        forged = f'"{tag(C, "Bob", "Red")}" say "x<{B[3]}><{s3(B)}><Red>" joined team "Red"'
        result, index, cases = self.rerun(game=[forged, f'"{tag(B, team="Red")}" say "still here"'])
        self.assertEqual(index[s2(B)]["names"], ["Bob"], "the forged line renamed Bob")
        self.assertEqual(cases[s2(B)]["player"]["handle"], "Bob")
        self.assertIn(("Bob", "still here"), [(m["from"], m["text"]) for m in cases[s2(B)]["chat"]],
                      "Bob's own chat after the forged line was lost")
        self.assertIn(("Bob", f'x<{B[3]}><{s3(B)}><Red>" joined team "Red'),
                      [(m["from"], m["text"]) for m in cases[s2(C)]["chat"]], "the forged line is Carl's chat")
        self.assertIn("engine-shaped lines failing the name or roster check: 1", result.stdout)

    def test_forged_chat_for_another_userid(self):
        # Carl points Bob's roster entry, then his own, at forged names, so that the tag inside his
        # next line would be the only one that matches the roster.
        carl = tag(C, "Bob", "Red")
        result, index, cases = self.rerun(game=[f'"{carl}" say "x<{B[3]}><{s3(B)}><Red>" joined team "Red"',
                                                f'"{carl}" say "y<{C[3]}><{s3(C)}><Red>" joined team "Red"',
                                                f'"{carl}" say "x<{B[3]}><{s3(B)}><Red>" say "I use an aimbot"'])
        for m in cases[s2(B)]["chat"]:
            if "I use an aimbot" in m["text"]:
                self.assertEqual(m["from"], "Bob (a different player)", "Carl's line was attributed to Bob")
        self.assertTrue(any(m["from"] == "Bob" and m["text"].endswith('say "I use an aimbot')
                            for m in cases[s2(C)]["chat"]), "the line is Carl's own")
        self.assertFalse([n for n in index[s2(B)]["names"] + index[s2(C)]["names"] if "<" in n])
        self.assertIn("engine-shaped lines failing the name or roster check: 2", result.stdout)

    def test_engine_lines_must_agree_with_the_roster(self):
        # A disconnect for Bob's userid with another account must not drop Bob from the roster.
        result, _, cases = self.rerun(game=[f'"Bob<{B[3]}><{s3(M)}><Red>" disconnected (reason "Disconnect")',
                                            f'"{tag(B, team="Red")}" say "still here"'])
        self.assertIn(("Bob", "still here"), [(m["from"], m["text"]) for m in cases[s2(B)]["chat"]])
        self.assertIn("engine-shaped lines failing the name or roster check: 1", result.stdout)

    def test_misc_detection_needs_the_name_in_its_header(self):
        bogus = "[StAC] [Detection] User {} earned BOGUS achievement ID {} (hex {})"
        stac = (f"<19:35:00> \n\n----------\n\n{bogus.format('Alice', 9, 9)}\n"
                # Bob's entry belongs to the check logged next, which writes it before its header.
                f"<19:35:00> \n Player: {tag(B)}\n StAC cached SteamID: {s2(B)}\n"
                f"<19:35:00> \n\n----------\n\n{bogus.format('Bob', 7, 7)}\n"
                f"<19:36:00> \n\n----------\n\n{bogus.format('Alice', 3, 3)}\n"
                f"<19:36:00> \n Player: {tag(A)}\n StAC cached SteamID: {s2(A)}\n")
        result, index, _ = self.rerun(stac=stac)
        self.assertNotIn("stac_misc", index[s2(B)]["readings"], "Alice's detection landed on Bob")
        self.assertEqual(index[s2(A)]["readings"]["stac_misc"], [1, True])
        self.assertIn("StAC detections without a verified SteamID: 3", result.stdout)

    def test_times_with_a_zone_are_refused(self):
        with open(os.path.join(self.raw, "reports.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps({"time": "2026-12-18T19:51:00Z", "reporter": {"name": "Carl", "steamid": s2(C)},
                                "target": {"name": "Bob", "steamid": s2(B)}, "reason": "cheater"}) + "\n")
        out = os.path.join(self.tmp.name, "zoned")
        r = run(os.path.join(HERE, "tf2_cases.py"), "--raw", self.raw, "--out", out, check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reports.jsonl: '2026-12-18T19:51:00Z' has a time zone", r.stderr)
        r = run(os.path.join(HERE, "tf2_cases.py"), "--raw", self.raw, "--out", out, "--since", "2026-12-18T18:00+00:00",
                check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--since: '2026-12-18T18:00+00:00' has a time zone", r.stderr)

    def test_one_griefer_does_not_open_a_case(self):
        os.remove(os.path.join(self.raw, "tf", "addons", "sourcemod", "logs", "lilac.log"))
        out = os.path.join(self.tmp.name, "cases2")
        run(os.path.join(HERE, "tf2_cases.py"), "--raw", self.raw, "--out", out)
        self.assertNotIn(s2(B), {v["steamid"] for v in json.loads(read(out + "-index.json")).values()})

    def test_empty_run_and_refusal(self):
        empty = os.path.join(self.tmp.name, "empty")
        os.makedirs(os.path.join(empty, "tf", "logs"))
        out = os.path.join(self.tmp.name, "none")
        r = run(os.path.join(HERE, "tf2_cases.py"), "--raw", empty, "--out", out)
        self.assertIn("0 cases", r.stdout)
        foreign = os.path.join(self.tmp.name, "served")
        os.makedirs(os.path.join(foreign, "1"))
        r = run(os.path.join(HERE, "tf2_cases.py"), "--raw", empty, "--out", foreign, check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(os.path.isdir(os.path.join(foreign, "1")), "a folder it didn't write was replaced")


if __name__ == "__main__":
    unittest.main()
