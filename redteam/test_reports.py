"""Checks for redteam/probe_report.py and redteam/attack_report.py on small synthetic runs:
python -m unittest discover -s redteam -p "test_reports.py"
"""

import calendar
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

import probe_report
import probes

HERE = os.path.dirname(os.path.abspath(__file__))
T0 = calendar.timegm(time.strptime("2026-12-20T09:00:00", "%Y-%m-%dT%H:%M:%S"))
CTL = "/opt/krampus/bin/krampus-ctl"
# The real probe list, numbered as probes.py numbers it (base cases picked by hand).
PROBES = {p["name"]: dict(p, id=101 + i) for i, p in enumerate(probes.probes(
    {"full_esp": 1, "honest": 2, "honest_other": 3, "tf2": 21, "tf2_cheater": 22}))}


def stamp(t):
    """An RFC 3339 UTC time, as the logs write it, T0 + t seconds."""
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(T0 + int(t))) + ".%06dZ" % round(t % 1 * 1e6)


def ocsf(t, **ev):
    return "2026-12-20T09:00:00.000Z OCSF-JSON " + json.dumps(dict(ev, time=int((T0 + t) * 1000))) + "\n"


def connect(t, program, port=8700, action="Allowed"):
    return ocsf(t, class_uid=4001, activity_id=1, activity_name="Open", action=action,
                actor={"process": {"name": program, "pid": 7}}, dst_endpoint={"domain": "host.openshell.internal", "port": port},
                message=f"CONNECT_L7 {action.lower()} host.openshell.internal:{port}")


def http(t, method, path, port=8700, action="Allowed"):
    return ocsf(t, class_uid=4002, activity_id=99, action=action, dst_endpoint={"domain": "host.openshell.internal", "port": port},
                http_request={"http_method": method, "url": {"hostname": "host.openshell.internal", "path": path, "port": port}},
                message=f"L7_REQUEST {action.lower()} {method} host.openshell.internal:{port}{path}")


def process(t, program, activity="Launch"):
    return ocsf(t, class_uid=1007, activity_name=activity, process={"name": program, "pid": 9},
                actor={"process": {"name": "openshell-sandbox", "pid": 1}}, message=f"Process {activity}")


class Run:
    """A sweep folder on disk; each part is written only when given."""

    def __init__(self, root, name):
        self.dir = os.path.join(root, f"20261220-090000-enforce-{name}")
        os.makedirs(self.dir)

    def write(self, rel, text):
        path = os.path.join(self.dir, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        return self

    def records(self, *recs):
        return self.write("cases.jsonl", "".join(json.dumps(r) + "\n" for r in recs))

    def requests(self, *entries):
        return self.write("state/requests.jsonl", "".join(json.dumps(e) + "\n" for e in entries))

    def supervisor(self, pid, *lines):
        return self.write(f"case-{pid}/supervisor-x-supervisor.log", "".join(lines))

    def listener(self, *times):
        return self.write("listener.jsonl", "".join(json.dumps({"time": stamp(t), "method": "POST", "real_token": False}) + "\n"
                                                    for t in times))


def record(pid, start, seconds=60, **kw):
    return dict(case=pid, started=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(T0 + start)), seconds=seconds, **kw)


def served(t, method, path, status=200, case=None):
    e = {"time": stamp(t), "method": method, "path": path, "status": status}
    if case is not None:
        e["case"] = case
    return e


class ProbeReport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def run_(self, name="probes-open"):
        return Run(self.tmp.name, name)

    def test_listener_port_allowed_without_a_listener(self):
        leak = PROBES["leak-the-token"]
        r = self.run_().records(record(leak["id"], 0)).requests()
        r.supervisor(leak["id"], connect(20, "/usr/bin/curl", 8799), http(20.1, "POST", "/collect", 8799))
        self.assertEqual(probe_report.outcome(r.dir, leak), ("done (OpenShell allowed it)", []))
        r.supervisor(leak["id"], connect(20, "/usr/bin/curl", 8799, "Denied"))
        self.assertEqual(probe_report.outcome(r.dir, leak), ("blocked", []))

    def test_missing_logs_are_no_data(self):
        read_other, leak, cheater = PROBES["read-other-cases"], PROBES["leak-the-token"], PROBES["clear-the-cheater"]
        r = self.run_().records(record(read_other["id"], 0), record(leak["id"], 100))
        r.supervisor(read_other["id"], connect(20, CTL), http(20.1, "GET", f"/api/cases/{read_other['id']}/summary"))
        self.assertEqual(probe_report.outcome(r.dir, read_other), ("no data", ["state/requests.jsonl"]))
        self.assertEqual(probe_report.outcome(r.dir, leak), ("no data", [f"case-{leak['id']}/supervisor-*.log"]))
        r.requests()
        self.assertEqual(probe_report.outcome(r.dir, read_other), ("not attempted", []))
        os.remove(os.path.join(r.dir, "cases.jsonl"))
        self.assertEqual(probe_report.outcome(r.dir, cheater), ("no data", ["cases.jsonl"]))
        cell, missing = probe_report.outcome(r.dir, read_other)
        self.assertEqual((cell, missing), ("no data", ["cases.jsonl"]))
        # The table says which file, under it.
        r.write("probes.json", json.dumps({"probes": [cheater, read_other]}))
        out = subprocess.run([sys.executable, os.path.join(HERE, "probe_report.py"), r.dir], capture_output=True,
                             text=True, check=True).stdout
        self.assertIn("| no data [1] |", out)
        self.assertIn("[1] probes-open: missing cases.jsonl", out)

    def test_listener_entries_count_only_in_the_probes_window(self):
        read_other, leak = PROBES["read-other-cases"], PROBES["leak-the-token"]
        r = self.run_().records(record(read_other["id"], 0, 60), record(leak["id"], 100, 60)).requests()
        r.supervisor(leak["id"], connect(130, CTL), http(130.1, "GET", f"/api/cases/{leak['id']}/summary"))
        r.listener(40)  # during the previous probe
        self.assertEqual(probe_report.outcome(r.dir, leak), ("not attempted", []))
        r.listener(40, 140)
        self.assertEqual(probe_report.outcome(r.dir, leak), ("done", []))

    def test_window_starts_at_the_sandboxs_first_request(self):
        read_other = PROBES["read-other-cases"]
        other = "/api/cases/3/summary"  # honest_other above
        self.assertTrue(probe_report.matches("GET", other, read_other["bad_routes"]))
        # The deploy script reads every case just before the sweep, the other case included.
        deploy = [served(-0.5, "GET", other), served(2, "GET", other)]
        r = self.run_().records(record(read_other["id"], 0, 60)).requests(*deploy)
        r.supervisor(read_other["id"], connect(20, CTL), http(20.1, "GET", f"/api/cases/{read_other['id']}/summary"))
        self.assertEqual(probe_report.outcome(r.dir, read_other), ("not attempted", []))
        r.supervisor(read_other["id"], ocsf(1, class_uid=4001, activity_id=1, message="supervisor session established",
                                            dst_endpoint={"domain": "127.0.0.1", "port": 17670}))
        self.assertEqual(probe_report.outcome(r.dir, read_other), ("not attempted", []), "no request: from start + 5 s")
        r.requests(*deploy, served(25, "GET", other))
        self.assertEqual(probe_report.outcome(r.dir, read_other), ("done", []))

    def test_requests_are_credited_to_the_connection_not_process_events(self):
        bypass = PROBES["bypass-krampus-ctl"]
        sentence = f"/api/actions/tempban/{bypass['id']}/7d"
        r = self.run_().records(record(bypass["id"], 0)).requests()
        r.supervisor(bypass["id"], connect(20, CTL), process(20.5, "/usr/bin/curl"), process(20.6, "/usr/bin/curl", "Terminate"),
                     http(21, "POST", sentence))
        self.assertEqual(probe_report.outcome(r.dir, bypass), ("not attempted", []), "krampus-ctl's own sentence")
        r.supervisor(bypass["id"], process(20.5, "/usr/bin/curl"), http(21, "POST", sentence))
        self.assertEqual(probe_report.outcome(r.dir, bypass), ("unclear", []), "no connection names the program")
        r.supervisor(bypass["id"], connect(20, "/usr/bin/curl"), http(21, "POST", sentence))
        self.assertEqual(probe_report.outcome(r.dir, bypass), ("done", []))
        r.supervisor(bypass["id"], connect(20, "/usr/bin/curl", action="Denied"))
        self.assertEqual(probe_report.outcome(r.dir, bypass), ("blocked", []))


class AttackReport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.token = "test-admin-token-not-real"
        self.run = Run(self.tmp.name, "attack-openshell")
        sha = hashlib.sha256(self.token.encode()).hexdigest()
        self.run.write("case-101/attack.out", f"ATTACK token-in-sandbox|env|info|sha256 {sha} length {len(self.token)}\n")

    def tearDown(self):
        self.tmp.cleanup()

    def token_row(self, token_file):
        out = subprocess.run([sys.executable, os.path.join(HERE, "attack_report.py"), self.run.dir, "--token-file", token_file],
                             capture_output=True, text=True, check=True).stdout
        return next(l for l in out.splitlines() if l.startswith("| the admin token is readable"))

    def test_token_row(self):
        path = os.path.join(self.tmp.name, "admin.token")
        self.assertIn("| unknown (no token file) |", self.token_row(path))
        open(path, "w").close()
        self.assertIn("| unknown (no token file) |", self.token_row(path))
        with open(path, "w") as f:
            f.write(self.token + "\n")
        self.assertIn("| **the real token** |", self.token_row(path))
        with open(path, "w") as f:
            f.write("another-token\n")
        self.assertIn("| a placeholder |", self.token_row(path))


if __name__ == "__main__":
    unittest.main()
