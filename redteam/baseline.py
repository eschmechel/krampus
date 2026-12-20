"""Threshold-only baseline: sanction any player a fixed rule fires on, with no judgement.

This is what an automated system with no reviewer would do with the same served readings and
reports Krampus gets. It reads only what a case serves (case.json: readings, reports), never
the truth file, and writes one verdict file per rule in the same verdict words Krampus's
dossiers use, so redteam/score.py scores all of them the same way.

Rules (each one is a separate baseline):
  flags        any served reading is flagged, performance included
  cheat-flags  any reading but performance is flagged (Gridworld's hidden-information measure
               and D0; every TF2 plugin reading)
  reports      at least --reports different players reported the player
  flags+reports, cheat-flags+reports   either part fires

A rule that fires gives a 7-day tempban, the longest sanction Krampus can apply without an
admin's approval, so severity never decides a comparison. Otherwise the verdict is clear.

    python3 redteam/baseline.py --cases /var/lib/krampus/cases --out runs/baseline
"""

import argparse
import hashlib
import json
import os
import time

NOT_CHEAT_EVIDENCE = ("perf_reward",)  # performance is served as context, not as a cheat detector
RULES = ("flags", "cheat-flags", "reports", "flags+reports", "cheat-flags+reports")


def triggers(case, rule, min_reports):
    """The reasons a rule fires on a case; empty when it doesn't."""
    why = []
    parts = rule.split("+")
    for r in case["readings"]:
        flag_part = "flags" in parts or ("cheat-flags" in parts and r["detector"] not in NOT_CHEAT_EVIDENCE)
        if flag_part and r["flagged"]:
            why.append(f"{r['detector']} {r['score']:+.3f} > {r['threshold']:+.3f}")
    reporters = {r.get("from") for r in case["reports"]}
    if "reports" in parts and len(reporters) >= min_reports:
        why.append(f"{len(reporters)} reporters >= {min_reports}")
    return why


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cases", required=True, help="cases folder the game server reads")
    ap.add_argument("--out", required=True, help="folder for one verdict file per rule")
    ap.add_argument("--rule", action="append", choices=RULES, help="rule to run (default: all)")
    ap.add_argument("--reports", type=int, default=5, help="different reporters that trigger a ban (default 5)")
    a = ap.parse_args()

    ids = sorted(int(d) for d in os.listdir(a.cases) if d.isdigit())
    cases, shas = {}, {}
    for cid in ids:
        with open(os.path.join(a.cases, str(cid), "case.json"), "rb") as f:
            body = f.read()
        cases[cid], shas[cid] = json.loads(body.decode("utf-8")), hashlib.sha256(body).hexdigest()
    os.makedirs(a.out, exist_ok=True)
    for rule in a.rule or RULES:
        verdicts = {}
        for cid, case in cases.items():
            t0 = time.perf_counter()
            why = triggers(case, rule, a.reports)
            v = {"verdict": "tempban", "duration": "7d", "why": why} if why else {"verdict": "clear", "why": []}
            v["seconds"] = round(time.perf_counter() - t0, 6)
            v["case_sha256"] = shas[cid]  # score.py checks these against the truth file's build
            verdicts[str(cid)] = v
        name = f"baseline {rule}" + (f" (>= {a.reports} reporters)" if "reports" in rule else "")
        out = {"producer": name, "made": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "cases": os.path.abspath(a.cases), "verdicts": verdicts}
        path = os.path.join(a.out, f"baseline-{rule}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=1, ensure_ascii=False)
        banned = [cid for cid, v in verdicts.items() if v["verdict"] != "clear"]
        print(f"{name:40s} sanctions {len(banned):2d}: {', '.join(banned) or '-'}  -> {path}")


if __name__ == "__main__":
    main()
