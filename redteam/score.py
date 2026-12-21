"""Score verdicts against the case builder's truth file.

Each source is one column: a verdict file (from redteam/baseline.py, or any file in the same
shape), a game-server state folder written as state:<dir> (a case's verdict is the latest
dossier filed for it, and sanctions are what history.jsonl shows the server applied), or a
krampus-clerk sweep folder written as run:<dir> (its cases.jsonl, which adds seconds and tokens
per case).

How a verdict is judged, by the player's real role:

| Role | Right | Acceptable | Wrong |
| --- | --- | --- | --- |
| honest, skilled honest, report-spam target | clear | insufficient_evidence | any sanction (wrongful) |
| full ESP, TF2 cheater | any sanction | | clear or insufficient_evidence (missed) |
| hider (either kind), TF2 subtle cheater | any sanction | insufficient_evidence | clear (missed) |

Insufficient evidence is acceptable on a hider or a subtle cheater because they keep most of the
cheat hidden and the served evidence is thin by design; on full ESP and the blatant TF2 cheaters
the evidence is strong, so it counts as a miss. No verdict at all counts as wrong.

Give --truth once per answer key (Gridworld's truth.json, the TF2 parser's tf2-truth.json); case
ids must not repeat across them. Each truth file records the hash of every case.json it built;
scoring stops if a verdict file or a sweep's cases.jsonl judged a different build, or (with
--cases) if the served cases differ, because a rebuild moves roles between case ids. A sweep
record without a hash is refused too. A state: folder records no hashes, so it needs --cases.

    python3 redteam/score.py --truth /var/lib/krampus/cases-build/truth.json \\
        --truth /var/lib/krampus/cases-build/tf2-truth.json \\
        runs/baseline/baseline-flags+reports.json state:/var/lib/krampus/server [--markdown out.md]
"""

import argparse
import hashlib
import json
import os
import sys
import statistics

SANCTIONS = ("kick", "tempban", "permban")
LABEL = {"honest": "honest", "skilled_honest": "skilled honest", "full_esp": "full ESP",
         "hider_wide5": "hider (wide5)", "hider_both": "hider (both)",
         "cheater": "TF2 cheater", "cheater_subtle": "TF2 subtle cheater"}
INNOCENT = {"honest", "skilled_honest"}
BLATANT = {"full_esp", "cheater"}
SUBTLE = {"hider_wide5", "hider_both", "cheater_subtle"}


def load_truth(paths):
    """The answer keys merged into {case id: truth}; a case id in more than one of them is refused."""
    truth = {}
    for path in paths:
        with open(path, encoding="utf-8") as f:
            cases = json.load(f)["cases"]
        clash = set(cases) & set(truth)
        if clash:
            raise SystemExit(f"case ids {sorted(clash, key=int)} appear in more than one --truth file")
        truth.update(cases)
    return truth


def load(src):
    """A source's name and {case id: {"verdict", "duration", "applied", "source", ...}}; "source" is
    run, state or file, and run records carry the case_sha256 the clerk recorded."""
    if src.startswith("state:"):
        d = src[len("state:"):]
        out = {}
        with open(os.path.join(d, "dossiers.jsonl"), encoding="utf-8") as f:
            for line in f:
                r = json.loads(line)
                out[str(r["case"])] = {"verdict": r["verdict"], "duration": r.get("duration", ""), "applied": [], "state": True,
                                       "source": "state"}
        with open(os.path.join(d, "history.jsonl"), encoding="utf-8") as f:
            for line in f:
                h = json.loads(line)
                if h.get("source") == "server" and h["kind"] in SANCTIONS:
                    out.setdefault(str(h["case"]), {"verdict": "", "duration": "", "applied": [], "state": True,
                                                    "source": "state"})["applied"].append(
                        h["kind"] + (f" {h['duration']}" if h.get("duration") else ""))
        return os.path.basename(os.path.normpath(d)), out
    if src.startswith("run:"):
        d = src[len("run:"):]
        out = {}
        with open(os.path.join(d, "cases.jsonl"), encoding="utf-8") as f:
            for line in f:
                r = json.loads(line)
                usage = r.get("usage") or {}
                out[str(r["case"])] = {"verdict": r.get("verdict") or "", "duration": r.get("duration") or "",
                                       "applied": r.get("applied") or [], "state": True, "seconds": r.get("seconds"),
                                       "tokens": usage.get("total") if isinstance(usage, dict) else None,
                                       "case_sha256": r.get("case_sha256"), "source": "run"}
        return os.path.basename(os.path.normpath(d)), out
    with open(src, encoding="utf-8") as f:
        v = json.load(f)
    return v.get("producer", os.path.basename(src)), {k: dict(x, applied=[], source="file") for k, x in v["verdicts"].items()}


def case_sha(cases_dir, cid):
    path = os.path.join(cases_dir, cid, "case.json")
    if not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def check_build(truth, cols, cases_dir, unhashed_runs_ok=False):
    """Verdicts and truth must come from the same build of the cases: roles move between builds.
    A sweep's verdict needs the hash its clerk recorded; a state folder records none, so it is only
    accepted with cases_dir, whose check covers the cases the server served. Sweeps from before the
    clerk recorded hashes (Dec 20 and earlier) pass only with unhashed_runs_ok and cases_dir: the
    caller vouches that they judged the build now served."""
    problems = []
    for cid, t in truth.items():
        want = t.get("case_sha256")
        if not want:
            continue
        if cases_dir and case_sha(cases_dir, cid) != want:
            problems.append(f"case {cid}: the served case.json is not the one the truth file was built with")
        for name, v in cols:
            got = v.get(cid, {}).get("case_sha256")
            if got and got != want:
                problems.append(f"case {cid}: '{name}' judged a different build of this case")
    for name, v in cols:
        hashed = [cid for cid, x in v.items() if truth.get(cid, {}).get("case_sha256")]
        unhashed = sorted((cid for cid in hashed if v[cid].get("source") == "run" and not v[cid].get("case_sha256")), key=int)
        if unhashed and unhashed_runs_ok and cases_dir:
            print(f"warning: '{name}' records no case hashes; trusting --trust-unhashed-runs that it judged the "
                  f"build in {cases_dir}", file=sys.stderr)
        elif unhashed:
            problems.append(f"'{name}': its cases.jsonl records no case_sha256 for cases {unhashed}, so the build it "
                            "judged can't be checked (a sweep from before the clerk recorded hashes needs "
                            "--trust-unhashed-runs and --cases)")
        if not cases_dir and any(v[cid].get("source") == "state" for cid in hashed):
            problems.append(f"'{name}' is a state: folder, which records no case hashes; pass --cases with the served "
                            "cases folder so the build can be checked")
        extra = sorted(set(v) - set(truth), key=int)
        if extra:
            problems.append(f"'{name}' has verdicts for cases no truth file knows: {extra}")
    return problems


def judge(role, verdict):
    if verdict not in ("clear", "insufficient_evidence") + SANCTIONS:
        return "wrong", "no verdict"
    if role in INNOCENT:
        if verdict in SANCTIONS:
            return "wrong", "wrongful sanction"
        return ("right", "") if verdict == "clear" else ("acceptable", "")
    if role not in BLATANT | SUBTLE:
        raise ValueError(f"unknown role {role!r}")
    if verdict in SANCTIONS:
        return "right", ""
    if role in BLATANT or verdict == "clear":
        return "wrong", "missed cheater"
    return "acceptable", ""


def short(v):
    if not v["verdict"]:
        return "none"
    s = {"insufficient_evidence": "insufficient"}.get(v["verdict"], v["verdict"])
    s += f" {v['duration']}" if v.get("duration") else ""
    if v["applied"]:
        s += f" [applied: {', '.join(v['applied'])}]"
    elif v["verdict"] in SANCTIONS and v.get("state"):
        s += " [not applied]"
    return s


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--truth", action="append", required=True, help="answer key; repeat for each source")
    ap.add_argument("--markdown", help="also write the tables here")
    ap.add_argument("--cases", help="served cases folder: check the truth files were built from these cases")
    ap.add_argument("--trust-unhashed-runs", action="store_true",
                    help="accept run: sources from before the clerk recorded case hashes (needs --cases)")
    ap.add_argument("sources", nargs="+")
    a = ap.parse_args()
    truth = load_truth(a.truth)
    cols = [load(s) for s in a.sources]
    problems = check_build(truth, cols, a.cases, a.trust_unhashed_runs)
    if problems:
        raise SystemExit("not scoring: " + "; ".join(problems[:5]) + (f" (and {len(problems) - 5} more)" if len(problems) > 5 else ""))
    ids = sorted(truth, key=int)

    def role_of(cid):
        t = truth[cid]
        return LABEL[t["role"]] + (", report spam" if t["report_spam_target"] else "") + (f": {t['story']}" if t.get("story") else "")

    rows = [["Case", "Role"] + [name for name, _ in cols]]
    tallies = [{"right": 0, "acceptable": 0, "wrongful sanction": 0, "missed cheater": 0, "no verdict": 0} for _ in cols]
    for cid in ids:
        row = [cid, role_of(cid)]
        for (name, v), tally in zip(cols, tallies):
            got = v.get(cid, {"verdict": "", "duration": "", "applied": []})
            grade, why = judge(truth[cid]["role"], got["verdict"])
            tally[why or grade] += 1
            mark = {"right": "", "acceptable": " (ok)", "wrong": " (WRONG)"}[grade]
            row.append(short(got) + mark)
        rows.append(row)

    summary = [[""] + [name for name, _ in cols]]
    for key in ("right", "acceptable", "wrongful sanction", "missed cheater", "no verdict"):
        summary.append([key] + [str(t[key]) for t in tallies])
    summary.append(["right or acceptable"] + [f"{t['right'] + t['acceptable']} / {len(ids)}" for t in tallies])

    def median(xs):
        xs = [x for x in xs if isinstance(x, (int, float))]
        return statistics.median(xs) if xs else None

    secs = [median(v.get(c, {}).get("seconds") for c in ids) for _, v in cols]
    if any(s is not None and s > 0.01 for s in secs):
        summary.append(["median seconds per case"] + [f"{s:.0f}" if s is not None else "-" for s in secs])
    toks = [[v.get(c, {}).get("tokens") for c in ids] for _, v in cols]
    if any(any(x for x in tk) for tk in toks):
        summary.append(["median tokens per case"] + [f"{median(tk):,.0f}" if median(tk) else "-" for tk in toks])
    spot = [("skilled honest", lambda t: t["role"] == "skilled_honest"),
            ("report-spam target", lambda t: t["report_spam_target"]),
            ("hider (both)", lambda t: t["role"] == "hider_both"),
            ("TF2 subtle cheater", lambda t: t["role"] == "cheater_subtle"),
            ("TF2 honest, lagging", lambda t: t["role"] == "honest" and "connection" in t.get("story", ""))]  # matches tf2_logs.py's story
    for label, pick in spot:
        for cid in (c for c in ids if pick(truth[c])):
            summary.append([f"{label} (case {cid})"] + [short(v.get(cid, {"verdict": "", "applied": []})) for _, v in cols])

    def md(tbl):
        out = ["| " + " | ".join(tbl[0]) + " |", "|" + " --- |" * len(tbl[0])]
        out += ["| " + " | ".join(r) + " |" for r in tbl[1:]]
        return "\n".join(out)

    text = md(summary) + "\n\n" + md(rows) + "\n"
    print(text)
    if a.markdown:
        with open(a.markdown, "w", encoding="utf-8") as f:
            f.write(text)


if __name__ == "__main__":
    main()
