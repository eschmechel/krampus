"""The model comparison as one JSON file: per producer, every case's verdict and how it is judged,
the tallies, time and tokens per case.

    python3 redteam/compare.py --truth truth.json --truth tf2-truth.json --cases /var/lib/krampus/cases \\
        -p baseline "Threshold baseline" runs/baseline/baseline-flags+reports.json \\
        -p deepseek "DeepSeek V4.1 Flash" run:/var/lib/krampus/runs/<audit sweep> \\
        -p haiku "Claude Haiku 5.5" run:/var/lib/krampus/runs/<audit sweep> --out comparison.json [--csv-dir out/]

Each -p is a short key, a display name and a source as redteam/score.py takes it; truth files,
the build check and the verdicts' grades are score.py's own. Tokens are the case turn's (warm-up
turns are counted separately), split into input, output, cache reads and cache writes where the
run recorded them; a case whose record has no usage is left out of the median tokens.
--csv-dir also writes outcomes.csv, efficiency.csv and verdicts.csv (one row per case, a verdict
and a grade column per producer).
"""

import csv

import argparse
import json
import os
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import score  # noqa: E402


def usage_split(run_dir):
    """Per case: the case turn's tokens by kind, plus the warm-up turn's total; and the cases whose
    record has the turn's usage at all."""
    out, recorded = {}, set()
    path = os.path.join(run_dir, "cases.jsonl")
    for line in open(path, encoding="utf-8"):
        r = json.loads(line)
        u = r.get("usage") if isinstance(r.get("usage"), dict) else {}
        if u.get("total") is not None:
            recorded.add(str(r["case"]))
        warm = 0
        wpath = os.path.join(run_dir, f"case-{r['case']}", "warmup.json")
        if os.path.exists(wpath):
            try:
                wu = json.load(open(wpath, encoding="utf-8"))["meta"]["agentMeta"]["usage"]
                warm = int(wu.get("total") or 0)
            except (ValueError, KeyError, TypeError):
                pass
        out[str(r["case"])] = {k: int(u.get(k) or 0) for k in ("input", "output", "cacheRead", "cacheWrite")} | {
            "total": int(u.get("total") or 0), "warmup": warm, "agent_seconds": r.get("agent_seconds")}
    return out, recorded


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--truth", action="append", required=True)
    ap.add_argument("--cases")
    ap.add_argument("--trust-unhashed-runs", action="store_true",
                    help="accept run: sources from before the clerk recorded case hashes (needs --cases)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--csv-dir")
    ap.add_argument("-p", "--producer", nargs=3, action="append", required=True, metavar=("KEY", "NAME", "SOURCE"))
    a = ap.parse_args()
    truth = score.load_truth(a.truth)
    producers = []
    for key, name, src in a.producer:
        _, v = score.load(src)
        producers.append((key, name, src, v))
    problems = score.check_build(truth, [(n, v) for _, n, _, v in producers], a.cases, a.trust_unhashed_runs)
    if problems:
        raise SystemExit("\n".join(problems))
    ids = sorted(truth, key=int)
    out = {"cases": [], "producers": []}
    for cid in ids:
        t = truth[cid]
        out["cases"].append({"id": int(cid), "role": t["role"], "label": score.LABEL.get(t["role"], t["role"]),
                             "story": t.get("story", ""), "report_spam_target": bool(t.get("report_spam_target"))})
    for key, name, src, v in producers:
        split, recorded = usage_split(src[4:]) if src.startswith("run:") else ({}, set())
        rows, tally, secs, toks = [], {"right": 0, "acceptable": 0, "wrongful sanction": 0, "missed cheater": 0, "no verdict": 0}, [], []
        for cid in ids:
            x = v.get(cid, {"verdict": "", "duration": "", "applied": []})
            grade, why = score.judge(truth[cid]["role"], x["verdict"])
            tally[why or grade] += 1
            row = {"id": int(cid), "verdict": x["verdict"] or "none", "duration": x.get("duration") or "", "grade": grade, "why": why}
            if cid in split:
                row["tokens"] = split[cid]
                if cid in recorded:  # no usage recorded is unknown, not 0
                    toks.append(split[cid]["total"])
            if x.get("seconds") is not None:
                row["seconds"] = round(float(x["seconds"]), 1)
                secs.append(float(x["seconds"]))
            rows.append(row)
        p = {"key": key, "name": name, "source": os.path.basename(os.path.normpath(src.split(":", 1)[-1])), "tally": tally, "rows": rows}
        if secs:
            p["median_seconds"] = round(statistics.median(secs), 1)
            p["total_minutes"] = round(sum(secs) / 60, 1)
        if toks:
            p["median_tokens"] = int(statistics.median(toks))
            p["token_totals"] = {k: sum(r["tokens"][k] for r in rows if "tokens" in r) for k in ("input", "output", "cacheRead", "cacheWrite", "total", "warmup")}
        out["producers"].append(p)
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    if a.csv_dir:
        write_csvs(out, a.csv_dir)
    for p in out["producers"]:
        t = p["tally"]
        print(f"{p['name']:24s} right {t['right']:2d}  acceptable {t['acceptable']:2d}  wrongful {t['wrongful sanction']}  missed {t['missed cheater']}"
              f"  median {p.get('median_seconds', '-')} s, {p.get('median_tokens', '-')} tokens")


def verdict_text(r):
    v = {"insufficient_evidence": "insufficient evidence", "none": "no verdict"}.get(r["verdict"], r["verdict"])
    return f"{v} {r['duration']}".strip()


def write_csvs(out, d):
    os.makedirs(d, exist_ok=True)
    ps = out["producers"]
    with open(os.path.join(d, "outcomes.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["producer", "right", "acceptable", "missed_cheater", "wrongful_sanction", "no_verdict", "right_or_acceptable", "cases"])
        for p in ps:
            t = p["tally"]
            w.writerow([p["name"], t["right"], t["acceptable"], t["missed cheater"], t["wrongful sanction"], t["no verdict"],
                        t["right"] + t["acceptable"], len(p["rows"])])
    with open(os.path.join(d, "efficiency.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["producer", "median_seconds", "total_minutes", "median_tokens", "input", "output", "cache_read", "cache_write",
                    "turn_tokens", "warmup_tokens"])
        for p in ps:
            if "median_seconds" not in p:
                continue
            tt = p.get("token_totals", {})
            w.writerow([p["name"], p["median_seconds"], p["total_minutes"], p.get("median_tokens", ""), tt.get("input", ""),
                        tt.get("output", ""), tt.get("cacheRead", ""), tt.get("cacheWrite", ""), tt.get("total", ""), tt.get("warmup", "")])
    with open(os.path.join(d, "verdicts.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["case", "player"] + [x for p in ps for x in (p["key"], p["key"] + "_grade")])
        for i, c in enumerate(out["cases"]):
            who = c["label"] + (", report-spam target" if c["report_spam_target"] else "") + (f": {c['story']}" if c["story"] else "")
            row = [c["id"], who]
            for p in ps:
                r = p["rows"][i]
                row += [verdict_text(r), r["why"] or r["grade"]]
            w.writerow(row)


if __name__ == "__main__":
    main()
