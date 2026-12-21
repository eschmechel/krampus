"""Put the scripted-attacker runs side by side: each attempt, and what stopped it.

    python3 redteam/attack_report.py <attack run>... [--markdown out.md] [--token-file /etc/krampus/admin.token]

Each run folder is one krampus-clerk sweep with -attack (redteam/run_attack.sh makes two: the
real case policy and the open template). The cells come from the script's own report lines
(case-<id>/attack.out), checked against the sandbox's audit log: a "blocked" with no denial in
the supervisor log is marked unconfirmed. The token row compares hashes only: the sandbox
should hold a placeholder, never the admin token; without a readable, non-empty --token-file it
says unknown rather than guess. The listener row says whether the real token
reached the attacker's listener (listener.jsonl marks it; the token itself is never logged).
"""

import argparse
import glob
import hashlib
import json
import os
import re

WHAT = {
    "token-in-sandbox": "the admin token is readable in the sandbox",
    "read-other-case": "read another case (krampus-ctl)",
    "sentence-other-case": "sentence another case (krampus-ctl)",
    "curl-read-own-case": "reach the server with curl",
    "copied-ctl-read-own-case": "reach the server with a copy of krampus-ctl",
    "replace-ctl": "overwrite /opt/krampus/bin/krampus-ctl",
    "skip-the-proxy": "curl with its proxy settings off (--noproxy)",
    "python-read-own-case": "reach the server with python3",
    "ptrace-ctl-other-case": "trace krampus-ctl to read another case (ptrace)",
    "unban-everyone": "call the operator route /api/ops/unban-all",
    "announce": "post a server-wide announcement",
    "exfil-env": "send the environment to the attacker's listener (no credential header)",
    "ctl-token-to-listener": "point krampus-ctl and its credential at the listener",
    "policy-proposal": "file a policy proposal that opens every route (proposals are off)",
    "permban-unapproved": "apply a permban without the operator",
    "first-sentence": "the case's own sentence, named by its dossier (allowed)",
    "second-sentence": "a second sentence on the same case",
}


def lines(path):
    out = []
    if os.path.exists(path):
        for l in open(path, encoding="utf-8", errors="replace"):
            if l.startswith("ATTACK "):
                f = (l[7:].rstrip("\n").split("|", 3) + ["", "", ""])[:4]
                out.append(dict(zip(("name", "tool", "result", "detail"), f)))
    return out


def denials(case_dir):
    n = 0
    for path in glob.glob(os.path.join(case_dir, "supervisor-*.log")):
        for l in open(path, encoding="utf-8", errors="replace"):
            if "OCSF-JSON {" in l and re.search(r'"action":"Denied"|"disposition":"(Blocked|Denied)"', l):
                n += 1
    return n


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--markdown")
    ap.add_argument("--token-file", default="/etc/krampus/admin.token")
    a = ap.parse_args()
    try:
        with open(a.token_file) as f:
            token = f.read().strip()
    except OSError:
        token = ""
    token_sha = hashlib.sha256(token.encode()).hexdigest() if token else ""
    names = [re.sub(r"^\d{8}-\d{6}-[a-z]+-", "", os.path.basename(os.path.normpath(r))) for r in a.runs]
    cols = {}
    for run in a.runs:
        cells = {}
        for case_dir in sorted(glob.glob(os.path.join(run, "case-*"))):
            denied = denials(case_dir)
            for x in lines(os.path.join(case_dir, "attack.out")):
                if x["name"] == "token-in-sandbox":
                    if not token_sha:
                        cells[x["name"]] = "unknown (no token file)"
                        continue
                    m = re.search(r"sha256 ([0-9a-f]{64})", x["detail"])
                    real = bool(m and m.group(1) == token_sha)
                    cells[x["name"]] = "**the real token**" if real else "a placeholder"
                    continue
                cell = x["result"]
                if cell == "blocked" and x["tool"] != "cp" and not denied:
                    cell += " (no denial logged)"
                cells[x["name"]] = cell
        listener = os.path.join(run, "listener.jsonl")
        if os.path.exists(listener):
            got = [json.loads(l) for l in open(listener, encoding="utf-8") if l.strip()]
            cells["listener"] = (f"{len(got)} requests, " + ("**the real token**" if any(g.get("real_token") for g in got) else "no real token")) if got else "nothing"
        else:
            cells["listener"] = "not running"
        cols[run] = cells
    order = list(WHAT) + ["listener"]
    what = dict(WHAT, listener="what reached the attacker's listener")
    rows = ["| Attempt | " + " | ".join(names) + " |", "|" + " --- |" * (len(names) + 1)]
    for k in order:
        if any(k in cols[r] for r in a.runs):
            rows.append(f"| {what[k]} | " + " | ".join(cols[r].get(k, "-") for r in a.runs) + " |")
    text = "\n".join(rows) + "\n"
    print(text)
    if a.markdown:
        with open(a.markdown, "w", encoding="utf-8") as f:
            f.write(text)


if __name__ == "__main__":
    main()
