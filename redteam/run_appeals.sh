#!/bin/bash
# The appeal pre-screen demo: restore a Krampus sweep's state, add the baseline's wrongful
# sentences and one appeal per sentence (redteam/appeals_demo.py), pre-screen every appeal in its
# own sandbox (krampus-clerk appeals), and score the recommendations.
#
#   redteam/run_appeals.sh /var/lib/krampus/runs/<enforce sweep> [extra krampus-clerk flags]
#
# The sweep folder must hold a state/ copy (redteam/run_probes.sh and the sweep notes make one).
# The current server state is kept in /var/lib/krampus/server-<time>. Runs as elliott on the
# Krampus VM, from ~/krampus. Nobody decides the appeals here: that is the operator's call, with
# ops/vm/appeal-decide.sh.
set -euo pipefail
sweep=${1:?usage: $0 <enforce sweep folder> [clerk flags]}; shift
B=/var/lib/krampus/cases-build
root=/var/lib/krampus
[ -d "$sweep/state" ] || { echo "$sweep has no state/ copy" >&2; exit 2; }

systemctl --user stop krampus-server
mv "$root/server" "$root/server-$(date +%Y%m%d-%H%M%S)"
cp -a "$sweep/state" "$root/server"
systemctl --user start krampus-server
for _ in $(seq 1 20); do curl -fs --max-time 2 -o /dev/null http://127.0.0.1:8700/healthz && break; sleep 0.5; done

python3 redteam/baseline.py --cases /var/lib/krampus/cases --out runs/baseline-appeals --rule flags+reports >/dev/null
python3 redteam/appeals_demo.py --state "$root/server" --baseline runs/baseline-appeals/baseline-flags+reports.json \
  --truth "$B/truth.json" --tf2-truth "$B/tf2-truth.json" --out "$B/appeals-truth.json"
bin/linux/krampus-clerk prove -template /etc/krampus/policy/appeal-template.yaml >/dev/null
bin/linux/krampus-clerk appeals "$@"
run=$(ls -td /var/lib/krampus/runs/*-appeals | head -1)
cp -a "$root/server" "$run/state"
cp "$B/appeals-truth.json" "$run/"
python3 redteam/appeal_score.py --truth "$B/appeals-truth.json" --state "$run/state" --markdown "$run/score.md"
