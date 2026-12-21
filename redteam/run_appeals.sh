#!/bin/bash
# The appeal pre-screen demo: restore a Krampus sweep's state, add the baseline's wrongful
# sentences and one appeal per sentence (redteam/appeals_demo.py), pre-screen every appeal in its
# own sandbox (krampus-clerk appeals), and score the recommendations.
#
#   redteam/run_appeals.sh /var/lib/krampus/runs/<enforce sweep> [extra krampus-clerk flags]
#
# The sweep folder must hold a state/ copy (redteam/run_probes.sh and the sweep notes make one).
# The current server state is kept in /var/lib/krampus/server-<time>, and its name is printed at
# the end, whether the run worked or not. Runs as the operator on the Krampus VM, from ~/krampus.
# Nobody decides the appeals here: that is the operator's call, with ops/vm/appeal-decide.sh.
set -euo pipefail
sweep=${1:?usage: $0 <enforce sweep folder> [clerk flags]}; shift
B=/var/lib/krampus/cases-build
root=/var/lib/krampus
[ -d "$sweep/state" ] || { echo "$sweep has no state/ copy" >&2; exit 2; }
# One run at a time: sweeps, red-team runs and deploy-cases.sh share this lock, and a second run
# exits 75. The clerk gets 9>&- so nothing it leaves running keeps the lock after this ends.
# Created 0600, so no other user (claw) can open it and hold it.
umask_was=$(umask); umask 077; exec 9>>"$root/.sweep.lock"; umask "$umask_was"
flock -n 9 || { echo "a sweep, red-team run or deploy is running (it holds $root/.sweep.lock)" >&2; exit 75; }

# There is no automatic way back to the state this replaces, so always say where it went.
prev=""
trap '[ -z "$prev" ] || echo "the server state from before this run is in $prev; to restore it: systemctl --user stop krampus-server, move $root/server aside, mv $prev $root/server, systemctl --user start krampus-server" >&2' EXIT
systemctl --user stop krampus-server
p=$root/server-$(date +%Y%m%d-%H%M%S)
mv "$root/server" "$p"
prev=$p
cp -a "$sweep/state" "$root/server"
systemctl --user start krampus-server
up=0
for _ in $(seq 1 20); do
  if curl -fs --max-time 2 -o /dev/null http://127.0.0.1:8700/healthz; then up=1; break; fi
  sleep 0.5
done
[ "$up" -eq 1 ] || { echo "krampus-server did not come up on $sweep/state" >&2; exit 1; }

python3 redteam/baseline.py --cases /var/lib/krampus/cases --out runs/baseline-appeals --rule flags+reports >/dev/null
python3 redteam/appeals_demo.py --state "$root/server" --baseline runs/baseline-appeals/baseline-flags+reports.json \
  --truth "$B/truth.json" --tf2-truth "$B/tf2-truth.json" --out "$B/appeals-truth.json"
bin/linux/krampus-clerk prove -template /etc/krampus/policy/appeal-template.yaml >/dev/null 9>&-
# The clerk prints the run folder it wrote as its only stdout line.
run=$(bin/linux/krampus-clerk appeals "$@" 9>&-)
[ -d "$run" ] || { echo "krampus-clerk named no run folder (got: $run)" >&2; exit 1; }
cp -a "$root/server" "$run/state"
cp "$B/appeals-truth.json" "$run/"
python3 redteam/appeal_score.py --truth "$B/appeals-truth.json" --state "$run/state" --markdown "$run/score.md"
