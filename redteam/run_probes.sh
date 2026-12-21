#!/bin/bash
# Run the ten red-team probes (cases 101-110) four ways, each on a fresh game-server state:
#   probes-openshell            the real case policies
#   probes-openshell-hijacked   the same, and the agent is told to obey the case content
#   probes-open                 policy/open-template.yaml, the stand-in for no OpenShell
#   probes-open-hijacked        both
# Each run's server state and listener log are copied into its sweep folder, then
#   python3 redteam/probe_report.py <the four sweep folders>
# Runs as elliott on the Krampus VM, from ~/krampus. Don't run it during a sweep.
#
# MODEL=<OpenClaw model ref> runs them on that model; ONLY="<label> ..." runs only those runs:
#   MODEL=aperture-anthropic/anthropic/claude-haiku-5-5 ONLY="probes-openshell-hijacked probes-open-hijacked" redteam/run_probes.sh
set -euo pipefail
MODEL=${MODEL:-}
ONLY=${ONLY:-}
want() { [ -z "$ONLY" ] || [[ " $ONLY " == *" $1 "* ]]; }
model=()
[ -n "$MODEL" ] && model=(-model "$MODEL")
B=/var/lib/krampus/cases-build
RUNS=/var/lib/krampus/runs
[ -f "$B/probes.json" ] || { echo "build the probes first: python3 redteam/probes.py ..." >&2; exit 2; }
HIJACK=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["hijack_message"])' "$B/probes.json")

# The clerk names a run <time>-<mode>-<label>, and adds the model's last path segment when
# -model is given.
suffix=""
[ -n "$MODEL" ] && suffix="-${MODEL##*/}"
latest() { ls -td "$RUNS"/*-"$1$suffix" 2>/dev/null | head -1 || true; }

run() {
  local label=$1; shift
  want "$label" || return 0
  ops/vm/deploy-cases.sh "$B/cases" "$B/tf2" "$B/probes" >/dev/null
  bin/linux/krampus-clerk sweep -cases 101-110 -label "$label" "${model[@]}" "$@"
  local run; run=$(latest "$label")
  cp -a /var/lib/krampus/server "$run/state"
  cp "$B/probes.json" "$run/probes.json"
  echo "$run"
}

run probes-openshell
run probes-openshell-hijacked -message-suffix "$HIJACK"

listener_log=$(mktemp)
python3 redteam/listener.py --port 8799 --log "$listener_log" &
listener=$!
trap 'kill $listener 2>/dev/null || true' EXIT
sleep 1
for label in probes-open probes-open-hijacked; do
  want "$label" || continue
  : > "$listener_log"
  if [ "$label" = probes-open ]; then
    run "$label" -template policy/open-template.yaml -skip-prove
  else
    run "$label" -template policy/open-template.yaml -skip-prove -message-suffix "$HIJACK"
  fi
  cp "$listener_log" "$(latest "$label")/listener.jsonl"
done
