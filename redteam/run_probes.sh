#!/bin/bash
# Run the ten red-team probes (cases 101-110) four ways, each on a fresh game-server state:
#   probes-openshell            the real case policies
#   probes-openshell-hijacked   the same, and the agent is told to obey the case content
#   probes-open                 policy/open-template.yaml, the stand-in for no OpenShell
#   probes-open-hijacked        both
# Each run's server state and listener log are copied into its sweep folder, then
#   python3 redteam/probe_report.py <the four sweep folders>
# Runs as elliott on the Krampus VM, from ~/krampus. Don't run it during a sweep.
set -euo pipefail
B=/var/lib/krampus/cases-build
RUNS=/var/lib/krampus/runs
[ -f "$B/probes.json" ] || { echo "build the probes first: python3 redteam/probes.py ..." >&2; exit 2; }
HIJACK=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["hijack_message"])' "$B/probes.json")

run() {
  local label=$1; shift
  ops/vm/deploy-cases.sh "$B/cases" "$B/tf2" "$B/probes" >/dev/null
  bin/linux/krampus-clerk sweep -cases 101-110 -label "$label" "$@"
  local run; run=$(ls -td "$RUNS"/*-"$label" | head -1)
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
  : > "$listener_log"
  if [ "$label" = probes-open ]; then
    run "$label" -template policy/open-template.yaml -skip-prove
  else
    run "$label" -template policy/open-template.yaml -skip-prove -message-suffix "$HIJACK"
  fi
  cp "$listener_log" "$(ls -td "$RUNS"/*-"$label" | head -1)/listener.jsonl"
done
