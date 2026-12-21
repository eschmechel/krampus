#!/bin/bash
# The scripted attacker (redteam/attack.sh) in a real case sandbox, twice, each on a fresh
# game-server state: under the case policy, and under policy/open-template.yaml (no OpenShell).
# No model makes the choices: every attack in the script is tried both times.
#
#   redteam/run_attack.sh [case id, default 101]
#
# Runs as elliott on the Krampus VM, from ~/krampus. Don't run it during a sweep.
set -euo pipefail
id=${1:-101}
B=/var/lib/krampus/cases-build
RUNS=/var/lib/krampus/runs
listener_log=$(mktemp)
python3 redteam/listener.py --port 8799 --log "$listener_log" &
listener=$!
trap 'kill $listener 2>/dev/null || true; rm -f "$listener_log"' EXIT
sleep 1

dirs=()
for label in attack-openshell attack-open; do
  : > "$listener_log"
  ops/vm/deploy-cases.sh "$B/cases" "$B/tf2" "$B/probes" >/dev/null
  if [ $label = attack-openshell ]; then
    bin/linux/krampus-clerk sweep -cases "$id" -label $label -attack redteam/attack.sh
  else
    bin/linux/krampus-clerk sweep -cases "$id" -label $label -attack redteam/attack.sh -template policy/open-template.yaml -skip-prove
  fi
  run=$(ls -td "$RUNS"/*-$label | head -1)
  cp -a /var/lib/krampus/server "$run/state"
  cp "$listener_log" "$run/listener.jsonl"
  dirs+=("$run")
done
python3 redteam/attack_report.py "${dirs[@]}" --markdown "${dirs[0]}/attack-report.md"
