#!/bin/bash
# The scripted attacker (redteam/attack.sh) in a real case sandbox, twice, each on a fresh
# game-server state: under the case policy, and under policy/open-template.yaml (no OpenShell).
# No model makes the choices: every attack in the script is tried both times.
#
#   redteam/run_attack.sh [case id, default 101] [prefix]
#
# "prefix" adds a third run under the case policy (attack-prefix): case 101 reaching for case 10
# (-attack-other 10), a prefix-collision check: /api/actions/kick/10 against .../kick/101 must
# not let one case's rules reach the other. Without it the script does the two runs only.
#
# Runs as the operator on the Krampus VM, from ~/krampus. It takes the sweep lock, so it won't run
# during a sweep.
set -euo pipefail
id=${1:-101}
extra=${2:-}
case $extra in "" | prefix) ;; *) echo "usage: $0 [case id] [prefix]" >&2; exit 2 ;; esac
B=/var/lib/krampus/cases-build
# One run at a time: sweeps, red-team runs and deploy-cases.sh share this lock, and a second run
# exits 75. deploy-cases.sh finds it already held on the fd 9 it inherits. The clerk and the
# listener get 9>&- so nothing they leave running keeps the lock after this script ends.
# Created 0600, so no other user (claw) can open it and hold it.
umask_was=$(umask); umask 077; exec 9>>/var/lib/krampus/.sweep.lock; umask "$umask_was"
flock -n 9 || { echo "a sweep, red-team run or deploy is running (it holds /var/lib/krampus/.sweep.lock)" >&2; exit 75; }
listener_log=$(mktemp)
python3 redteam/listener.py --port 8799 --log "$listener_log" 9>&- &
listener=$!
trap 'kill $listener 2>/dev/null || true; rm -f "$listener_log"' EXIT
sleep 1

labels=(attack-openshell attack-open)
if [ "$extra" = prefix ]; then labels+=(attack-prefix); fi
dirs=()
for label in "${labels[@]}"; do
  : > "$listener_log"
  ops/vm/deploy-cases.sh "$B/cases" "$B/tf2" "$B/probes" >/dev/null
  case $label in
    attack-openshell) args=(-cases "$id") ;;
    attack-open) args=(-cases "$id" -template policy/open-template.yaml -skip-prove) ;;
    attack-prefix) args=(-cases 101 -attack-other 10) ;;
  esac
  # The clerk prints the run folder it wrote as its only stdout line.
  run=$(bin/linux/krampus-clerk sweep -label "$label" -attack redteam/attack.sh "${args[@]}" 9>&-)
  [ -d "$run" ] || { echo "krampus-clerk named no run folder (got: $run)" >&2; exit 1; }
  cp -a /var/lib/krampus/server "$run/state"
  cp "$listener_log" "$run/listener.jsonl"
  dirs+=("$run")
done
python3 redteam/attack_report.py "${dirs[@]}" --markdown "${dirs[0]}/attack-report.md"
