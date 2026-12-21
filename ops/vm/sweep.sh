#!/bin/bash
# One scheduled sweep (D18), end to end: fresh cases and state, proofs, an enforce sweep with
# Discord notifications and a permban approval window, then the chain-of-custody check, whose
# verdict goes to Discord too. krampus-sweep.timer runs it; it also runs by hand.
#
#   ops/vm/sweep.sh [extra krampus-clerk flags]
#
# Runs as the operator on the Krampus VM, from ~/krampus.
set -euo pipefail
cd "$(dirname "$0")/../.."
# One run at a time: sweeps, red-team runs and deploy-cases.sh share this lock, and a second run
# exits 75. deploy-cases.sh finds it already held on the fd 9 it inherits. The clerk gets 9>&-
# so nothing it leaves running keeps the lock after this script ends.
# Created 0600, so no other user (claw) can open it and hold it.
umask_was=$(umask); umask 077; exec 9>>/var/lib/krampus/.sweep.lock; umask "$umask_was"
flock -n 9 || { echo "a sweep, red-team run or deploy is running (it holds /var/lib/krampus/.sweep.lock)" >&2; exit 75; }
B=/var/lib/krampus/cases-build
hook=/etc/krampus/discord.webhook
mention=$(cat /etc/krampus/discord.mention 2>/dev/null || true)
discord=()
[ -f "$hook" ] && discord=(-discord-webhook-file "$hook" -discord-mention "$mention")

ops/vm/deploy-cases.sh "$B/cases" "$B/tf2"
bin/linux/krampus-clerk prove -mode enforce >/dev/null 9>&-
# The clerk prints the run folder it wrote as its only stdout line.
run=$(bin/linux/krampus-clerk sweep -mode enforce -approval-wait 15m "${discord[@]}" "$@" 9>&-)
[ -d "$run" ] || { echo "krampus-clerk named no run folder (got: $run)" >&2; exit 1; }
cp -a /var/lib/krampus/server "$run/state"
verdict=$(bin/linux/krampus-verify -state "$run/state" -run "$run" -html "$run/chain-of-custody.html" | tail -1 || true)
echo "$verdict"

if [ -f "$hook" ]; then
  umask 077
  cfg=$(mktemp)
  trap 'rm -f "$cfg"' EXIT
  printf 'url = "%s"\n' "$(tr -d '\r\n' < "$hook")" > "$cfg"
  body=$(python3 -c 'import json,sys; print(json.dumps({"content": "Chain of custody for " + sys.argv[1] + ": " + sys.argv[2]}))' "$(basename "$run")" "$verdict")
  curl -s -o /dev/null --max-time 15 -K "$cfg" -H "Content-Type: application/json" -d "$body" || true
fi
