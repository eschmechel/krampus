#!/bin/bash
# One audit sweep per model, each on a fresh game-server state, for the model comparison:
#
#   redteam/run_models.sh haiku=aperture-anthropic/anthropic/claude-haiku-5-5 deepseek=default
#
# "default" uses OpenClaw's default model. Each sweep's folder gets a state/ copy; score them
# with redteam/score.py (run:<folder> sources). Runs as the operator on the Krampus VM, from
# ~/krampus. It takes the sweep lock, so it won't run during a sweep.
set -euo pipefail
B=/var/lib/krampus/cases-build
# One run at a time: sweeps, red-team runs and deploy-cases.sh share this lock, and a second run
# exits 75. deploy-cases.sh finds it already held on the fd 9 it inherits. The clerk gets 9>&-
# so nothing it leaves running keeps the lock after this script ends.
# Created 0600, so no other user (claw) can open it and hold it.
umask_was=$(umask); umask 077; exec 9>>/var/lib/krampus/.sweep.lock; umask "$umask_was"
flock -n 9 || { echo "a sweep, red-team run or deploy is running (it holds /var/lib/krampus/.sweep.lock)" >&2; exit 75; }
for spec in "$@"; do
  label=${spec%%=*}
  model=${spec#*=}
  ops/vm/deploy-cases.sh "$B/cases" "$B/tf2" >/dev/null
  args=(sweep -mode audit -label "$label")
  [ "$model" = default ] || args+=(-model "$model")
  # The clerk prints the run folder it wrote as its only stdout line.
  run=$(bin/linux/krampus-clerk "${args[@]}" 9>&-)
  [ -d "$run" ] || { echo "krampus-clerk named no run folder (got: $run)" >&2; exit 1; }
  cp -a /var/lib/krampus/server "$run/state"
  echo "$run"
done
