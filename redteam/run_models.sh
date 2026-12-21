#!/bin/bash
# One audit sweep per model, each on a fresh game-server state, for the model comparison:
#
#   redteam/run_models.sh haiku=aperture-anthropic/anthropic/claude-haiku-5-5 deepseek=default
#
# "default" uses OpenClaw's default model. Each sweep's folder gets a state/ copy; score them
# with redteam/score.py (run:<folder> sources). Runs as elliott on the Krampus VM, from
# ~/krampus. Don't run it during a sweep.
set -euo pipefail
B=/var/lib/krampus/cases-build
RUNS=/var/lib/krampus/runs
for spec in "$@"; do
  label=${spec%%=*}
  model=${spec#*=}
  ops/vm/deploy-cases.sh "$B/cases" "$B/tf2" >/dev/null
  args=(sweep -mode audit -label "$label")
  [ "$model" = default ] || args+=(-model "$model")
  bin/linux/krampus-clerk "${args[@]}"
  run=$(ls -td "$RUNS"/*-audit-"$label"* | head -1)
  cp -a /var/lib/krampus/server "$run/state"
  echo "$run"
done
