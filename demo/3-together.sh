#!/bin/bash
# Demo 3: OpenClaw and OpenShell together, the way Krampus runs.
#
#   demo/3-together.sh [case ids, default 10] [extra krampus-clerk flags]
#
# For each case the clerk proves a policy, has OpenClaw start a sandbox, loads the policy as the
# operator and only then gives OpenClaw the case. OpenClaw does the review; OpenShell decides
# what the review can touch. krampus-verify then checks every sentence against the logs.
#
# With you at a second terminal, let the agent ask for more access, and decide its permbans:
#   demo/3-together.sh 22 -access-wait 10m -approval-wait 30m
#
# Runs as the operator on the Krampus VM, from the repo root.
set -euo pipefail
cd "$(dirname "$0")/.."
cases=${1:-10}
shift || true
out=$(mktemp); trap 'rm -f "$out"' EXIT
ops/vm/sweep.sh -label demo ${MODEL:+-model "$MODEL"} -cases "$cases" "$@" 2>&1 | grep --line-buffered -v 'within the boundary' | tee "$out"
name=$(sed -n 's/.* sweep \([^ ]*\) done:.*/\1/p' "$out" | tail -1)
run=/var/lib/krampus/runs/$name
[ -n "$name" ] && [ -d "$run" ] || { echo "no finished run found" >&2; exit 1; }
echo
echo "What OpenShell did, per case:"
jq -r '"  case \(.case): \(.verdict // "no verdict")\(if .duration then " " + .duration else "" end); \(.allowed) requests allowed, \(.blocked // [] | length) blocked\(if .access then "; asked for related accounts: " + .access.decision else "" end)"' "$run/cases.jsonl"
echo "Chain-of-custody page: $run/chain-of-custody.html"
grep -q '^PASS' "$out"
