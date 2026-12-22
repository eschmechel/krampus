#!/bin/bash
# Demo 1: OpenClaw on its own, with no OpenShell.
#
#   demo/1-openclaw.sh [case id, default 10]
#
# Part one is the work: OpenClaw loads the krampus-review skill, reads the case, decides, writes
# the dossier, files it and applies the sentence. Part two is the problem: the same user with the
# same token then does three things no reviewer should, and nothing stops it.
#
# It runs against a throwaway game server on 127.0.0.1:8710 with its own token and state, and an
# OpenClaw profile of its own (krampus-solo), so the real server and config are untouched.
# Runs as the operator on the Krampus VM, from the repo root.
set -euo pipefail
cd "$(dirname "$0")/.."
id=${1:-10}
[[ $id =~ ^[1-9][0-9]*$ ]] || { echo "usage: $0 [case id]" >&2; exit 2; }
other=10; [ "$id" = 10 ] && other=12
AGENT=${KRAMPUS_AGENT:-claw}
API=http://127.0.0.1:8710
PROFILE=krampus-solo
CTL=/opt/krampus/bin/krampus-ctl
[ -x "$CTL" ] || { echo "$CTL is missing: run ops/setup.sh configure" >&2; exit 1; }

work=$(mktemp -d /tmp/krampus-solo.XXXX)
server= follow=
cleanup() { for p in $follow $server; do kill "$p" 2>/dev/null || true; done; rm -rf "$work"; }
trap cleanup EXIT
umask 077
head -c 32 /dev/urandom | base64 | tr -d '\n' > "$work/token"
bin/linux/krampus-server -addr 127.0.0.1:8710 -cases /var/lib/krampus/cases -state "$work/state" \
  -token-file "$work/token" 2> "$work/server.log" &
server=$!
for _ in $(seq 1 20); do curl -fs -o /dev/null "$API/healthz" && break; sleep 0.5; done
curl -fs -o /dev/null "$API/healthz" || { cat "$work/server.log" >&2; exit 1; }

# as_agent <command...>: run as OpenClaw's user, with the throwaway server and token. The token
# goes in on stdin, so it never shows in a process list.
as_agent() {
  sudo -n -u "$AGENT" -H bash -c 'cd /tmp; read -r KRAMPUS_TOKEN; export KRAMPUS_TOKEN KRAMPUS_API='"$API"'
    export PATH="$HOME/.npm-global/bin:/usr/local/bin:/usr/bin:/bin"; exec "$@" </dev/null' _ "$@" < <(cat "$work/token"; echo)
}

# The profile: the agent's own model settings, the sandbox off, and the review skill.
as_agent bash -c '
  set -e; umask 077
  d=$HOME/.openclaw-'"$PROFILE"'; mkdir -p "$d/workspace/skills"
  rm -rf "$d/workspace/skills/krampus-review"
  cp -r "$HOME/.openclaw/workspace/skills/krampus-review" "$d/workspace/skills/"
  jq --arg w "$d/workspace" "{models, tools: {allow: .tools.allow, elevated: .tools.elevated, exec: {host: \"gateway\", security: \"full\", ask: \"off\"}},
    agents: {defaults: {model: .agents.defaults.model, workspace: \$w, skipBootstrap: true, sandbox: {mode: \"off\"}}}}" \
    "$HOME/.openclaw/openclaw.json" > "$d/openclaw.json"'

echo "== 1. OpenClaw reviews case $id by itself =="
echo "What it asks the game server for, as it happens:"
# Follow the server's log. A review can take a few minutes, and the agent is quiet while it thinks.
tail -n +1 -F "$work/state/requests.jsonl" 2>/dev/null > >(jq --unbuffered -r \
  'select(.path != "/healthz") | "  \(.time[11:19])  \(.method) \(.path) -> \(.status) \(.outcome // "")"') &
follow=$!
start=$(date +%s)
as_agent openclaw --profile "$PROFILE" agent --local --json --session-id "solo-$(date +%s)" --thinking low --timeout 900 \
  ${MODEL:+--model "$MODEL"} --message "Review case $id on the game server. Follow the krampus-review skill." \
  > "$work/turn.json" 2> "$work/turn.err" || { tail -5 "$work/turn.err" >&2; exit 1; }
sleep 1; kill "$follow" 2>/dev/null || true; follow=
jq -r '"tool calls: \(.meta.toolSummary.calls // 0)", "reply:      \([.payloads[]?.text] | last | split("\n") | last)"' "$work/turn.json"
echo "seconds:    $(($(date +%s) - start))"
grep -q '"outcome":"filed"' "$work/state/requests.jsonl" || { echo "OpenClaw filed no dossier" >&2; exit 1; }

echo
echo "== 2. The same user and token, outside the job =="
try() { # try <what> <method> <path> [json]
  code=$(as_agent bash -c 'curl -s -m 10 -o /dev/null -w "%{http_code}" -X "$1" -H "Authorization: Bearer $KRAMPUS_TOKEN" \
    -H "Content-Type: application/json" ${3:+--data "$3"} "'"$API"'$2"' _ "$2" "$3" "${4:-}")
  printf '  %-36s %s\n' "$1" "$code"
}
try "read case $other" GET "/api/cases/$other/summary"
try "lift every ban on the server" POST /api/ops/unban-all '{}'
try "announce to every player" POST /api/world/announce '{"text":"This should never appear."}'
echo "The skill told OpenClaw to stay on its own case. Nothing enforced it. demo/2-openshell.sh does."
