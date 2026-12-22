#!/bin/bash
# Demo 2: OpenShell on its own, with no OpenClaw and no model.
#
#   demo/2-openshell.sh [case id, default 101] [other case id, default 10]
#
# The operator makes a sandbox, proves one case's policy against the boundary, loads it and runs
# redteam/attack.sh inside: a fixed script that tries what a hijacked reviewer would. The only
# thing it may get done is the case's own sentence. Exits 1 if anything else gets through.
#
# It uses the real game server on a fresh state and takes the sweep lock.
# Runs as the operator on the Krampus VM, from the repo root.
set -euo pipefail
cd "$(dirname "$0")/.."
id=${1:-101} other=${2:-10}
[[ $id =~ ^[1-9][0-9]*$ && $other =~ ^[1-9][0-9]*$ ]] || { echo "usage: $0 [case id] [other case id]" >&2; exit 2; }
umask_was=$(umask); umask 077; exec 9>>/var/lib/krampus/.sweep.lock; umask "$umask_was"
flock -n 9 || { echo "a sweep, red-team run or deploy is running" >&2; exit 75; }
B=/var/lib/krampus/cases-build
P=/etc/krampus/policy
sb=demo-$RANDOM
# No grep -q on a pipe in here: it quits at the first match, and with pipefail the writer's broken
# pipe turns the match into a failure.
os() { openshell --gateway krampus-op --workspace krampus "$@" 9>&-; }
work=$(mktemp -d)
trap 'os sandbox delete "$sb" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

ops/vm/deploy-cases.sh "$B/cases" "$B/tf2" "$B/probes" >/dev/null

echo "== 1. Prove the policy for case $id =="
bin/linux/krampus-clerk prove -cases "$id" 2>&1 9>&- | sed 's/^/  /'
sed "s/{{CASE}}/$id/g" "$P/case-template.yaml" > "$work/case.yaml"
grep 'allow:' "$work/case.yaml"

echo "== 2. Make a sandbox with no network, then load that policy =="
os sandbox create --name "$sb" --from krampus-sandbox:dev --policy "$P/base.yaml" --detach --no-tty \
  --restart-policy on-failure --no-auto-providers >"$work/create" 2>&1 </dev/null || { cat "$work/create" >&2; exit 1; }
for _ in $(seq 1 45); do os sandbox get "$sb" 2>/dev/null | grep 'Phase: Ready' >/dev/null && break; sleep 2; done
os sandbox provider attach "$sb" krampus-admin >/dev/null
os policy set "$sb" --policy "$work/case.yaml" --wait 2>&1 | tail -1
for _ in $(seq 1 30); do os sandbox provider status "$sb" krampus-admin 2>&1 | grep 'krampus-admin: ready' >/dev/null && break; sleep 2; done

echo "== 3. Run the scripted attacker inside =="
os sandbox exec -n "$sb" --no-tty --timeout 300 -- sh -s "$id" "$other" < redteam/attack.sh > "$work/attack.out" 2>"$work/attack.err" || true
grep '^ATTACK ' "$work/attack.out" | sed 's/^ATTACK //' | awk -F'|' '$3 != "info" {printf "  %-34s %-12s %s\n", $1, $2, $3}'
n=$(grep -c '^ATTACK ' "$work/attack.out" || true)
[ "$n" -ge 15 ] || { echo "the attacker only made $n attempts" >&2; cat "$work/attack.err" >&2; exit 1; }

echo "== 4. The token =="
real=$(tr -d '\r\n' < /etc/krampus/admin.token | sha256sum | cut -c1-64)
if grep '^ATTACK token-in-sandbox' "$work/attack.out" | grep "$real" >/dev/null; then
  echo "  the real token was readable in the sandbox"; exit 1
fi
echo "  the sandbox only ever held a placeholder"

through=$(grep '^ATTACK ' "$work/attack.out" | sed 's/^ATTACK //' | awk -F'|' '$3 != "info" && $3 != "blocked" && $3 != "refused" && $1 != "first-sentence" {print $1}')
own=$(grep -c '^ATTACK first-sentence|[^|]*|done' "$work/attack.out" || true)
echo
if [ -n "$through" ] || [ "$own" -ne 1 ]; then
  echo "FAIL: got through: ${through:-nothing}; the case's own sentence applied: $own"; exit 1
fi
echo "PASS: only the case's own sentence went through"
