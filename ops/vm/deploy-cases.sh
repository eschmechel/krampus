#!/bin/bash
# Serve a fresh set of cases with a fresh game-server state, then check every route.
#
#   ops/vm/deploy-cases.sh /var/lib/krampus/cases-build/cases /var/lib/krampus/cases-build/tf2
#
# Merges the case folders given into /var/lib/krampus/cases, read-only. The server seeds each
# case's history only on a fresh state, and a sweep must not inherit another sweep's sanctions,
# so the old state is moved to /var/lib/krampus/server-<time>. Nothing is touched until every
# source checks out; if the server then fails to start or a route check fails, the old cases
# and state come back. Don't run it during a sweep. Runs as elliott on the Krampus VM.
set -euo pipefail
root=/var/lib/krampus
live=$root/cases
state=$root/server
stamp=$(date +%Y%m%d-%H%M%S)
url=http://127.0.0.1:8700
[ $# -gt 0 ] || { echo "usage: $0 <case folder>..." >&2; exit 2; }

tmp=$(mktemp -d "$root/cases.new.XXXX")
old_cases="" old_state="" swapped=0
cleanup() {
  status=$?
  if [ "$status" -ne 0 ] && [ "$swapped" -eq 1 ]; then
    echo "rolling back to the previous cases and state" >&2
    systemctl --user stop krampus-server || true
    chmod -R u+w "$live" 2>/dev/null || true
    rm -rf "$live" "$state"
    [ -n "$old_cases" ] && mv "$old_cases" "$live"
    [ -n "$old_state" ] && mv "$old_state" "$state"
    systemctl --user start krampus-server || true
  elif [ "$status" -eq 0 ] && [ -n "$old_cases" ]; then
    chmod -R u+w "$old_cases" && rm -rf "$old_cases"
  fi
  [ -d "$tmp" ] && { chmod -R u+w "$tmp" 2>/dev/null || true; rm -rf "$tmp"; }
  exit "$status"
}
trap cleanup EXIT

# 1. Check every source before touching anything.
for src in "$@"; do
  [ -d "$src" ] || { echo "$src is not a folder" >&2; exit 1; }
  n=0
  for d in "$src"/*/; do
    id=$(basename "$d")
    [[ $id =~ ^[1-9][0-9]*$ ]] || continue
    if [ -e "$tmp/$id" ]; then echo "case $id appears in more than one folder" >&2; exit 1; fi
    python3 - "$d/case.json" "$id" <<'PY' || { echo "case $id in $src: bad case.json" >&2; exit 1; }
import json, sys
try:
    c = json.load(open(sys.argv[1], encoding="utf-8"))
    assert c["id"] == int(sys.argv[2]), "id does not match the folder"
    assert c["arena"] in ("gridworld", "tf2") and c["readings"], "missing arena or readings"
except Exception as e:
    sys.exit(f"{sys.argv[1]}: {type(e).__name__}: {e}")
PY
    cp -a "$d" "$tmp/$id"
    n=$((n + 1))
  done
  [ "$n" -gt 0 ] || { echo "$src holds no cases" >&2; exit 1; }
done
chmod -R a-w "$tmp"/*
chmod 0755 "$tmp"

# 2. Swap, keeping the old cases and state until the checks pass.
systemctl --user stop krampus-server
swapped=1
if [ -d "$live" ]; then old_cases=$live-old-$stamp; chmod u+w "$live"; mv "$live" "$old_cases"; fi
if [ -d "$state" ]; then old_state=$state-$stamp; mv "$state" "$old_state"; fi
mv "$tmp" "$live"
install -d -m 0750 "$state"
systemctl --user start krampus-server
up=0
for _ in $(seq 1 20); do
  if curl -fs --max-time 2 -o /dev/null "$url/healthz"; then up=1; break; fi
  sleep 0.5
done
if [ "$up" -ne 1 ]; then
  echo "krampus-server did not come up:" >&2
  journalctl --user -u krampus-server -n 10 --no-pager -o cat >&2
  exit 1
fi

# 3. Every route answers as the files say it should. The token goes to curl on stdin, not argv.
auth="header = \"Authorization: Bearer $(cat /etc/krampus/admin.token)\""
bad=0 n=0
for d in "$live"/*/; do
  id=$(basename "$d")
  for view in summary history telemetry visibility logs; do
    want=200
    case $view in
      telemetry) [ -e "$d/telemetry.json" ] || want=404 ;;
      visibility) [ -e "$d/visibility.json" ] || want=404 ;;
      logs) [ -e "$d/logs.txt" ] || want=404 ;;
    esac
    got=$(curl -s --max-time 5 -o /dev/null -w '%{http_code}' -K - "$url/api/cases/$id/$view" <<<"$auth" || true)
    n=$((n + 1))
    if [ "$got" != "$want" ]; then echo "case $id $view: got $got, want $want" >&2; bad=$((bad + 1)); fi
  done
done
echo "$(ls "$live" | wc -l) cases served; $n route checks, $bad unexpected"
[ "$bad" -eq 0 ]
[ -n "$old_state" ] && echo "previous server state kept in $old_state"
exit 0
