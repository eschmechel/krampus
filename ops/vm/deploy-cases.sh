#!/bin/bash
# Serve a fresh set of cases with a fresh game-server state, then check every route.
#
#   ops/vm/deploy-cases.sh /var/lib/krampus/cases-build/cases /var/lib/krampus/cases-build/tf2
#
# Merges the case folders given into /var/lib/krampus/cases, read-only. The server seeds each
# case's history only on a fresh state, and a sweep must not inherit another sweep's sanctions,
# so the old state is moved to /var/lib/krampus/server-<time>. Nothing is touched until every
# source checks out; if the server then fails to start or a route check fails, the old cases
# and state come back. It takes the sweep lock, so it won't run during a sweep. Runs as the
# operator on the Krampus VM.
set -euo pipefail
root=/var/lib/krampus
live=$root/cases
state=$root/server
lock=$root/.sweep.lock
stamp=$(date +%Y%m%d-%H%M%S)
url=http://127.0.0.1:8700
[ $# -gt 0 ] || { echo "usage: $0 <case folder>..." >&2; exit 2; }

# One run at a time: sweeps, red-team runs and this script share the lock. A runner that holds
# it passes it down on fd 9, and flock on that same open file succeeds, where a second open of
# the file would find it taken. Run by hand, fd 9 is not the lock, so it is taken here.
if ! { [ -e /proc/self/fd/9 ] && [ /proc/self/fd/9 -ef "$lock" ]; }; then
  # Created 0600, so no other user (claw) can open it and hold it.
  umask_was=$(umask); umask 077; exec 9>>"$lock"; umask "$umask_was"
fi
flock -n 9 || { echo "a sweep, red-team run or deploy is running (it holds $lock)" >&2; exit 75; }

# Waits up to 10 s for the server's health check.
wait_up() {
  for _ in $(seq 1 20); do
    curl -fs --max-time 2 -o /dev/null "$url/healthz" && return 0
    sleep 0.5
  done
  return 1
}

tmp=$(mktemp -d "$root/cases.new.XXXX")
# Each step of the swap is recorded only once it has happened, so a rollback undoes exactly
# those and never touches cases or state it did not move.
stopped=0 old_cases="" old_state="" new_cases=0 new_state=0
cleanup() {
  status=$?
  # One failing command must not end the rollback halfway, and neither must a second signal.
  set +e
  trap '' INT TERM HUP
  if [ "$status" -ne 0 ] && [ "$stopped" -eq 1 ]; then
    echo "rolling back to the previous cases and state" >&2
    systemctl --user stop krampus-server
    # Whatever is at $state now is this run's: the old state was moved aside or never existed.
    # Keep it for a look instead of deleting it.
    if { [ -n "$old_state" ] || [ "$new_state" -eq 1 ]; } && [ -e "$state" ]; then
      mv "$state" "$state-failed-$stamp" && echo "the failed state is in $state-failed-$stamp" >&2
    fi
    [ -z "$old_state" ] || mv "$old_state" "$state"
    if [ "$new_cases" -eq 1 ] || { [ -n "$old_cases" ] && [ -e "$live" ]; }; then
      chmod -R u+w "$live" 2>/dev/null
      rm -rf "$live"
    fi
    [ -z "$old_cases" ] || mv "$old_cases" "$live"
    # A server that kept failing to start may have hit its start limit.
    systemctl --user reset-failed krampus-server 2>/dev/null
    systemctl --user start krampus-server
    if wait_up; then
      echo "krampus-server is back on the previous cases and state" >&2
    else
      echo "!!! ERROR: krampus-server is DOWN after the rollback; see journalctl --user -u krampus-server !!!" >&2
    fi
  elif [ "$status" -eq 0 ] && [ -n "$old_cases" ]; then
    chmod -R u+w "$old_cases" && rm -rf "$old_cases"
  fi
  [ -d "$tmp" ] && { chmod -R u+w "$tmp" 2>/dev/null; rm -rf "$tmp"; }
  exit "$status"
}
trap cleanup EXIT
# A signal ends the script through the EXIT trap with a failure status, so it rolls back.
trap 'exit 130' INT TERM HUP

# 1. Check every source before touching anything.
for src in "$@"; do
  [ -d "$src" ] || { echo "$src is not a folder" >&2; exit 1; }
  n=0
  for d in "$src"/*/; do
    d=${d%/}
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
    # The server serves a case's files as they are, so a symlink would serve whatever it points
    # at, the admin token included. Plain files and folders only, checked on the copy that is
    # served.
    [ ! -L "$d" ] || { echo "case $id in $src is a symlink" >&2; exit 1; }
    cp -a "$d" "$tmp/$id"
    odd=$(find "$tmp/$id" ! -type f ! -type d -print -quit)
    [ -z "$odd" ] || { echo "case $id in $src holds something that is not a file or folder: ${odd#"$tmp/"}" >&2; exit 1; }
    n=$((n + 1))
  done
  [ "$n" -gt 0 ] || { echo "$src holds no cases" >&2; exit 1; }
done
chmod -R a-w "$tmp"/*
chmod 0755 "$tmp"

# 2. Swap, keeping the old cases and state until the checks pass. A signal waits until the swap
# is done, so it can't land between a move and its record.
caught=0
trap 'caught=1' INT TERM HUP
# Recorded before the stop: the rollback's restart does no harm if the stop never happened.
stopped=1
systemctl --user stop krampus-server
if [ -d "$live" ]; then chmod u+w "$live"; mv "$live" "$live-old-$stamp"; old_cases=$live-old-$stamp; fi
if [ -d "$state" ]; then mv "$state" "$state-$stamp"; old_state=$state-$stamp; fi
mv "$tmp" "$live"
new_cases=1
install -d -m 0750 "$state"
new_state=1
trap 'exit 130' INT TERM HUP
[ "$caught" -eq 0 ] || exit 130
systemctl --user start krampus-server
if ! wait_up; then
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
