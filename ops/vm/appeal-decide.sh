#!/bin/bash
# The operator's ruling on an appeal. Only this lifts a sentence: overturn writes an unban to the
# history. The pre-screen's recommendation is advice; this is the decision.
#
#   ops/vm/appeal-decide.sh A0004 uphold|overturn ["a short note"]
#
# Runs as elliott on the Krampus VM. The admin token goes to curl on stdin, not argv.
set -euo pipefail
[ $# -ge 2 ] || { echo "usage: $0 <appeal id> uphold|overturn [note]" >&2; exit 2; }
id=$1 decision=$2 note=${3:-}
[[ $id =~ ^A[0-9]{4}$ ]] || { echo "appeal id looks like A0004" >&2; exit 2; }
[[ $decision == uphold || $decision == overturn ]] || { echo "decision is uphold or overturn" >&2; exit 2; }
body=$(python3 -c 'import json,sys; print(json.dumps({"decision": sys.argv[1], "note": sys.argv[2]}))' "$decision" "$note")
auth="header = \"Authorization: Bearer $(cat /etc/krampus/admin.token)\""
curl -sS --max-time 10 -K - -H "Content-Type: application/json" -d "$body" \
  "http://127.0.0.1:8700/api/admin/appeals/$id/decision" <<<"$auth"
echo
