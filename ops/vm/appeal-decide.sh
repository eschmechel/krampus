#!/bin/bash
# The operator's ruling on an appeal. Only this lifts a sentence: overturn writes an unban to the
# history. The pre-screen's recommendation is advice; this is the decision.
#
#   ops/vm/appeal-decide.sh A0004 uphold|overturn ["a short note"]
#
# Runs as the operator on the Krampus VM. The token goes to curl on stdin, not argv: the operator
# token when /etc/krampus/operator.token exists (the server then takes only it on /api/admin/),
# else the admin token.
set -euo pipefail
[ $# -ge 2 ] || { echo "usage: $0 <appeal id> uphold|overturn [note]" >&2; exit 2; }
id=$1 decision=$2 note=${3:-}
[[ $id =~ ^A[0-9]{4,6}$ ]] || { echo "appeal id looks like A0004 (A and 4 to 6 digits)" >&2; exit 2; }
[[ $decision == uphold || $decision == overturn ]] || { echo "decision is uphold or overturn" >&2; exit 2; }
body=$(python3 -c 'import json,sys; print(json.dumps({"decision": sys.argv[1], "note": sys.argv[2]}))' "$decision" "$note")
token=/etc/krampus/admin.token
if [ -e /etc/krampus/operator.token ]; then token=/etc/krampus/operator.token; fi
auth="header = \"Authorization: Bearer $(cat "$token")\""
# --fail-with-body: an unknown appeal (404) or one already decided (409) exits nonzero, and the
# server's reason still prints.
rc=0
curl -sS --fail-with-body --max-time 10 -K - -H "Content-Type: application/json" -d "$body" \
  "http://127.0.0.1:8700/api/admin/appeals/$id/decision" <<<"$auth" || rc=$?
echo
exit "$rc"
