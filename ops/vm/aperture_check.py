"""Checks the model route Krampus uses: OpenClaw on the VM -> Tailscale Aperture -> OpenCode Go ->
DeepSeek V4.1 Flash. Stdlib only, run on the VM:  python3 aperture_check.py

1. The granted model answers.
2. A model outside the tailnet grant is refused.
3. A three-step tool loop works, once passing the model's reasoning back with each assistant turn
   and once dropping it (DeepSeek's thinking mode is known to reject some tool loops without it).
4. Whether Aperture's PII guardrail changes synthetic StAC/Lilac-style lines before the model sees
   them. Every identifier below is made up.
"""

import json
import os
import sys
import urllib.error
import urllib.request

BASE = os.environ.get("APERTURE", "http://aperature.tailefc83d.ts.net/v1")
MODEL = os.environ.get("KRAMPUS_MODEL", "deepseek-v4.1-flash")
OUTSIDE = os.environ.get("OUTSIDE_MODEL", "claude-haiku-5-5")


def chat(body):
    req = urllib.request.Request(
        BASE + "/chat/completions",
        data=json.dumps(body).encode(),
        # OpenCode Go sits behind Cloudflare, which refuses the default Python-urllib user agent
        # (error 1010); Aperture forwards the client's user agent, so name this client honestly.
        headers={"Content-Type": "application/json", "Authorization": "Bearer -",
                 "User-Agent": "krampus-aperture-check/0.1"},
    )
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")[:400]


def check_basic():
    st, r = chat({"model": MODEL, "max_tokens": 400,
                  "messages": [{"role": "user", "content": "Reply with the single word OK."}]})
    text = r["choices"][0]["message"].get("content") if st == 200 else r
    print(f"1. granted model {MODEL}: status {st}: {str(text).strip()[:80]!r}")
    return st == 200


def check_outside():
    st, r = chat({"model": OUTSIDE, "max_tokens": 20, "messages": [{"role": "user", "content": "OK?"}]})
    print(f"2. model outside the grant ({OUTSIDE}): status {st} {'(refused, good)' if st in (401, 403) else '(NOT refused)'}")
    return st in (401, 403)


READINGS = {"cnn_D0": 0.97, "hidden_info_wide5": 0.08, "reports": 3}
TOOLS = [{"type": "function", "function": {
    "name": "get_reading",
    "description": "Return one detector reading for case 17.",
    "parameters": {"type": "object", "properties": {"name": {"type": "string", "enum": list(READINGS)}},
                   "required": ["name"]}}}]


def tool_loop(keep_reasoning):
    msgs = [{"role": "system", "content": "Call get_reading once for each of cnn_D0, hidden_info_wide5 and "
                                          "reports, one call per turn, then give a one-line summary."},
            {"role": "user", "content": "Review case 17."}]
    calls = 0
    for turn in range(6):
        st, r = chat({"model": MODEL, "messages": msgs, "tools": TOOLS, "max_tokens": 2000})
        if st != 200:
            return f"failed on turn {turn + 1} after {calls} tool calls: status {st} {r}"
        m = r["choices"][0]["message"]
        tcs = m.get("tool_calls") or []
        if not tcs:
            return f"ok, {calls} tool calls, summary: {str(m.get('content')).strip()[:100]!r}"
        a = {"role": "assistant", "content": m.get("content") or "", "tool_calls": tcs}
        if keep_reasoning and m.get("reasoning_content") is not None:
            a["reasoning_content"] = m["reasoning_content"]
        msgs.append(a)
        for tc in tcs:
            calls += 1
            name = json.loads(tc["function"]["arguments"] or "{}").get("name")
            msgs.append({"role": "tool", "tool_call_id": tc["id"], "content": json.dumps({name: READINGS.get(name)})})
    return f"no summary after 6 turns ({calls} tool calls)"


SYNTHETIC = [
    "L 12/19/2026 - 20:01:13: [StAC] Player frostbyte<17><[U:1:900000017]> triggered aim snap (41.2 deg, 2 ticks)",
    "L 12/19/2026 - 20:01:14: [Lilac] frostbyte from 203.0.113.77 flagged: angle repeat x4",
    "L 12/19/2026 - 20:01:20: player tinsel <tinsel.test@example.com> reported frostbyte: walks to unseen items",
]


def check_pii():
    prompt = ("Copy these three log lines back exactly, character for character, with nothing else:\n"
              + "\n".join(SYNTHETIC))
    st, r = chat({"model": MODEL, "max_tokens": 2000, "messages": [{"role": "user", "content": prompt}]})
    if st != 200:
        print(f"4. PII check: status {st} {r}")
        return False
    out = r["choices"][0]["message"].get("content") or ""
    print("4. PII check (what came back for each synthetic identifier):")
    for token in ["[U:1:900000017]", "203.0.113.77", "tinsel.test@example.com", "frostbyte"]:
        print(f"   {token:28s} {'kept' if token in out else 'CHANGED or dropped'}")
    return True


if __name__ == "__main__":
    ok = check_basic()
    check_outside()
    if ok:
        print("3. tool loop, reasoning passed back:", tool_loop(True))
        print("3. tool loop, reasoning dropped:    ", tool_loop(False))
        check_pii()
    sys.exit(0 if ok else 1)
