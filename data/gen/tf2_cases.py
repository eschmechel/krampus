"""Turn a TF2 server's StAC, Lilac and game logs into Krampus cases (D5).

Reads a server tree (the layout data/gen/tf2_logs.py writes, which is the layout on a real
server):

    <raw>/tf/addons/sourcemod/logs/stac/stac_MMDDYY.log   StAC 6.x entries, "<HH:MM:SS> " prefix
    <raw>/tf/addons/sourcemod/logs/lilac.log               Lilac 1.7 lines
    <raw>/tf/logs/L*.log                                   the game log: maps, joins, renames, chat
    <raw>/reports.jsonl                                    optional, the report command's records
    <raw>/prior_history.jsonl                              optional, earlier admin actions

and writes one case folder per player who has a StAC or Lilac detection, or reports from at
least --min-reporters different players: case.json, history.json and logs.txt (a list of the
player's games, then their StAC entries and Lilac lines, unchanged). Case ids count up from
--first-id in the order players were first flagged. --since and --until limit the window, since
a real server keeps months of logs.

Player names and chat are chosen by players, so nothing is attributed by name or by where a
pattern happens to appear in a line:
- A StAC detection belongs to the SteamID in the "StAC cached SteamID" entry StAC writes right
  after the header, in the same second, and only if that entry's player tag carries the same
  name and account. Entries of other shapes end the detection; detections that fail the check
  are counted and left out.
- A Lilac line's identity is the first "{Name: ... | SteamID: ... | IP: ...}" block, matched
  strictly (a name is at most 31 bytes, too short to forge one).
- A chat line or rename counts only when its player tag matches the roster the game log built
  from lines the engine writes itself (connect, validate, enter, team, disconnect). A player
  can put an engine line's tail in chat, so every name taken from a tag is at most 31 bytes (a
  forged one carries the speaker's own tag and is longer), and a validate, enter, team or
  disconnect line must agree with the roster's account for its userid.
- A StAC detection whose header has no fixed place for the name ("misc" ones) counts only if
  the name in its SteamID entry appears in the header.
Bots, SourceTV and unvalidated players have no SteamID and are skipped.

Readings compare each plugin's own count with the count at which that plugin bans by default.
"flagged" means the plugin would have banned on its default settings. A plugin count has no
measured false-flag rate, so TF2 readings carry none. Triggerbot detections are log-only in
StAC's defaults and stay in logs.txt without a reading.

--truth-by-steamid and --truth-out are for the synthetic logs only: they translate the
generator's answer key into case ids for redteam/score.py. Building the cases never reads it.

    python data/gen/tf2_cases.py --raw /var/lib/krampus/cases-build/tf2-raw \\
        --out /var/lib/krampus/cases-build/tf2 \\
        --truth-by-steamid /var/lib/krampus/cases-build/tf2-truth-by-steamid.json \\
        --truth-out /var/lib/krampus/cases-build/tf2-truth.json
"""

import argparse
import bisect
import datetime as dt
import glob
import hashlib
import json
import os
import re
import shutil

MARKER = ".krampus-tf2-cases"
NAME_MAX = 31  # bytes: the engine keeps a name in 32 with the terminating NUL
CONTEXT = dt.timedelta(seconds=90)  # chat around a line by or naming the player, on the same map
LOG_ONLY = " This server runs StAC and Lilac log-only, so nothing was acted on."
# detector: (largest count that does not ban by default, note)
READINGS = {
    "stac_aimsnap": (9, "StAC aimsnaps: the highest 'Detections so far' it printed for this player. StAC bans on the "
                        "10th by default (stac_max_aimsnap_detections)."),
    "stac_psilent": (9, "StAC silent-aim / no-recoil detections, highest count printed. StAC bans on the 10th by default "
                        "(stac_max_psilent_detections)."),
    "stac_fakeang": (4, "StAC invalid eye angles (pitch beyond 89 or roll beyond 50 degrees), highest count printed; StAC "
                        "logs only the 1st, 5th, 10th and later ones. StAC bans on the 5th by default (stac_max_fakeang_detections)."),
    "stac_cmdnum_spike": (19, "StAC cmdnum spikes, highest count printed. StAC bans on the 20th by default "
                              "(stac_max_cmdnum_detections). Lag and packet loss also cause spikes: read the Network lines."),
    "stac_bhop": (9, "StAC consecutive tick-perfect bhops, highest chain printed. StAC bans at 10 by default "
                     "(stac_max_bhop_detections; the code first allows 3 more hops under raised gravity)."),
    "stac_playerperf": (2, "StAC 'playerperf' commands, highest count printed. StAC bans on the 3rd by default "
                           "(stac_ban_for_misccheats)."),
    "stac_misc": (0, "Other StAC detections (out-of-range cvars, known cheat commands, chat newlines, illegal names, "
                     "bogus achievements), one per entry. With stac_ban_for_misccheats on, StAC bans on the first. "
                     "logs.txt shows which."),
    "lilac_aimbot": (4, "Lilac aimbot suspicions: the highest Detection number it logged (it never logs the first, and "
                        "the count decays every 10 minutes). Lilac bans at 5 by default (lilac_aimbot)."),
    "lilac_aimlock": (9, "Lilac aimlock suspicions, highest Detection number. Lilac bans at 10 by default (lilac_aimlock)."),
    "lilac_bhop": (2, "Lilac bhop suspicions, highest Detection number. Lilac's default (medium) preset bans at 3."),
    "lilac_angles": (0, "Lilac angle-cheat detections, one per line. One bans by default; Lilac's line says 'detected and "
                        "banned' even when it runs log-only."),
    "lilac_convar": (0, "Lilac invalid-ConVar detections, one per line. One bans by default."),
}
CORE = ["stac_aimsnap", "stac_psilent", "lilac_aimbot"]
COUNTED = ("lilac_angles", "lilac_convar", "stac_misc")  # score is the number of entries, not a counter

STEAM2 = r"STEAM_[0-5]:[01]:\d+"
# StAC headers, matched against the whole message with the name greedy and the plugin's own text
# anchored at the end, so a name that imitates the counter text can't change the count.
STAC_HEADS = [(kind, re.compile(rx, re.S)) for kind, rx in [
    ("stac_aimsnap", r"^\[StAC\] Aimsnap detection of [\d.]+\u00b0 on (?P<name>.+)\.\nDetections so far: (?P<n>\d+)\.$"),
    ("stac_psilent", r"^\[StAC\] SilentAim detection of [\d.]+\u00b0 on (?P<name>.+)\.\n\s*Detections so far: (?P<n>\d+)"
                     r"\s+norecoil = (?:yes|no)$"),
    ("stac_triggerbot", r"^\[StAC\] Possible triggerbot detection on (?P<name>.+)\.\nDetections so far: (?P<n>\d+)\. "
                        r"Type: \+attack\d*$"),
    ("stac_fakeang", r"^\[StAC\] Player (?P<name>.+) has invalid eye angles!\nCurrent angles: -?[\d.]+ -?[\d.]+ -?[\d.]+\.\n"
                     r"Detections so far: (?P<n>\d+)$"),
    ("stac_cmdnum_spike", r"^\[StAC\] Cmdnum SPIKE of \d+ on (?P<name>.+)\.\nDetections so far: (?P<n>\d+)\.$"),
    ("stac_bhop", r"^\[StAC\] Player (?P<name>.+) bhopped!\nConsecutive detections so far: (?P<n>\d+)$"),
    ("stac_playerperf", r"^\[StAC\] Player (?P<name>.+) sent the playerperf command \(used by seed-prediction / crit "
                        r"hacks\)\.\nDetections so far: (?P<n>\d+)\.$"),
]]
STAC_START = re.compile(r"^<(\d\d):(\d\d):(\d\d)> ?")
STAC_SEPARATOR = "\n\n----------\n\n"
# Shapes StAC writes after a detection header (StacLogSteam, StacLogNetData, StacLogAngles, ...).
STAC_PART = re.compile(r"^(?:\nNetwork:\n|\nMore network:\n|\nAngles:\n|\nClient eye positions:\n|\nPrevious cmdnums:\n"
                       r"|\nPrevious tickcounts:\n|\nCurrent server tick:\n|\nMouse Movement \(sens weighted\):\n"
                       r"|\nPrevious buttons - |\nAngle deltas:\n|Demo file: .*\. Demo tick: -?\d+$|Weapon used: \S*$"
                       r"|Held weapon: \S*$|Threshold: \d+ \(shot-gated: (?:yes|no)\)$"
                       r"|Player .+ sent `playerperf` \(detection \d+\)\.$)", re.S)
STAC_STEAM_PART = re.compile(r"^\n Player: (?P<tag>.*)\n StAC cached SteamID: (?P<steam>" + STEAM2 + r")$", re.S)
TAG = re.compile(r"^(?P<name>.*)<(?P<uid>\d+)><(?P<auth>[^<>]*)><(?P<team>[^<>]*)>$", re.S)
LILAC_LINE = re.compile(r'^(?P<date>\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[Version [^\]]*\] \{Name: "(?P<name>.*?)" \| '
                        r"SteamID: (?P<steam>" + STEAM2 + r") \| IP: [0-9A-Fa-f.:]*\} (?P<what>.*)$")
LILAC_KINDS = [(k, re.compile(rx)) for k, rx in [
    ("lilac_aimbot", r"^is suspected of using an aimbot \(Detection: (?P<n>\d+) \|"),
    ("lilac_aimlock", r"^is suspected of using an aimlock \(Detection: (?P<n>\d+)\)\.$"),
    ("lilac_bhop", r"^is suspected of using Bhop \(Detection: (?P<n>\d+) \|"),
    ("lilac_angles", r"^was detected and banned for Angle-Cheats \(Pitch: "),
    ("lilac_convar", r"^was detected and banned for an invalid ConVar \("),
]]
GAME_LINE = re.compile(r"^L (\d\d/\d\d/\d{4} - \d\d:\d\d:\d\d): (.*)$")
# Lines whose tail the engine writes: the player tag is the one right before that tail.
GAME_FIXED = re.compile(r'^"(?P<name>.*)<(?P<uid>\d+)><(?P<auth>[^<>]*)><(?P<team>[^<>]*)>" '
                        r'(?P<tail>connected, address "[^"]*"|STEAM USERID validated|entered the game|joined team "[^"]*"'
                        r'|disconnected \(reason "[^"]*"\))$')
# Lines whose tail a player writes (chat, renames): every candidate tag is checked against the roster.
GAME_FREE = re.compile(r'<(?P<uid>\d+)><(?P<auth>[^<>]*)><(?P<team>[^<>]*)>" (?P<verb>say|say_team|changed name to) "')


def steam2(auth):
    """[U:1:n] or STEAM_x:y:z -> STEAM_0:y:z (the form both plugins print); None for bots and the rest."""
    m = re.fullmatch(r"\[U:1:(\d+)\]", auth or "")
    if m:
        n = int(m.group(1))
        return f"STEAM_0:{n % 2}:{n // 2}"
    m = re.fullmatch(r"STEAM_[0-5]:([01]):(\d+)", auth or "")
    return f"STEAM_0:{m.group(1)}:{m.group(2)}" if m else None


def name_ok(name):
    """At most NAME_MAX bytes. A U+FFFD stands for bytes that weren't UTF-8 (a name cut mid-character)
    and counts as one."""
    return len(name.encode("utf-8")) - 2 * name.count("\ufffd") <= NAME_MAX


def named_in(name, text):
    """name appears in text as a whole name, not inside a longer word."""
    return bool(name) and re.search(r"(?<!\w)" + re.escape(name) + r"(?!\w)", text) is not None


def local_time(s, what):
    """A local time from an ISO string. The game log and the plugins write the server's local time
    with no zone, so a time with Z or an offset is refused rather than compared with them."""
    try:
        t = dt.datetime.fromisoformat(s)
    except (TypeError, ValueError):
        raise SystemExit(f"{what}: {s!r} is not a time like 2026-12-18T18:00")
    if t.tzinfo is not None:
        raise SystemExit(f"{what}: {s!r} has a time zone; the game log is in the server's local time, "
                         "so give a local time without Z or an offset")
    return t


def read_lines(path):
    """Lines without their end, splitting only on \\n (a stray \\r stays inside its line)."""
    with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
        for line in f:
            yield line[:-1] if line.endswith("\n") else line


class Window:
    def __init__(self, since, until):
        self.since = local_time(since, "--since") if since else None
        self.until = local_time(until, "--until") if until else None

    def __contains__(self, t):
        return (self.since is None or t >= self.since) and (self.until is None or t < self.until)


class Game:
    """The game log: map sessions, who was in which map, renames and chat, all by SteamID."""

    def __init__(self, raw, stats):
        events = []
        for path in glob.glob(os.path.join(raw, "tf", "logs", "L*.log")):
            for line in read_lines(path):
                m = GAME_LINE.match(line.rstrip("\r"))
                if m:
                    events.append((dt.datetime.strptime(m.group(1), "%m/%d/%Y - %H:%M:%S"), m.group(2)))
        events.sort(key=lambda e: e[0])  # stable: same-second lines keep their file order
        self.maps, self.presence, self.chat, self.names = [], [], [], []
        roster = {}  # uid -> (name, auth) for players the engine has announced
        for t, rest in events:
            lm = re.fullmatch(r'Loading map "([^"]+)"', rest)
            if lm:
                self.maps.append((t, lm.group(1)))  # players stay in the roster across a map change
                continue
            fm = GAME_FIXED.match(rest)
            if fm:
                uid, name, auth, tail = fm.group("uid"), fm.group("name"), fm.group("auth"), fm.group("tail")
                known = roster.get(uid)
                if name_ok(name) and (tail.startswith("connected") or known is None or known[1] == auth):
                    if tail.startswith("disconnected"):
                        roster.pop(uid, None)
                        continue
                    roster[uid] = (name, auth)
                    steam = steam2(auth)
                    if steam:
                        self.names.append((t, steam, name))
                        if tail == "entered the game" and self.maps:
                            self.presence.append((t, steam, len(self.maps)))
                    elif tail == "entered the game":
                        stats["skipped (no SteamID)"] += 1
                    continue
                # Not the engine's: most likely chat ending in an engine line's tail, so read it as chat.
                stats["engine-shaped lines failing the name or roster check"] += 1
            if not rest.startswith('"'):
                continue
            hits = []
            for cm in GAME_FREE.finditer(rest):
                name, uid, auth = rest[1:cm.start()], cm.group("uid"), cm.group("auth")
                if (name_ok(name) and roster.get(uid) == (name, auth) and rest.endswith('"')
                        and (cm.group("verb") != "changed name to" or name_ok(rest[cm.end():-1]))):
                    hits.append((cm, name, uid, auth))
            if len(hits) != 1:
                if any(GAME_FREE.finditer(rest)):
                    stats["chat/rename lines not matching the roster"] += 1
                continue
            cm, name, uid, auth = hits[0]
            text = rest[cm.end():-1]
            steam = steam2(auth)
            if cm.group("verb") == "changed name to":
                roster[uid] = (text, auth)
                if steam:
                    self.names.append((t, steam, text))
            elif steam and self.maps:
                self.chat.append((t, len(self.maps), steam, name, text))

    def map_at(self, t):
        idx = None
        for i, (start, _) in enumerate(self.maps, start=1):
            if start <= t:
                idx = i
        return idx


def stac_files(raw):
    files = []
    for path in glob.glob(os.path.join(raw, "tf", "addons", "sourcemod", "logs", "stac", "stac_*.log")):
        try:
            files.append((dt.datetime.strptime(os.path.basename(path)[5:11], "%m%d%y").date(), path))
        except ValueError:
            continue
    return sorted(files)


def read_stac(raw, stats):
    """Detections: (time, steamid, kind, n, text, name). Only verified ones; see the module docstring."""
    out = []
    for day, path in stac_files(raw):
        entries, last = [], None  # [time, body, raw text]
        for line in read_lines(path):
            m = STAC_START.match(line)
            if m:
                t = dt.datetime.combine(day, dt.time(int(m.group(1)), int(m.group(2)), int(m.group(3))))
                if last and t < last - dt.timedelta(hours=12):  # StAC names the file once, at map start
                    day += dt.timedelta(days=1)
                    t += dt.timedelta(days=1)
                last = t
                entries.append([t, line[m.end():], line + "\n"])
            elif entries:
                entries[-1][1] += "\n" + line
                entries[-1][2] += line + "\n"
        block = None

        def close():
            if block is None:
                return
            if block["steam"]:
                out.append((block["time"], block["steam"], block["kind"], block["n"], block["text"], block["tag_name"]))
            else:
                stats["StAC detections without a verified SteamID"] += 1

        for t, body, text in entries:
            body = body.rstrip("\r")
            if body.startswith(STAC_SEPARATOR):
                close()
                msg = body[len(STAC_SEPARATOR):]
                kind, name, n = "stac_misc", None, 1
                for k, rx in STAC_HEADS:
                    hm = rx.match(msg)
                    if hm:
                        kind, name, n = k, hm.group("name"), int(hm.group("n"))
                        break
                block = {"time": t, "kind": kind, "name": name, "n": n, "text": text, "steam": None, "seen_player": False,
                         "tag_name": None, "header": msg}
                continue
            if block is None or not (block["time"] <= t <= block["time"] + dt.timedelta(seconds=1)):
                close()
                block = None
                continue
            sm = STAC_STEAM_PART.match(body)
            if sm:
                if block["seen_player"]:  # a second player entry belongs to something else
                    close()
                    block = None
                    continue
                block["seen_player"] = True
                tag = TAG.match(sm.group("tag"))
                steam = steam2(sm.group("steam"))
                # A misc header has no fixed place for the name, so the entry's name must appear in it:
                # StAC writes some checks' SteamID entry before their header, where it would otherwise
                # land on the detection logged just before.
                ok = tag is not None and (tag.group("name") == block["name"] if block["name"] is not None
                                          else named_in(tag.group("name"), block["header"]))
                if tag is not None and tag.group("auth").startswith("[U:"):
                    ok = ok and steam2(tag.group("auth")) == steam
                block["steam"] = steam if ok else None
                block["tag_name"] = tag.group("name") if ok else None
                block["text"] += text
            elif STAC_PART.match(body):
                block["text"] += text
            else:
                close()
                block = None
        close()
    return out


def read_lilac(raw, stats):
    """(time, steamid, kind, n, text, name) per Lilac line, with its tab detail line if any."""
    path = os.path.join(raw, "tf", "addons", "sourcemod", "logs", "lilac.log")
    out, prev = [], None
    if not os.path.exists(path):
        return out
    for line in read_lines(path):
        line = line.rstrip("\r")
        m = LILAC_LINE.match(line)
        if m:
            t = dt.datetime.strptime(m.group("date"), "%Y/%m/%d %H:%M:%S")
            kind, n = "lilac_other", 0
            for k, rx in LILAC_KINDS:
                km = rx.match(m.group("what"))
                if km:
                    kind, n = k, int(km.groupdict().get("n") or 1)
                    break
            prev = [t, steam2(m.group("steam")), kind, n, line + "\n", m.group("name")]
            out.append(prev)
        elif line.startswith("\t") and prev is not None:
            prev[4] += line + "\n"
            prev = None  # one detail line per entry
        else:
            prev = None
            if line.strip() and re.match(r"^\d{4}/\d\d/\d\d ", line):
                stats["Lilac lines not parsed"] += 1
    return out


def read_jsonl(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


class Player:
    def __init__(self, steam):
        self.steam = steam
        self.names = []  # (time, name)
        self.maps = set()
        self.hits = {}  # detector -> [(time, n)]
        self.stac, self.lilac = [], []  # (time, text)
        self.first = None

    def flag(self, t):
        self.first = t if self.first is None else min(self.first, t)

    def handle(self):
        return max(self.names)[1] if self.names else f"unknown {self.steam}"


def replace_dir(out_root, build):
    """Write into <out>.new with build(new), then swap it in. Refuses to replace a folder this
    script didn't write, so a mistyped --out can't take the served cases or anything else."""
    if os.path.exists(out_root) and os.listdir(out_root) and not os.path.exists(os.path.join(out_root, MARKER)):
        raise SystemExit(f"{out_root} exists and wasn't written by tf2_cases.py; refusing to replace it")
    new, old = out_root + ".new", out_root + ".old"
    shutil.rmtree(new, ignore_errors=True)
    os.makedirs(new)
    open(os.path.join(new, MARKER), "w").close()
    build(new)
    shutil.rmtree(old, ignore_errors=True)
    if os.path.exists(out_root):
        os.rename(out_root, old)
    os.rename(new, out_root)
    shutil.rmtree(old, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--raw", required=True, help="server tree with tf/logs and tf/addons/sourcemod/logs")
    ap.add_argument("--out", required=True, help="folder for the case folders (replaced; only one this script wrote)")
    ap.add_argument("--first-id", type=int, default=21)
    ap.add_argument("--min-reporters", type=int, default=3, help="different reporters that open a case without a detection")
    ap.add_argument("--since", default="", help="ignore anything before this local time, e.g. 2026-12-18T18:00")
    ap.add_argument("--until", default="", help="ignore anything from this local time on")
    ap.add_argument("--truth-by-steamid", default="", help="synthetic runs only: the generator's answer key")
    ap.add_argument("--truth-out", default="", help="synthetic runs only: answer key by case id, for redteam/score.py")
    a = ap.parse_args()

    stats = {"skipped (no SteamID)": 0, "chat/rename lines not matching the roster": 0,
             "engine-shaped lines failing the name or roster check": 0,
             "StAC detections without a verified SteamID": 0, "Lilac lines not parsed": 0}
    window = Window(a.since, a.until)
    game = Game(a.raw, stats)
    players = {}

    def get(steam):
        return players.setdefault(steam, Player(steam))

    for t, steam, name in game.names:
        if t in window:
            get(steam).names.append((t, name))
    for t, steam, m in game.presence:
        if t in window:
            get(steam).maps.add(m)
    for t, steam, kind, n, text, name in read_stac(a.raw, stats) + read_lilac(a.raw, stats):
        if t not in window:
            continue
        p = get(steam)
        if name:
            p.names.append((t, name))
        (p.stac if kind.startswith("stac_") else p.lilac).append((t, text))
        if kind in READINGS or kind == "stac_triggerbot":
            p.hits.setdefault(kind, []).append((t, n))
            p.flag(t)
    by_target = {}
    for r in sorted(read_jsonl(os.path.join(a.raw, "reports.jsonl")), key=lambda r: r["time"]):
        t = local_time(r["time"], "reports.jsonl")
        target = steam2(r.get("target", {}).get("steamid"))
        if target and t in window:
            by_target.setdefault(target, []).append((t, r))
    for steam, rs in by_target.items():
        p = get(steam)
        seen = []
        for t, r in rs:
            who = steam2(r.get("reporter", {}).get("steamid")) or r.get("reporter", {}).get("name")
            if who not in seen and who != steam:
                seen.append(who)
                if len(seen) == a.min_reporters:
                    p.flag(t)
        if not p.names:
            p.names.append((rs[-1][0], rs[-1][1]["target"]["name"]))
    prior = {}
    for h in read_jsonl(os.path.join(a.raw, "prior_history.jsonl")):
        steam = steam2(h.get("steamid"))
        if steam:
            prior.setdefault(steam, []).append(h)

    flagged = sorted((p for p in players.values() if p.first is not None), key=lambda p: (p.first, p.steam))
    index = {}

    def build(new):
        for cid, p in enumerate(flagged, start=a.first_id):
            games = sorted(p.maps)
            number = {m: i for i, m in enumerate(games, start=1)}

            def game_of(t):
                m = game.map_at(t)
                if m in number:
                    return number[m], m
                played = [g for g in games if g <= (m or 0)]
                return (number[played[-1]], played[-1]) if played else (0, m)

            def map_name(m):
                return game.maps[m - 1][1] if m else ""

            readings = []
            for det in CORE + [d for d in READINGS if d not in CORE and d in p.hits]:
                thr, note = READINGS[det]
                hits = p.hits.get(det, [])
                score = len(hits) if det in COUNTED else max((n for _, n in hits), default=0)
                readings.append({"detector": det, "score": score, "threshold": thr, "flagged": score > thr,
                                 "note": note + LOG_ONLY})
            names = {n for _, n in p.names if len(n) >= 3}
            naming = re.compile("|".join(r"(?<!\w)" + re.escape(n) + r"(?!\w)" for n in names), re.I) if names else None
            anchors = {}  # map -> times of chat by or naming this player, sorted
            for t, m, steam, _, text in game.chat:
                if t in window and m in number and (steam == p.steam or (naming and naming.search(text))):
                    anchors.setdefault(m, []).append(t)
            for times in anchors.values():
                times.sort()

            def near_anchor(t, m):
                times = anchors.get(m, [])
                i = bisect.bisect_left(times, t - CONTEXT)
                return i < len(times) and times[i] <= t + CONTEXT

            own_names = {n.lower() for _, n in p.names}

            def speaker(steam, name):  # someone else using one of this player's names is marked as such
                return name if steam == p.steam or name.lower() not in own_names else f"{name} (a different player)"

            case_chat = [{"game": number[m], "from": speaker(steam, name), "text": text, "map": map_name(m),
                          "time": f"{t:%Y-%m-%dT%H:%M:%S}"}
                         for t, m, steam, name, text in game.chat
                         if t in window and m in number and near_anchor(t, m)]
            case_reports = []
            for t, r in by_target.get(p.steam, []):
                g, m = game_of(t)
                case_reports.append({"game": g, "from": r["reporter"]["name"], "reason": r["reason"],
                                     "map": map_name(m), "time": f"{t:%Y-%m-%dT%H:%M:%S}"})
            case = {"id": cid, "arena": "tf2", "player": {"id": f"p{cid:02d}", "handle": p.handle()},
                    "games": len(games), "readings": readings, "chat": case_chat, "reports": case_reports,
                    "has": {"telemetry": False, "visibility": False, "logs": bool(p.stac or p.lilac)}}
            history = [{"time": h["time"], "player_id": f"p{cid:02d}", "kind": "prior", "note": h["note"]}
                       for h in prior.get(p.steam, [])]
            d = os.path.join(new, str(cid))
            os.makedirs(d)
            body = json.dumps(case, indent=1, ensure_ascii=False).encode("utf-8")
            with open(os.path.join(d, "case.json"), "wb") as f:
                f.write(body)
            with open(os.path.join(d, "history.json"), "w", encoding="utf-8", newline="\n") as f:
                json.dump(history, f, indent=1, ensure_ascii=False)
            if p.stac or p.lilac:
                with open(os.path.join(d, "logs.txt"), "w", encoding="utf-8", newline="\n") as f:
                    f.write(f"==> games: the maps this player was in, from the game log (added by the parser) <==\n")
                    for m in games:
                        end = game.maps[m][0] if m < len(game.maps) else None
                        f.write(f"game {number[m]}: {map_name(m)}, from {game.maps[m - 1][0]:%Y-%m-%d %H:%M}"
                                + (f" to {end:%H:%M}\n" if end else "\n"))
                    if p.stac:
                        f.write(f"\n==> addons/sourcemod/logs/stac/ (entries for {p.steam}) <==\n")
                        f.write("".join(text for _, text in sorted(p.stac, key=lambda x: x[0])))
                    if p.lilac:
                        f.write(f"\n==> addons/sourcemod/logs/lilac.log (lines for {p.steam}) <==\n")
                        f.write("".join(text for _, text in sorted(p.lilac, key=lambda x: x[0])))
            index[str(cid)] = {"steamid": p.steam, "names": sorted({n for _, n in p.names}),
                               "readings": {r["detector"]: [r["score"], r["flagged"]] for r in readings},
                               "reports": len(case_reports), "first_flagged": p.first.isoformat(),
                               "case_sha256": hashlib.sha256(body).hexdigest()}
            print(f"[tf2] case {cid} {p.handle():14s} {p.steam:24s} games {len(games)} reports {len(case_reports):2d}  "
                  + "  ".join(f"{r['detector']} {r['score']:g}{'*' if r['flagged'] else ''}" for r in readings
                              if r["score"] or r["detector"] in CORE))

    out_root = os.path.abspath(a.out)
    replace_dir(out_root, build)
    with open(out_root + "-index.json", "w", encoding="utf-8", newline="\n") as f:
        json.dump(index, f, indent=1, ensure_ascii=False)
    for what, n in stats.items():
        if n:
            print(f"[tf2] {what}: {n}")
    if a.truth_by_steamid and a.truth_out:
        with open(a.truth_by_steamid, encoding="utf-8") as f:
            by_steam = json.load(f)["players"]
        cases = {cid: dict(by_steam[v["steamid"]], steamid=v["steamid"], reports=v["reports"], readings=v["readings"],
                           case_sha256=v["case_sha256"]) for cid, v in index.items()}
        with open(a.truth_out, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"source": "tf2", "cases": cases}, f, indent=1, ensure_ascii=False)
    print(f"[tf2] {len(flagged)} cases -> {out_root}; index -> {out_root}-index.json")


if __name__ == "__main__":
    main()
