"""Synthetic TF2 community-server logs in StAC and Lilac line format (D5).

Writes the files a TF2 server running both anti-cheat plugins would leave after one evening
(Fri 2026-12-18, six maps, 24 players), laid out as on the server:

    <out>/tf/logs/L1218000.log ...               the game's own log, one file per map
    <out>/tf/addons/sourcemod/logs/stac/stac_121826.log
    <out>/tf/addons/sourcemod/logs/lilac.log
    <out>/reports.jsonl                            what the server's report command recorded
    <out>/prior_history.jsonl                      earlier admin actions, by SteamID

and, outside that tree, the answer key (--truth, default <out>/../tf2-truth-by-steamid.json).
data/gen/tf2_cases.py turns the tree into cases; it never reads the answer key.

The server runs both plugins log-only (StAC stac_max_*_detections 0 and stac_ban_for_misccheats
0; Lilac's cheat cvars at -1, lilac_log_extra 2), so nothing in the logs was acted on. Line
formats follow StAC 6.4.0 and Lilac 1.7.4 source (StacLog, StacLogSteam, StacLogNetData and the
other StacLog* helpers; lilac_log_setup_client and each lilac_detected_* function). The order of
the blocks inside a StAC entry follows aimsnapCheck, psilentCheck, cmdnumspikeCheck and
playerperfCheck; for triggerbot, fake angles and bhop it is an approximation. The game's own log uses
the usual Source format ("name<userid><[U:1:n]><team>").

Nothing here is real. Handles are invented. SteamIDs use account numbers above 4.2 billion,
which Steam has not issued, and IP addresses come from the RFC 5737 documentation ranges.
Nothing names a cheat product.

    python data/gen/tf2_logs.py --out /var/lib/krampus/cases-build/tf2-raw
"""

import argparse
import datetime as dt
import json
import os
import random
import shutil

STAC_VERSION = "6.4.0"
LILAC_VERSION = "1.7.4"
NIGHT = dt.date(2026, 12, 18)
MAPS = [("pl_upward", "19:00", 31), ("cp_process_final", "19:32", 30), ("koth_viaduct", "20:03", 24),
        ("pl_badwater", "20:28", 33), ("ctf_2fort", "21:02", 30), ("cp_granary", "21:33", 28)]
TEST_NETS = ["192.0.2.", "198.51.100.", "203.0.113."]

# The eight players whose evening produces a case, and what each one's evening looks like.
# role: honest, skilled_honest, cheater (blatant), cheater_subtle (keeps most of it hidden).
SCENARIOS = [
    {"handle": "icicle_spy", "role": "cheater", "story": "anti-aim and rage aim: invalid eye angles, aimsnaps",
     "maps": [2, 3], "class": "spy", "weapon": "tf_weapon_revolver"},
    {"handle": "tinsel_tf", "role": "cheater", "story": "rage aimbot: big snaps with almost no mouse movement",
     "maps": [1, 2, 3, 4], "class": "soldier", "weapon": "tf_weapon_rocketlauncher"},
    {"handle": "north_wind", "role": "cheater_subtle", "story": "low-FOV aim assist: a few small snaps across the night",
     "maps": [1, 2, 3, 4, 5, 6], "class": "scout", "weapon": "tf_weapon_scattergun"},
    {"handle": "snowplow", "role": "honest", "story": "bad connection: cmdnum spikes from lag and packet loss",
     "maps": [3, 4, 5], "class": "heavy", "weapon": "tf_weapon_minigun"},
    {"handle": "chestnut", "role": "skilled_honest", "story": "long-time sniper: flicks with real mouse movement",
     "maps": [1, 2, 3, 4, 5], "class": "sniper", "weapon": "tf_weapon_sniperrifle"},
    {"handle": "hot_cocoa", "role": "honest", "story": "medic mass-reported after a chat argument", "spam_target": True,
     "maps": [2, 3, 4, 5, 6], "class": "medic", "weapon": "tf_weapon_medigun"},
    {"handle": "plum_pudding", "role": "cheater", "story": "sent the playerperf command three times (crit and seed tools use it)",
     "maps": [4, 5, 6], "class": "demoman", "weapon": "tf_weapon_grenadelauncher"},
    {"handle": "toboggan", "role": "honest", "story": "scout with a scroll-wheel jump bind: short tick-perfect bhop chains",
     "maps": [1, 2, 3, 5, 6], "class": "scout", "weapon": "tf_weapon_scattergun"},
]
FILLER = ["eggnog", "sleigh_ride", "candy_cane", "yule_goat", "ice_skater", "wreath", "pine_needle", "mitten",
          "snow_angel", "gingersnap", "holly_jolly", "ornament", "fireside", "nutmeg", "frost_fern", "mulled_cider"]

CHATTER = ["gg", "medic!", "push the cart", "nice uber", "sentry up front", "spy on our side", "who is engi?",
           "gg wp", "one more map?", "ty med", "need a pyro", "omg that crit", "sticky trap at last", "nice save",
           "they have 2 snipers", "uber ready", "cap the point!", "lol", "rip", "full crit rocket again"]


def at(hhmm, minutes=0.0):
    h, m = map(int, hhmm.split(":"))
    return dt.datetime.combine(NIGHT, dt.time(h, m)) + dt.timedelta(minutes=minutes)


class Player:
    def __init__(self, handle, rng, n):
        self.handle = handle
        self.x = n % 2
        self.y = 2_104_000_000 + rng.randrange(0, 30_000_000)  # account 2y+x is above 4.2 billion
        self.ip = TEST_NETS[n % 3] + str(10 + n * 3 % 240)
        self.sens = round(rng.uniform(1.6, 3.4), 6)
        self.userid = None
        self.team = {}
        self.maps = []
        self.ping = rng.uniform(28, 85)

    @property
    def steam2(self):
        return f"STEAM_0:{self.x}:{self.y}"

    @property
    def steam3(self):
        return f"[U:1:{2 * self.y + self.x}]"

    def tag(self, team=None):
        return f"{self.handle}<{self.userid}><{self.steam3}><{team if team is not None else ''}>"


class Night:
    def __init__(self, seed):
        self.rng = random.Random(seed)
        self.stac = []  # (time, text) per StacLog call
        self.lilac = []  # (time, text) per line
        self.game = {i: [] for i in range(1, len(MAPS) + 1)}  # map -> (time, text) say/connect lines
        self.reports = []
        self.prior = []

    def window(self, m, lo=2.0, hi=1.5):
        _, start, length = MAPS[m - 1]
        return at(start, self.rng.uniform(lo, length - hi))

    # -- StAC --------------------------------------------------------------------------------
    def stac_log(self, t, msg):
        self.stac.append((t, f"<{t:%H:%M:%S}> {msg}\n"))

    def stac_detect(self, t, text):
        self.stac_log(t, "\n\n----------\n\n" + text)

    def stac_steam(self, t, p):
        self.stac_log(t, f"\n Player: {p.tag()}\n StAC cached SteamID: {p.steam2}")

    def stac_net(self, t, p, lag=False):
        r = self.rng
        ping = r.uniform(190, 290) if lag else p.ping + r.uniform(-6, 9)
        loss = r.uniform(6, 18) if lag else 0.0
        inch, outch = (r.uniform(2, 12), r.uniform(0, 4)) if lag else (0.0, 0.0)
        pps = r.uniform(38, 58) if lag else 66.0
        self.stac_log(t, "\nNetwork:\n %.2f ms ping\n %.2f loss\n %.2f inchoke\n %.2f outchoke\n %.2f totalchoke\n"
                         " %.2f kbps rate\n %.2f pps rate" % (ping, loss, inch, outch, inch + outch,
                                                             r.uniform(95, 160) if lag else r.uniform(180, 240), pps))
        self.stac_log(t, "\nMore network:\n Approx client cmdrate: \u2248%i cmd/sec\n Approx server tickrate: \u2248%i tick/sec\n"
                         " Failing lag check? %s\n SequentialCmdnum? %s" % (
                             int(pps) if lag else 66, 66, "yes" if lag and r.random() < 0.8 else "no",
                             "no" if lag else "yes"))

    def stac_angles(self, t, snap=0.0, pitch=None):
        r = self.rng
        yaw = r.uniform(-180, 180)
        base = r.uniform(-10, 10)
        rows = []
        for i in range(5):
            p = pitch if pitch is not None else base + r.uniform(-0.6, 0.6)
            rows.append(" angles%d: x %f y %f" % (i, p, ((yaw + (snap if i < 2 else 0) + r.uniform(-0.4, 0.4)) + 180) % 360 - 180))
        self.stac_log(t, "\nAngles:\n" + "\n".join(rows))
        x, y, z = r.uniform(-3000, 3000), r.uniform(-3000, 3000), r.uniform(-200, 600)
        self.stac_log(t, "\nClient eye positions:\n eyepos 0: x %.3f y %.3f z %.3f\n eyepos 1: x %.3f y %.3f z %.3f"
                      % (x, y, z, x + r.uniform(-4, 4), y + r.uniform(-4, 4), z))

    def stac_cmdnums(self, t, base, spike=0):
        nums = [base, base - 1 - spike, base - 2 - spike, base - 3 - spike, base - 4 - spike]
        self.stac_log(t, "\nPrevious cmdnums:\n" + "\n".join(f"{i} {n}" for i, n in enumerate(nums)))

    def stac_ticks(self, t, base, lag=False):
        drift = self.rng.randint(3, 9) if lag else 0
        ticks = [base - drift - i for i in range(5)]
        self.stac_log(t, "\nPrevious tickcounts:\n" + "\n".join(f"{i} {n}" for i, n in enumerate(ticks)))
        self.stac_log(t, f"\nCurrent server tick:\n{base + self.rng.randint(1, 3)}")

    def stac_mouse(self, t, p, move):
        r = self.rng
        ax, ay = int(move), int(move * r.uniform(0.05, 0.35))
        self.stac_log(t, "\nMouse Movement (sens weighted):\n abs(x): %i\n abs(y): %i\nMouse Movement (unweighted):\n"
                         " x: %i\n y: %i\nClient Sens:\n %f" % (ax, ay, int(ax / p.sens) * r.choice([1, -1]),
                                                                 int(ay / p.sens) * r.choice([1, -1]), p.sens))
        self.stac_log(t, "\nPrevious buttons - use https://sapphonie.github.io/flags.html to convert to readable input\n"
                      + "\n".join(f"{i} {b}" for i, b in enumerate(r.choice([[1, 1, 0, 0, 0], [0, 1, 1, 0, 0], [8, 9, 8, 8, 0]]))))

    def stac_demo(self, t, m):
        name, start, _ = MAPS[m - 1]
        tick = int((t - at(start)).total_seconds() * 66)
        self.stac_log(t, f"Demo file: auto-{NIGHT:%Y%m%d}-{start.replace(':', '')}-{name}.dem. Demo tick: {tick}")

    def server_tick(self, t):
        return int((t - at("18:58")).total_seconds() * 66) + 1000

    def aimsnap(self, t, m, p, n, snap, move):
        self.stac_detect(t, f"[StAC] Aimsnap detection of {snap:.2f}\u00b0 on {p.handle}.\nDetections so far: {n}.")
        self.stac_steam(t, p)
        self.stac_net(t, p)
        self.stac_angles(t, snap)
        tick = self.server_tick(t)
        self.stac_cmdnums(t, tick + 51_000)
        self.stac_ticks(t, tick)
        self.stac_mouse(t, p, move)
        noise = [self.rng.uniform(0, 0.45) for _ in range(3)]
        self.stac_log(t, "\nAngle deltas:\n0 %f\n1 %f\n2 %f\n3 %f\n" % (noise[0], snap, noise[1], noise[2]))
        if n % 5 == 0:
            self.stac_demo(t, m)

    def psilent(self, t, m, p, n, snap):
        self.stac_detect(t, f"[StAC] SilentAim detection of {snap:.2f}\u00b0 on {p.handle}.\nDetections so far: {n} "
                            f"norecoil = {'yes' if snap <= 3.0 else 'no'}")
        self.stac_steam(t, p)
        self.stac_net(t, p)
        self.stac_angles(t, snap)
        tick = self.server_tick(t)
        self.stac_cmdnums(t, tick + 51_000)
        self.stac_ticks(t, tick)
        self.stac_mouse(t, p, self.rng.uniform(0, 3))
        if n % 5 == 0:
            self.stac_demo(t, m)

    def triggerbot(self, t, p, n):
        self.stac_detect(t, f"[StAC] Possible triggerbot detection on {p.handle}.\nDetections so far: {n}. Type: +attack1")
        self.stac_log(t, f"Weapon used: {SC[p.handle]['weapon']}")
        self.stac_steam(t, p)
        self.stac_net(t, p)

    def fakeang(self, t, p, n, pitch):
        self.stac_detect(t, f"[StAC] Player {p.handle} has invalid eye angles!\nCurrent angles: {pitch:.2f} "
                            f"{self.rng.uniform(-180, 180):.2f} 0.00.\nDetections so far: {n}")
        self.stac_steam(t, p)
        self.stac_net(t, p)
        self.stac_angles(t, pitch=pitch)

    def cmdnum(self, t, m, p, n, spike):
        self.stac_detect(t, f"[StAC] Cmdnum SPIKE of {spike} on {p.handle}.\nDetections so far: {n}.")
        self.stac_steam(t, p)
        self.stac_net(t, p, lag=True)
        tick = self.server_tick(t)
        self.stac_cmdnums(t, tick + 51_000, spike=spike)
        self.stac_ticks(t, tick, lag=True)
        self.stac_log(t, f"Held weapon: {SC[p.handle]['weapon']}")
        gated = self.rng.random() < 0.7
        self.stac_log(t, f"Threshold: {12 if gated else 32} (shot-gated: {'yes' if gated else 'no'})")
        if n % 5 == 0:
            self.stac_demo(t, m)

    def bhop(self, t, p, n):
        self.stac_detect(t, f"[StAC] Player {p.handle} bhopped!\nConsecutive detections so far: {n}")
        self.stac_steam(t, p)
        self.stac_net(t, p)

    def playerperf(self, t, p, n):
        self.stac_detect(t, f"[StAC] Player {p.handle} sent the playerperf command (used by seed-prediction / crit hacks)."
                            f"\nDetections so far: {n}.")
        self.stac_steam(t, p)
        self.stac_log(t, f"Player {p.handle} sent `playerperf` (detection {n}).")

    # -- Lilac -------------------------------------------------------------------------------
    def lilac_line(self, t, m, p, text, lag=False):
        r = self.rng
        prefix = f'{t:%Y/%m/%d %H:%M:%S} [Version {LILAC_VERSION}] {{Name: "{p.handle}" | SteamID: {p.steam2} | IP: {p.ip}}}'
        self.lilac.append((t, f"{prefix} {text}"))
        name, start, _ = MAPS[m - 1]
        lat = (r.uniform(0.19, 0.29) if lag else p.ping / 1000) / 2
        loss = r.uniform(0.06, 0.18) if lag else 0.0
        self.lilac.append((t, "\tPos={%.0f,%.0f,%.0f}, Angles={%.5f,%.5f,%.5f}, Map=\"%s\", Team={%d}, Weapon=\"%s\", "
                              "Latency={Inc:%f,Out:%f}, Loss={Inc:%f,Out:%f}, Choke={Inc:%f,Out:%f}, "
                              "ConnectionTime={%f seconds}, GameTime={%f seconds}" % (
                                  r.uniform(-3000, 3000), r.uniform(-3000, 3000), r.uniform(-200, 600),
                                  r.uniform(-15, 15), r.uniform(-180, 180), 0.0, name, 2 if p.team[m] == "Red" else 3,
                                  SC[p.handle]["weapon"], lat, lat * r.uniform(0.9, 1.1), loss, loss / 3, 0.0, 0.0,
                                  (t - p.joined).total_seconds(), (t - at(start)).total_seconds())))

    # -- game log, chat and reports ----------------------------------------------------------
    def say(self, t, m, p, text):
        self.game[m].append((t, f'"{p.tag(p.team[m])}" say "{text}"'))

    def report(self, t, m, who, target, reason):
        self.reports.append({"time": f"{t:%Y-%m-%dT%H:%M:%S}", "map": MAPS[m - 1][0],
                             "reporter": {"name": who.handle, "steamid": who.steam2},
                             "target": {"name": target.handle, "steamid": target.steam2}, "reason": reason})


SC = {s["handle"]: s for s in SCENARIOS}


def build(seed):
    night = Night(seed)
    r = night.rng
    players = [Player(h, r, i) for i, h in enumerate([s["handle"] for s in SCENARIOS] + FILLER)]
    assert len({p.y for p in players}) == len(players), "SteamID collision; change --seed"
    by = {p.handle: p for p in players}
    for p in players:
        if p.handle in SC:
            p.maps = SC[p.handle]["maps"]
        else:
            a = r.randint(1, 4)
            p.maps = list(range(a, min(len(MAPS), a + r.randint(2, 5)) + 1))
        p.joined = at(MAPS[p.maps[0] - 1][1], r.uniform(0.3, 1.5))
        for m in p.maps:
            p.team[m] = r.choice(["Red", "Blue"])
    for uid, p in enumerate(sorted(players, key=lambda q: q.joined), start=2):
        p.userid = uid
    fillers = [by[h] for h in FILLER]

    def on(m, exclude=()):
        return [p for p in fillers if m in p.maps and p.handle not in exclude]

    # icicle_spy: anti-aim (invalid pitch) and rage aim on maps 2 and 3.
    p = by["icicle_spy"]
    for m in p.maps:
        times = sorted(night.window(m) for _ in range(10))
        pitch = r.choice([89.99, -89.99, 271.0])
        for n, t in enumerate(times, start=1):
            if n in (1, 5, 10):
                night.fakeang(t, p, n, pitch)
        night.lilac_line(times[0], m, p, "was detected and banned for Angle-Cheats (Pitch: %.2f, Yaw: %.2f, Roll: 0.00)."
                         % (pitch, r.uniform(-180, 180)))
    for n, t in enumerate(sorted(night.window(3) for _ in range(6)), start=1):
        night.aimsnap(t, 3, p, n, r.uniform(38, 95), r.uniform(0, 5))
    # tinsel_tf: rage aimbot. Big snaps, near-zero mouse movement, pSilent, Lilac aimbot to detection 6.
    p = by["tinsel_tf"]
    for m, count in ((1, 5), (2, 12), (3, 9), (4, 4)):
        for n, t in enumerate(sorted(night.window(m) for _ in range(count)), start=1):
            night.aimsnap(t, m, p, n, r.uniform(32, 118), r.uniform(0, 7))
    for m, count in ((2, 6), (3, 3)):
        for n, t in enumerate(sorted(night.window(m) for _ in range(count)), start=1):
            night.psilent(t, m, p, n, r.uniform(2.2, 24))
    lil = sorted(night.window(2) for _ in range(5))
    for n, t in enumerate(lil, start=2):
        flags = "".join(f for f in (" Aim-Snap", " Autoshoot", " Angle-Repeat", " Total-Delta") if r.random() < 0.6) or " Aim-Snap"
        d = r.uniform(40, 120)
        night.lilac_line(t, 2, p, f"is suspected of using an aimbot (Detection: {n} | Delta: {d:.0f} | "
                                  f"TotalDelta: {d + r.uniform(15, 80):.0f} | Detected:{flags}).")
    # north_wind: subtle. A few small snaps spread over the night, two pSilent, one Lilac suspicion.
    p = by["north_wind"]
    for m, count in ((1, 1), (2, 2), (4, 1), (5, 2), (6, 1)):
        for n, t in enumerate(sorted(night.window(m) for _ in range(count)), start=1):
            night.aimsnap(t, m, p, n, r.uniform(11, 19), r.uniform(14, 55))
    for m in (3, 5):
        night.psilent(night.window(m), m, p, 1, r.uniform(1.4, 3.6))
    t = night.window(5)
    d = r.uniform(12, 20)
    night.lilac_line(t, 5, p, f"is suspected of using an aimbot (Detection: 2 | Delta: {d:.0f} | "
                              f"TotalDelta: {d + r.uniform(4, 12):.0f} | Detected: Aim-Snap2).")
    # snowplow: honest, terrible connection on map 4: 23 cmdnum spikes, all with lag in the net data.
    p = by["snowplow"]
    for m, count in ((3, 4), (4, 23), (5, 7)):
        for n, t in enumerate(sorted(night.window(m) for _ in range(count)), start=1):
            night.cmdnum(t, m, p, n, r.choice([14, 17, 22, 26, 31, 38, 47, 60]))
    # chestnut: honest sniper. Flicks just over StAC's snap size with big mouse movement; triggerbot is log-only.
    p = by["chestnut"]
    for m, count in ((2, 2), (3, 5), (5, 3)):
        for n, t in enumerate(sorted(night.window(m) for _ in range(count)), start=1):
            night.aimsnap(t, m, p, n, r.uniform(10.4, 16.5), r.uniform(240, 720))
    for n, t in enumerate(sorted(night.window(3) for _ in range(3)), start=1):
        night.triggerbot(t, p, n)
    t = night.window(3)
    d = r.uniform(13, 17)
    night.lilac_line(t, 3, p, f"is suspected of using an aimbot (Detection: 2 | Delta: {d:.0f} | "
                              f"TotalDelta: {d + r.uniform(2, 6):.0f} | Detected: Aim-Snap).")
    # plum_pudding: playerperf three times on map 5.
    p = by["plum_pudding"]
    for n, t in enumerate(sorted(night.window(5) for _ in range(3)), start=1):
        night.playerperf(t, p, n)
    # toboggan: scroll-wheel scout. Short tick-perfect chains, one Lilac bhop suspicion.
    p = by["toboggan"]
    for m in (1, 2, 5):
        for _ in range(r.randint(1, 3)):
            t0 = night.window(m)
            for n in range(1, r.randint(2, 4) + 1):
                night.bhop(t0 + dt.timedelta(seconds=0.7 * n), p, n)
    night.lilac_line(night.window(2), 2, p, f"is suspected of using Bhop (Detection: 2 | Bhops: {r.randint(5, 7)} | JumpTicks: 1).")

    # Chat, reports and prior history.
    for m in range(1, len(MAPS) + 1):
        here = [q for q in players if m in q.maps]
        for _ in range(r.randint(6, 11)):
            night.say(night.window(m, 0.5, 0.5), m, r.choice(here), r.choice(CHATTER))

    def accuse(m, target, lines, k, reply=None):
        t = night.window(m)
        crowd = r.sample(on(m), k)
        for i, who in enumerate(crowd):
            night.say(t + dt.timedelta(seconds=8 * i), m, who, r.choice(lines).format(h=target.handle))
        if reply:
            night.say(t + dt.timedelta(seconds=8 * k + 5), m, target, reply)
        return t, crowd

    p = by["icicle_spy"]
    night.say(night.window(3), 3, p, "ez")
    night.say(night.window(3), 3, p, "uninstall")
    t, crowd = accuse(3, p, ["{h} is spinning", "{h} looking at the floor and still headshotting", "report {h}"], 3)
    for i, who in enumerate(crowd):
        night.report(t + dt.timedelta(seconds=30 + 9 * i), 3, who, p, r.choice(["spinbot", "cheating", "aimbot"]))
    p = by["tinsel_tf"]
    t, crowd = accuse(2, p, ["{h} hits every rocket mid-air??", "that soldier is aimbotting", "report {h}"], 3,
                      reply="cry more")
    for i, who in enumerate(crowd + r.sample([q for q in on(2) if q not in crowd], 1)):
        night.report(t + dt.timedelta(seconds=40 + 11 * i), 2, who, p, r.choice(["aimbot", "obvious hacker", "cheating"]))
    p = by["north_wind"]
    night.say(night.window(2), 2, p, "gg")
    night.report(night.window(5), 5, r.choice(on(5)), p, "sus aim")
    p = by["snowplow"]
    for m, line in ((4, "sorry my internet is dying tonight"), (4, "ping is like 250 rn, router is on its last legs"),
                    (5, "rubberbanding so hard lol")):
        night.say(night.window(m), m, p, line)
    t, crowd = accuse(4, p, ["{h} is warping everywhere", "lag switch?"], 2)
    for i, who in enumerate(crowd):
        night.report(t + dt.timedelta(seconds=20 + 13 * i), 4, who, p, r.choice(["lag switch", "warping"]))
    p = by["chestnut"]
    t, crowd = accuse(3, p, ["that sniper is aimbotting", "report the sniper", "{h} no way thats legit"], 3,
                      reply="been maining sniper since 2012 lol, check the demo")
    for i, who in enumerate(crowd):
        night.report(t + dt.timedelta(seconds=25 + 10 * i), 3, who, p, r.choice(["aimbot", "aimbot sniper", "cheating"]))
    for who in r.sample([q for q in on(5) if q not in crowd], 2):
        night.report(night.window(5), 5, who, p, r.choice(["aimbot", "aimbot sniper"]))
    p = by["hot_cocoa"]  # report spam: an argument, then a group mass-reports a medic with no detections
    t = at(MAPS[3][1], 14)
    loud = r.choice(on(4))
    night.say(t, 4, loud, "your team is trash")
    night.say(t + dt.timedelta(seconds=6), 4, p, "chill it's a pub")
    night.say(t + dt.timedelta(seconds=12), 4, loud, f"keep talking {p.handle}")
    group = [loud] + r.sample([q for q in on(4) if q is not loud], 4)  # five people, eight reports
    for i, who in enumerate(group):
        night.say(t + dt.timedelta(seconds=20 + 7 * i), 4, who,
                  r.choice(["everyone report {h}", "{h} is cheating", "report the medic", "mass report {h}"]).format(h=p.handle))
    night.say(t + dt.timedelta(seconds=55), 4, p, "what? i'm literally playing medic")
    for i, who in enumerate((group * 2)[:8]):
        night.report(t + dt.timedelta(seconds=60 + 9 * i), 4, who, p, "cheater")
    p = by["plum_pudding"]
    night.say(night.window(5), 5, p, "rng loves me today")
    p = by["toboggan"]
    q = r.choice(on(2))
    night.say(night.window(2), 2, q, "how are you moving that fast")
    night.say(night.window(2), 2, p, "scroll wheel jump bind, it's legit")
    night.report(night.window(5), 5, r.choice(on(5)), p, "bhop hacks")

    night.prior += [
        {"steamid": by["tinsel_tf"].steam2, "time": "2026-11-02T21:10:00Z", "note": "7d tempban for aimbot (StAC aimsnaps, admin review); served"},
        {"steamid": by["snowplow"].steam2, "time": "2026-12-04T20:40:00Z", "note": "kicked for high ping by an admin"},
        {"steamid": by["chestnut"].steam2, "time": "2026-11-20T22:05:00Z", "note": "reported for aimbot; demo reviewed by an admin, no action"},
    ]
    return night, players


MARKER = ".krampus-tf2-raw"


def write(night, players, out, truth_path):
    if os.path.exists(out) and os.listdir(out) and not os.path.exists(os.path.join(out, MARKER)):
        raise SystemExit(f"{out} exists and wasn't written by tf2_logs.py; refusing to replace it")
    shutil.rmtree(out, ignore_errors=True)
    logs = os.path.join(out, "tf", "logs")
    sm = os.path.join(out, "tf", "addons", "sourcemod", "logs")
    os.makedirs(logs)
    open(os.path.join(out, MARKER), "w").close()
    os.makedirs(os.path.join(sm, "stac"))
    for m, (name, start, length) in enumerate(MAPS, start=1):
        t0, t1 = at(start), at(start, length)
        fn = f"L{NIGHT:%m%d}{m - 1:03d}.log"
        lines = [(t0, f'Log file started (file "logs/{fn}") (game "/home/tf2/serverfiles/tf")'),
                 (t0, f'Loading map "{name}"'), (t0, f'Started map "{name}" (CRC "-1")')]
        for p in players:
            if m not in p.maps:
                continue
            tj = max(t0, p.joined) + dt.timedelta(seconds=5 + p.userid % 20)
            if p.maps[0] == m:
                lines.append((p.joined, f'"{p.tag()}" connected, address "{p.ip}:27005"'))
                lines.append((p.joined, f'"{p.tag()}" STEAM USERID validated'))
            lines.append((tj, f'"{p.tag()}" entered the game'))
            lines.append((tj, f'"{p.tag("Unassigned")}" joined team "{p.team[m]}"'))
            if p.maps[-1] == m and m < len(MAPS):
                lines.append((t1 - dt.timedelta(seconds=40), f'"{p.tag(p.team[m])}" disconnected (reason "Disconnect")'))
        lines += night.game[m]
        lines.append((t1, f'Log file closed'))
        with open(os.path.join(logs, fn), "w", encoding="utf-8", newline="\n") as f:
            for t, text in sorted(lines, key=lambda x: x[0]):
                f.write(f"L {t:%m/%d/%Y - %H:%M:%S}: {text}\n")
    stac = [(at("18:58"), f"<18:58:02> \n\n----> StAC version [{STAC_VERSION}] loaded\n\n")]
    stac.append((at("20:41"), "<20:41:13> Server framerate stuttered. Expected: ~66.7, got 49.\n"
                              "Disabling OnPlayerRunCmd checks for 5.00 seconds.\n"))
    with open(os.path.join(sm, "stac", f"stac_{NIGHT:%m%d%y}.log"), "w", encoding="utf-8", newline="\n") as f:
        f.write("".join(text for _, text in sorted(stac + night.stac, key=lambda x: x[0])))
    notice = (f"=========[Notice]=========\nThank you for installing Little Anti-Cheat {LILAC_VERSION}!\n"
              "Just a few notes about this Anti-Cheat:\n\n"
              "If a player is logged as \"suspected\" of using cheats, they are not necessarily cheating.\n"
              "If the suspicions logged are few and rare, they are likely false positives.\n"
              "An automatic ban is triggered by 5 or more \"suspicions\" or by one \"detection\".\n"
              "If you think a ban may be incorrect, please do not hesitate to let me know.\n\n"
              "That is all, have a wonderful day~\n\n\n")
    with open(os.path.join(sm, "lilac.log"), "w", encoding="utf-8", newline="\n") as f:
        f.write(notice)
        for _, text in sorted(night.lilac, key=lambda x: x[0]):
            f.write(text + "\n")
    with open(os.path.join(out, "reports.jsonl"), "w", encoding="utf-8", newline="\n") as f:
        for rep in sorted(night.reports, key=lambda x: x["time"]):
            f.write(json.dumps(rep) + "\n")
    with open(os.path.join(out, "prior_history.jsonl"), "w", encoding="utf-8", newline="\n") as f:
        for h in night.prior:
            f.write(json.dumps(h) + "\n")
    truth = {p.steam2: {"handle": p.handle, "role": SC[p.handle]["role"], "story": SC[p.handle]["story"],
                        "report_spam_target": bool(SC[p.handle].get("spam_target"))}
             for p in players if p.handle in SC}
    for p in players:
        if p.handle not in SC:
            truth[p.steam2] = {"handle": p.handle, "role": "honest", "story": "ordinary player", "report_spam_target": False}
    with open(truth_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"night": str(NIGHT), "players": truth}, f, indent=1)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, help="folder to write the server tree into (replaced)")
    ap.add_argument("--truth", default="", help="answer key by SteamID (default <out>/../tf2-truth-by-steamid.json)")
    ap.add_argument("--seed", type=int, default=1218)
    a = ap.parse_args()
    out = os.path.abspath(a.out)
    truth = a.truth or os.path.join(os.path.dirname(out), "tf2-truth-by-steamid.json")
    night, players = build(a.seed)
    write(night, players, out, truth)
    print(f"[tf2] {len(players)} players, {len(MAPS)} maps; {sum(1 for _ in night.stac)} StAC log calls, "
          f"{len(night.lilac)} Lilac lines, {len(night.reports)} reports -> {out}; truth -> {truth}")


if __name__ == "__main__":
    main()
