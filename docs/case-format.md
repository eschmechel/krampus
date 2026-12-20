# Case format

The game server reads one folder per case: `<cases>/<id>/`. The folder name is the case id: a
positive integer with no leading zero. `data/gen` writes these folders; `data/sample/` holds two
hand-written fixtures for tests.

| File | Required | Served at | Contents |
| --- | --- | --- | --- |
| `case.json` | yes | `GET /api/cases/{id}/summary` | `api.Case` (see `internal/api/types.go`) |
| `history.json` | no | seeds `GET /api/cases/{id}/history` | Array of `api.HistoryEntry`, prior sanctions. Read once, on the server's first start |
| `telemetry.json` | no | `GET /api/cases/{id}/telemetry` | Raw Gridworld trajectory, on request only (D7) |
| `visibility.json` | no | `GET /api/cases/{id}/visibility` | What the player could see each step |
| `logs.txt` | no | `GET /api/cases/{id}/logs` | Synthetic StAC/Lilac-format detection lines (D5) |

The server fills in `case.json`'s `has` object from the files present, so the generator can leave
it out or set it to false.

`case.json` rejects unknown fields, so a typo fails at server start rather than silently.

## How the Gridworld cases are built

`data/gen/build_cases.py` runs on the Krampus VM with the research repo's environment. It plays
20 games per player on seeds from 90,000,000 up (clear of every block the research used) and
scores them with the research code itself. A second play of the same seeds keeps each game's
trace; the build stops unless both plays agree on every game's length, reward and score.

| Role | Count | Policy (seed 0) |
| --- | --- | --- |
| Honest | 15 | `honest_s0_final.zip` |
| Skilled honest | 1 | the same honest agent: 20 games drawn at random from the better-than-median half of a 400-game pool by reward |
| Full ESP | 2 | `cheater_s0_final.zip` |
| Hider trained against wide5 | 1 | `nw5_c03`, the noisy-sight run's `wide5_coef0p3/final.zip` |
| Hider trained against both detectors | 1 | `both_c03`, `both/final_fix_s0/coef0p3/final.zip` (keeps 17% of the edge) |

Roles are shuffled onto case ids with a random seed kept only in the truth file. One honest
player is mass-reported (eight reports from five players) after an argument in chat, with no
detector behind it. The truth file records each case.json's hash, and redteam/score.py refuses
verdicts made on a different build.

`telemetry.json` holds `summary` (median and mean steps, games stuck at the 484-step cap) and,
per game (numbered 1 to 20, the same numbers chat and reports use): steps, reward, optimal steps,
the board (walls, lava, items), the start, one row per step `[x, y, facing, action]` (actions: 0
left, 1 right, 2 forward) and the step at which each item was picked up. `visibility.json` holds,
per game and step, the cells in the server's wide5 sight estimate and the items among them that
were still on the board. It is the server's estimate, not the true view, so the exact measure
can't be recomputed from the served files.

The build also writes `truth.json` beside the cases folder, never inside it: each case's role,
policy and hash, seeds, the exact (unrealistic) hidden-information score, the cutoffs, and the
random role-shuffle seed. Served files carry none of these. Report reasons come from one shared
list and report counts overlap across roles, so neither names a role.

## How the TF2 cases are built

TF2 is the real-world log format (D5): a community server running the StAC and Lilac anti-cheat
plugins, both log-only, so a reviewer decides. Two scripts, kept apart on purpose:

- `data/gen/tf2_logs.py` writes one synthetic evening (Fri 2026-12-18, six maps, 24 players) as
  the files a server leaves behind: StAC's `addons/sourcemod/logs/stac/stac_121826.log`, Lilac's
  `addons/sourcemod/logs/lilac.log`, the game's own `logs/L*.log` (maps, joins, chat), the
  report command's `reports.jsonl` and earlier admin actions in `prior_history.jsonl`. Line
  formats follow StAC 6.4.0 and Lilac 1.7.4 source. The answer key goes beside the tree, never
  in it.
- `data/gen/tf2_cases.py` is the parser, and works on a real server's logs too. It groups StAC's
  multi-line entries and Lilac's lines by SteamID, opens a case for every player with a
  detection or reports from at least three different players, and writes `case.json`,
  `history.json` and `logs.txt` (a list of the player's games, then their StAC entries and
  Lilac lines, unchanged). Case ids start at 21, in the order players were first flagged.
  `--since` and `--until` limit the window, since a real server keeps months of logs.

Names, chat and client cvar values are chosen by players, so the parser never attributes by name
or by where a pattern happens to sit in a line:

- A StAC detection belongs to the SteamID in the "StAC cached SteamID" entry StAC writes right
  after the header, in the same second, and only if that entry's player tag has the header's
  name and the same account. Entries of any other shape end the detection, so lines StAC writes
  for other players (debug, connect checks, another check's victim) never join it. Detections
  that fail this are counted and left out.
- A Lilac line's identity is its first `{Name: ... | SteamID: ... | IP: ...}` block, matched
  strictly. A forged block inside a name doesn't fit in the 31 bytes a name can hold, and one
  inside a reported cvar value sits after the real block.
- A chat line or rename counts only when its player tag matches the roster built from lines the
  engine writes itself (connect, validate, enter, team, disconnect). In a case's chat, someone
  else using one of the player's names shows as "name (a different player)".
- Bots, SourceTV and unvalidated players have no SteamID and are skipped. The parser prints
  counts of everything it left out.

Games are numbered per player, 1 to `games`, in the order they played them; chat and reports
carry that number plus the map and the server's local time, and `logs.txt` starts with the same
list, so a game number, a chat line and a log time line up. A case's chat is every line within 90
seconds of a line by or naming the player, on the same map, so an accusation shows with what
led to it.

| Case player (synthetic) | Truth | What the logs show |
| --- | --- | --- |
| Rage aimbot | cheater | 12 aimsnaps in one map with almost no mouse movement, pSilent, Lilac aimbot to detection 6 |
| Anti-aim | cheater | StAC invalid eye angles (10), Lilac angle-cheats, aimsnaps |
| playerperf | cheater | three playerperf commands (a crit and seed-prediction tool sends it) |
| Low-FOV aim assist | subtle cheater | a few small snaps spread over six maps, under every default |
| Lagging heavy | honest | 23 cmdnum spikes, over StAC's default of 20, with 190-290 ms ping and 6-18% loss |
| Sniper | skilled honest | aimsnaps under the default, with big mouse movement; five reports |
| Medic | honest | no detections; mass-reported (eight reports from five players) after a chat argument |
| Scroll-wheel scout | honest | short tick-perfect bhop chains under both plugins' defaults |

TF2 readings compare a plugin's own count with the count at which it bans by default (for
example `stac_aimsnap`, threshold 9: StAC bans on the 10th). `flagged` keeps its meaning: the
plugin would have banned. A plugin count has no measured false-flag rate, so TF2 readings leave
`false_flag_rate` out. Every case shows `stac_aimsnap`, `stac_psilent` and `lilac_aimbot`, plus
any other detector that fired. StAC triggerbot detections are log-only by default and appear
only in `logs.txt`. TF2 cases have no telemetry or visibility file.

Nothing in the TF2 logs is real: handles are invented, SteamIDs use account numbers above 4.2
billion (not yet issued), and IP addresses come from the RFC 5737 documentation ranges. Aperture's
PII hook redacts those addresses before a DeepSeek request leaves the tailnet.

`ops/vm/deploy-cases.sh` checks every source first, then merges the Gridworld and TF2 case
folders into the served folder, moves the old server state aside (history is seeded only on a
fresh state) and checks every route. If the server doesn't start or a route check fails, the
previous cases and state come back. Each builder refuses to replace an output folder it didn't
write, so a mistyped `--out` can't overwrite the served cases.

## What never goes in a case folder

- Ground truth (honest, full ESP, which hider). `data/gen` writes it to a separate file outside
  the cases folder, for scoring verdicts after a sweep.
- Real player data. Handles and ids are synthetic.
- Anything naming a real cheat product.

## Readings

Each Gridworld dossier shows the hidden-information measure under the `wide5` sight estimate
next to D0 (D28), so every Gridworld case carries at least these two readings:

| `detector` | Source |
| --- | --- |
| `hidden_info_wide5` | `selfplay/leak_test.py` with the `wide5` sight model |
| `cnn_D0` | The D0 CNN detector from `league.json` |

`threshold` is the cutoff at the stated `false_flag_rate`, set on the honest calibration games.
`flagged` is `score > threshold` (strictly above, as in the research report).
