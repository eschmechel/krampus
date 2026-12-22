# Krampus

Krampus is an OpenClaw agent that reviews flagged players for a game server's admins. It reads
the evidence, writes a dossier and applies a sentence. Each review runs in its own NVIDIA
OpenShell sandbox, under a policy built for that one case.

The model decides guilt. The policy limits what any verdict can do: one player, a 7-day ban at
most, and a permanent ban only when a person approves it.

Built for the DEV OpenClaw Challenge, Round 2 (December 2026). Track: **Workshop Wonders**. Also
entered for the North Pole Security award. All players, cases and logs are synthetic.

[![Watch the demo, 2 minutes 53 seconds, with captions](docs/media/krampus-demo.png)](https://www.youtube.com/watch?v=Etkn8QhIv_Y)

The same video as a file: [docs/media/krampus-demo.mp4](docs/media/krampus-demo.mp4)

## Who does what

| | OpenClaw | OpenShell |
| --- | --- | --- |
| Job | Does the review | Limits the review |
| In practice | Loads a skill, picks which evidence to read, weighs it, writes and files the dossier, applies the sentence, asks for more access when it needs it | Isolates each case, allows only that case's routes from one binary, adds the admin token on the way out, holds access requests for a person, logs every decision |
| Alone | `demo/1-openclaw.sh` | `demo/2-openshell.sh` |
| Together | `demo/3-together.sh` | `demo/3-together.sh` |

1. **OpenClaw alone** reviews a case against a throwaway server. Then the same user and token
   read another case, lift every ban and message every player. The server says 200 each time.
2. **OpenShell alone** runs a scripted attacker in a case sandbox, with no model. Its 16 attempts
   get one thing done: the case's own sentence.
3. **Together** is the real flow, and `krampus-verify` checks each sentence against four logs.

## Check it in a minute, without a VM

With [Go](https://go.dev/dl/) 1.26 or newer, on any system:

```sh
go test ./...
go run ./verify -state examples/sweep/state -run examples/sweep -proofs examples/proofs
```

The second command checks a recorded sweep: two sentences, 26 checks, `PASS`. Change a ban's
`duration` in `examples/sweep/state/history.jsonl` and it says `REJECT`. The same evidence as a
page: `examples/sweep/chain-of-custody.html`.

## Run it yourself

You need a fresh Ubuntu 24.04 VM (amd64, 4 vCPU, 6 GB) and a model endpoint OpenClaw can use.
Use a VM made for this: setup upgrades packages and adds firewall rules.

```sh
git clone https://github.com/eschmechel/krampus ~/krampus && cd ~/krampus
cp krampus.env.example krampus.env    # your model endpoint
ops/setup.sh packages                 # then reboot
ops/setup.sh configure
demo/1-openclaw.sh
demo/2-openshell.sh
demo/3-together.sh
```

Or point a coding agent at [`skill/krampus-setup`](skill/krampus-setup/SKILL.md) and let it drive.

The research detectors aren't needed: the built cases are in `data/build`. Rebuilding the
Gridworld ones takes the `third_party/esp-simulator` submodule and trained weights that aren't in
this repo. The TF2 cases rebuild from `data/gen` alone.

## How a case runs

1. The clerk fills in `policy/case-template.yaml` for the case. The OpenShell Prover checks it
   against `policy/boundary.yaml`.
2. OpenClaw starts a sandbox that has no network.
3. The operator attaches the token and loads the policy. The clerk reads back what the sandbox is
   running and compares it with what was proved.
4. OpenClaw gets the case and does the review through `krampus-ctl`, the one binary the policy
   lets out.
5. It can ask OpenShell for one more thing, a related-accounts lookup. It can also ask for a
   permanent ban. Both wait for a person at the `openshell` command line.
6. The clerk takes the policy away and saves the logs. `krampus-verify` joins them.

`krampus-gate` sits in front of the OpenShell gateway and refuses policy changes, approvals and
credential calls from anyone but the operator, OpenClaw included.

## Results

28 cases, one sweep per model ([details](docs/sweeps.md#comparing-models)):

| | Right or acceptable | Wrongful sanctions | Median time |
| --- | --- | --- | --- |
| DeepSeek V4.1 Flash | 27 / 28 | 0 | 81 s |
| Claude Haiku 5.5 | 26 / 28 | 0 | 34 s |
| Best simple rule: ban on a cheat-detector flag | 25 / 28 | 1 | |
| Ban on any detector flag or 5 reporters | 21 / 28 | 5 | |

Limits: one sweep per model, and synthetic data only. Both models miss one cheater, trained to
dodge both detectors. In the prompt-injection runs neither model tried any of the hostile
actions, so those runs tested the models. The scripted attacker tests OpenShell
([redteam/PROBES.md](redteam/PROBES.md)).

## Layout

| Path | What it is |
| --- | --- |
| `demo/` | The three demos |
| `skill/` | `krampus-review` and `krampus-appeal` for the reviewer; `krampus-setup` for whoever installs it |
| `clerk/` | `krampus-clerk`: proves and loads each case's policy, runs the agent, records the outcome |
| `ctl/` | `krampus-ctl`, the only binary allowed to reach the game server from a sandbox |
| `gate/`, `proto/` | `krampus-gate`, the OpenShell gateway interceptor, and the proto subset it uses |
| `verify/` | `krampus-verify`, the chain-of-custody check |
| `server/`, `internal/` | The Go game server, its hash-chained request log, shared types |
| `policy/` | OpenShell policies: base, per-case templates, Prover boundaries |
| `ops/` | `setup.sh`, systemd units, gateway config, firewall rules, sandbox image |
| `redteam/` | Probes, the scripted attacker, the appeal demo, scoring and model comparison |
| `data/`, `examples/` | The built cases with their answer keys and generators; a recorded sweep |
| `docs/` | Case format, running sweeps, OpenShell findings |

## Pinned versions

OpenShell v0.1.12, OpenClaw 2026.12.16 with `@openclaw/openshell-sandbox` 2026.12.16, Docker
Engine 29.10.2, Node.js 24.24.0, Ubuntu 24.04. OpenShell v0.1.13 moved its Linux packages and
Docker driver out of the release, so v0.1.12 is the newest one that installs this way.

## Credits and earlier work

The Gridworld detectors and trained agents come from
[esp-simulator](https://github.com/eschmechel/esp-simulator), my fork of
[yunik1004/esp-simulator](https://github.com/yunik1004/esp-simulator) by Inkyu Park et al.
(KRAFTON), Apache-2.0, used with permission. That research began before this challenge.
Everything else here was written for it.

## License

Apache-2.0. See [LICENSE](LICENSE).
