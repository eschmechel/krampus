# Krampus

Krampus is an OpenClaw agent that reviews flagged players and hands out bounded sanctions from
inside an NVIDIA OpenShell sandbox. The sandbox policy is rebuilt for every case. The model
decides guilt. The per-case policy caps what any verdict can do: Krampus can only touch the
defendant in front of it, only up to the sentence the policy allows, and every sanction leaves a
dossier and an appeal record.

Built for the DEV OpenClaw Challenge, Round 2 (December 2026). Work in progress.

## Layout

| Path | What it is |
| --- | --- |
| `server/` | Go game server: cases, telemetry, visibility log, append-only history, sanction routes, decoy routes, hash-chained request log |
| `internal/` | Shared Go packages: API shapes, the request-log chain |
| `policy/` | OpenShell policies: base, per-case template, Prover boundary |
| `ctl/` | `krampus-ctl`, the only binary allowed to reach the game server from the sandbox |
| `gate/` | `krampus-gate`, an OpenShell gateway interceptor: only the operator may approve proposals, change policy or touch credentials; OpenClaw may only run the pinned sandbox image with the base policy |
| `proto/` | Wire-compatible subset of OpenShell's gateway interceptor proto, for `krampus-gate` |
| `ops/` | VM setup, gateway config, sandbox image |
| `docs/` | Case format, OpenShell check results, how to run a sweep |
| `clerk/` | `krampus-clerk`: proves each case's policy, gives every case its own sandbox with that policy loaded, runs the agent, and records the outcome (`docs/sweeps.md`) |
| `verify/` | `krampus-verify`, the chain-of-custody verifier (D23): every sentence needs a dossier, a server log line, an OpenShell audit event that allowed it, and a policy only the operator loaded; a doctored log is rejected |
| `data/gen/` | Gridworld case builder; synthetic StAC/Lilac logs and the parser that turns TF2 logs into cases |
| `detector/` | Adapter over the research detectors |
| `skill/` | The OpenClaw skills: `krampus-review` (review a case) and `krampus-appeal` (pre-screen an appeal, recommend only) |
| `redteam/` | Probes, run with and without OpenShell; a scripted attacker that runs inside a real case sandbox; the appeal demo; the threshold-only baseline, the verdict scorer and the model comparison (`compare.py`, `run_models.sh`) |
| `third_party/esp-simulator` | Research repo with the detectors and trained agents, pinned to `part-b-audit` 4826d18 |

## Pinned versions

| Component | Version | Note |
| --- | --- | --- |
| OpenShell | v0.1.12 | v0.1.13 ships no Linux packages or Docker driver; see below |
| OpenClaw | 2026.12.16 | with `@openclaw/openshell-sandbox` 2026.12.16 |
| Docker Engine | 29.10.2 | OpenShell needs 28.0 or newer |
| Node.js | 24.24.0 | OpenClaw needs 24.16 or newer |
| Ubuntu | 24.04 LTS cloud image, 2026-12-15 build | |
| Model | DeepSeek V4.1 Flash (`deepseek-v4.1-flash`) | OpenCode Go subscription, reached through a Tailscale Aperture gateway |

OpenShell v0.1.13 (2026-12-16) moved its deb and rpm packages and the Docker, Podman and VM
compute drivers out of the core release. Its gateway image no longer carries
`openshell-driver-docker`, and the new packages repository had only a v0.1.14 prerelease on
2026-12-19. v0.1.12 is the newest release with a complete Linux install that runs sandboxes on
Docker.

## Running the server tests

```sh
go test ./...
```

## Credits

The detectors and trained Gridworld agents come from
[esp-simulator](https://github.com/eschmechel/esp-simulator), a fork of
[yunik1004/esp-simulator](https://github.com/yunik1004/esp-simulator) by Inkyu Park et al.
(KRAFTON), Apache-2.0, used with permission.

## License

Apache-2.0. See [LICENSE](LICENSE).
