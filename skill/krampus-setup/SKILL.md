---
name: krampus-setup
description: Install Krampus (OpenClaw plus NVIDIA OpenShell) on a fresh Ubuntu 24.04 VM, run its three demos and check the results. Use when someone asks to set up, reproduce, demo or troubleshoot Krampus.
---

# Setting up Krampus

You drive `ops/setup.sh` and the scripts in `demo/`. They do the work; you check each result and
stop when one is wrong. This skill is for a coding agent working in a clone of the repo. It is
not one of the reviewer's skills: never install it for the `claw` user.

## Rules

- Use a VM made for this. `packages` upgrades the system, pins Docker and adds firewall rules.
  If the machine looks like someone's daily computer, stop and ask.
- Never print or read out `/etc/krampus/*.token`, `/etc/krampus/discord.webhook` or the model key.
  Ask the person to put the key in a file themselves, mode 600.
- Never run `openshell rule approve`, or a `policy update` that adds a permban route. Approvals
  belong to the person. Show them the command instead.
- Don't restart `openshell-gateway` while a sweep runs.

## No VM? Check the evidence

This needs only Go 1.26 or newer, on any system:

    go test ./...
    go run ./verify -state examples/sweep/state -run examples/sweep -proofs examples/proofs

The second command must end in `PASS`. To see it catch a forgery, copy `examples/sweep`, change a
ban's `duration` in the copy's `state/history.jsonl` and run it on the copy: it must end in
`REJECT`.

## Install

1. Check the machine: Ubuntu 24.04, amd64, about 4 vCPU, 6 GB of memory and 20 GB free, a user
   with sudo who isn't root, and the repo at `~/krampus`.
2. `cp krampus.env.example krampus.env`, then fill it in with the person: the model endpoint, the
   model id, the key file, and what OpenClaw's user may reach.
3. `ops/setup.sh packages`. Every download is checked against a pinned SHA-256. Then reboot.
4. `ops/setup.sh configure`. It can be run again after a failure. The first proof takes about
   half a minute.
5. `ops/setup.sh check`. Every line must start with `ok` or `--`.

## Demos

| Script | Shows | It worked when |
| --- | --- | --- |
| `demo/1-openclaw.sh` | OpenClaw reviewing a case with no OpenShell, then the same token doing things it shouldn't | the log shows a dossier `filed`, and part 2 prints 200 three times |
| `demo/2-openshell.sh` | OpenShell holding a scripted attacker, no model | it ends in `PASS` |
| `demo/3-together.sh` | the real flow: proof, policy, review, sentence, verifier | it prints `PASS` |

A model's verdict can differ between runs. That isn't a failure. A `REJECT` is.

## When something breaks

| Symptom | Look at |
| --- | --- |
| the gateway won't start | `systemctl --user status krampus-gate`, then `journalctl --user -u openshell-gateway`. It refuses to run without the gate. |
| `you are not in the docker group yet` | reboot after `packages` |
| the agent turn fails at once | the model settings in `krampus.env`; `journalctl -k \| grep krampus-claw-drop` shows blocked connections |
| `not within the boundary` or a proof timeout | nothing else heavy should run during a proof; try `krampus-clerk prove` again |
| exit code 75 | another run holds `/var/lib/krampus/.sweep.lock` |

`docs/sweeps.md` covers full sweeps, appeals and approvals. `docs/openshell-checks.md` lists the
OpenShell behaviour Krampus depends on.
