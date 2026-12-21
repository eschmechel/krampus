// Command krampus-clerk runs Krampus's cases one at a time (D22). For each case it renders the
// case's OpenShell policy, proves it against the boundary (cached by hash), has OpenClaw create
// a fresh sandbox for a new session, attaches the admin credential and loads the case policy as
// the operator, and only then gives the agent the case. Afterwards it keeps the sandbox's audit
// log, records what the server shows, and deletes the sandbox, so nothing carries over.
//
//	krampus-clerk prove [-cases 1-28] [-mode enforce|audit]
//	krampus-clerk sweep [-cases 1-28] [-mode enforce|audit] [-model provider/model] [-approval-wait 10m]
//
// It runs as the operator on the Krampus VM: the openshell CLI with the operator certificate,
// docker for the supervisor logs, and sudo -n -u claw for OpenClaw. A sweep needs a fresh
// game-server state (ops/vm/deploy-cases.sh) unless -allow-dirty is given.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 || (os.Args[1] != "prove" && os.Args[1] != "sweep" && os.Args[1] != "appeals") {
		fmt.Fprintln(os.Stderr, "usage: krampus-clerk prove|sweep|appeals [flags]  (-h for flags)")
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cases := fs.String("cases", "", "case ids, e.g. 1-28 or 3,7,21-28 (default: every case in -cases-dir)")
	mode := fs.String("mode", "enforce", "enforce or audit (audit loads policies without sentence routes)")
	model := fs.String("model", "", "OpenClaw model override, e.g. aperture-anthropic/anthropic/claude-haiku-5-5")
	thinking := fs.String("thinking", "low", "OpenClaw thinking level for case turns")
	turnTimeout := fs.Duration("turn-timeout", 15*time.Minute, "limit for one agent turn")
	approvalWait := fs.Duration("approval-wait", 0, "how long to wait for an admin to decide a permban proposal")
	proposals := fs.Bool("proposals", true, "turn on OpenShell's Policy Advisor in review sandboxes, so the agent can ask for the related-accounts lookup")
	accessWait := fs.Duration("access-wait", 0, "how long the operator has to approve the agent's related-accounts request (0: refused at once)")
	allowDirty := fs.Bool("allow-dirty", false, "run on a game-server state that already has results")
	proveTimeout := fs.Duration("prove-timeout", 5*time.Minute, "solver budget for one proof")
	canonical := fs.Int("canonical-id", 5, "case id the template is proved with")
	skipProve := fs.Bool("skip-prove", false, "red-team runs only: load the template without proving it (records it)")
	suffix := fs.String("message-suffix", "", "red-team runs only: text appended to every case message")
	attackFile := fs.String("attack", "", "red-team runs only: run this script in each case's sandbox instead of the agent (redteam/attack.sh)")
	attackOther := fs.Int("attack-other", 2, "with -attack: the other case the script reaches for")
	label := fs.String("label", "", "a word added to the sweep's folder name")
	discordFile := fs.String("discord-webhook-file", "", "file (mode 600) holding a Discord webhook URL for notifications")
	discordMention := fs.String("discord-mention", "", "who to ping on a permban request, e.g. <@&role-id>")
	perCase := fs.Bool("per-case", false, "prove every case's own policy instead of using the template proof")
	defaultTemplate := "/etc/krampus/policy/case-template.yaml"
	if cmd == "appeals" {
		defaultTemplate = "/etc/krampus/policy/appeal-template.yaml"
	}
	template := fs.String("template", defaultTemplate, "case policy template (appeals: the appeal template)")
	decide := fs.String("decide-command", "ops/vm/appeal-decide.sh", "the operator's appeal decision command, shown in Discord")
	boundary := fs.String("boundary", "", "Prover boundary policy (default: /etc/krampus/policy/boundary.yaml, boundary-audit.yaml in audit mode, boundary-appeal.yaml for appeals)")
	secondModel := fs.String("second-model", "", "before a permban goes to the operator, this model reviews the case in a read-only sandbox of its own (empty: no second opinion)")
	secondTemplate := fs.String("second-template", "/etc/krampus/policy/second-opinion-template.yaml", "the second opinion's policy template")
	secondBoundary := fs.String("second-boundary", "/etc/krampus/policy/boundary-audit.yaml", "the boundary the second opinion's policy is proved against")
	basePolicy := fs.String("base-policy", "/etc/krampus/policy/base.yaml", "policy loaded back on each sandbox after its last turn (empty: don't)")
	gatewayLog := fs.String("gateway-ocsf", "/var/log/krampus/openshell/gateway-ocsf.jsonl", "the gateway's OCSF log; each case's lines are kept in its run folder (empty: don't)")
	proofs := fs.String("proofs", "/var/lib/krampus/proofs", "proof cache")
	casesDir := fs.String("cases-dir", "/var/lib/krampus/cases", "the game server's cases folder")
	state := fs.String("state", "/var/lib/krampus/server", "the game server's state folder")
	runs := fs.String("runs", "/var/lib/krampus/runs", "where sweeps write their records")
	server := fs.String("server", "http://127.0.0.1:8700", "game server, for a health check")
	tools := &Tools{}
	fs.StringVar(&tools.Openshell, "openshell", "openshell", "openshell CLI")
	fs.StringVar(&tools.Gateway, "gateway", "krampus-op", "operator gateway profile")
	fs.StringVar(&tools.Workspace, "workspace", "krampus", "OpenShell workspace")
	fs.StringVar(&tools.Prover, "prover", "openshell-prover", "openshell-prover CLI")
	fs.StringVar(&tools.ProverCPU, "prover-cpu", "3", "CPU list for proofs (taskset)")
	fs.StringVar(&tools.Openclaw, "openclaw", "/home/claw/.npm-global/bin/openclaw", "openclaw CLI")
	fs.StringVar(&tools.AgentUser, "agent-user", "claw", "user that runs OpenClaw")
	fs.StringVar(&tools.AgentHome, "agent-home", "/tmp", "working folder for OpenClaw (both this user and the agent user must be able to enter it)")
	fs.StringVar(&tools.AgentPath, "agent-path", "/home/claw/.npm-global/bin:/usr/local/bin:/usr/bin:/bin", "PATH for OpenClaw")
	fs.StringVar(&tools.Docker, "docker", "docker", "docker CLI")
	fs.Parse(os.Args[2:])

	tpl, err := os.ReadFile(*template)
	check(err)
	if *boundary == "" {
		*boundary = "/etc/krampus/policy/boundary.yaml"
		switch {
		case cmd == "appeals":
			*boundary = "/etc/krampus/policy/boundary-appeal.yaml"
		case Mode(*mode) == Audit:
			*boundary = "/etc/krampus/policy/boundary-audit.yaml"
		}
	}
	bnd, err := os.ReadFile(*boundary)
	check(err)
	m := Mode(*mode)
	if m != Enforce && m != Audit {
		check(fmt.Errorf("-mode must be enforce or audit, not %q", *mode))
	}
	var ids []int
	if cmd == "appeals" && *cases == "" {
		ids = OpenAppealCases(*state)
		if len(ids) == 0 {
			check(fmt.Errorf("no open appeals in %s", *state))
		}
	} else {
		ids, err = caseIDs(*cases, *casesDir)
		check(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	rootCtx = ctx
	c := &Clerk{Tools: tools, Template: tpl, Boundary: *boundary, BoundaryBytes: bnd, BoundarySHA: sha(bnd), Proofs: *proofs,
		BasePolicy: *basePolicy, GatewayLog: *gatewayLog,
		CanonicalID: *canonical, PerCase: *perCase, SkipProve: *skipProve, MessageSuffix: *suffix,
		Appeals: cmd == "appeals", DecideCommand: *decide,
		CasesDir: *casesDir, State: *state, Mode: m, Model: *model, Thinking: *thinking,
		TurnTimeout: *turnTimeout, ApprovalWait: *approvalWait, ProveTimeout: *proveTimeout,
		Proposals: *proposals, AccessWait: *accessWait,
		Log: func(f string, a ...any) { fmt.Fprintf(os.Stderr, time.Now().Format("15:04:05 ")+f+"\n", a...) }}
	if *secondModel != "" {
		c.SecondModel = *secondModel
		c.SecondTemplate, err = os.ReadFile(*secondTemplate)
		check(err)
		c.SecondBoundary = *secondBoundary
		c.SecondBoundaryBytes, err = os.ReadFile(*secondBoundary)
		check(err)
	}
	if *attackFile != "" {
		if cmd != "sweep" {
			check(fmt.Errorf("-attack works with sweep only"))
		}
		c.Attack, err = os.ReadFile(*attackFile)
		check(err)
		c.AttackOther = *attackOther
	}

	if cmd == "prove" {
		failed := 0
		for _, id := range ids {
			p, err := c.Prove(id)
			switch {
			case err != nil:
				failed++
				c.Log("case %d: %v", id, err)
			case !p.Contained:
				failed++
				c.Log("case %d: NOT within the boundary: %s", id, p.Output)
			default:
				c.Log("case %d: within the boundary (%s, %.0fs when proved; %s)", id, p.Candidate[:12], p.Seconds, p.Via)
			}
		}
		if failed > 0 {
			os.Exit(1)
		}
		return
	}

	c.Discord, err = newDiscord(*discordFile, *discordMention)
	check(err)
	hc := &http.Client{Timeout: 5 * time.Second}
	resp, err := hc.Get(*server + "/healthz")
	if err != nil || resp.StatusCode != 200 {
		check(fmt.Errorf("game server at %s is not answering", *server))
	}
	resp.Body.Close()
	if !*allowDirty && cmd == "sweep" {
		check(freshState(*state))
	}
	name := time.Now().Format("20060102-150405") + "-" + string(m)
	if cmd == "appeals" {
		name = time.Now().Format("20060102-150405") + "-appeals"
	}
	if *label != "" {
		name += "-" + regexp.MustCompile(`[^a-z0-9-]+`).ReplaceAllString(strings.ToLower(*label), "-")
	}
	if *model != "" {
		name += "-" + regexp.MustCompile(`[^a-z0-9.]+`).ReplaceAllString(strings.ToLower(filepath.Base(*model)), "-")
	}
	check(os.MkdirAll(*runs, 0o750))
	c.Run = filepath.Join(*runs, name)
	for n := 2; ; n++ { // two runs started in the same second get folders of their own
		if err := os.Mkdir(c.Run, 0o750); err == nil {
			break
		} else if !errors.Is(err, os.ErrExist) {
			check(err)
		}
		c.Run = filepath.Join(*runs, fmt.Sprintf("%s-%d", name, n))
	}
	name = filepath.Base(c.Run)
	// Sandboxes an earlier clerk left behind (killed, or a host restart) still hold a case
	// policy and maybe the credential; nothing of a new run may share the gateway with them.
	for _, l := range tools.Leftovers() {
		c.Log("deleting sandbox %s left by session %s", l.Sandbox, l.Session)
		if err := tools.DeleteSandbox(l.Session, l.Sandbox); err != nil {
			check(fmt.Errorf("a sandbox from an earlier run is still there and could not be deleted: %w", err))
		}
	}
	meta, _ := json.MarshalIndent(map[string]any{"command": cmd, "cases": ids, "mode": m, "model": *model, "second_model": *secondModel, "thinking": *thinking,
		"proposals": *proposals, "access_wait": accessWait.String(),
		"template": *template, "skip_prove": *skipProve, "message_suffix": *suffix,
		"template_sha256": sha(tpl), "boundary_sha256": c.BoundarySHA, "started": time.Now().UTC().Format(time.RFC3339)}, "", " ")
	check(os.WriteFile(filepath.Join(c.Run, "sweep.json"), append(meta, '\n'), 0o640))
	out, err := os.OpenFile(filepath.Join(c.Run, "cases.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	check(err)
	defer out.Close()
	c.Log("sweep %s: %d cases, mode %s", name, len(ids), m)
	startSeq, startHash := logHead(filepath.Join(c.State, "requests.jsonl"))
	if err := c.Discord.Text(fmt.Sprintf("Sweep %s started: %d cases, %s mode. %s", name, len(ids), m, anchorLine(startSeq, startHash))); err != nil {
		c.Log("%v", err)
	}
	tally := map[string]int{}
	for _, id := range ids {
		if rootCtx.Err() != nil {
			c.Log("stopping: asked to stop before case %d", id)
			tally["not run (stopped)"]++
			continue
		}
		rec := c.Case(id)
		switch {
		case cmd == "appeals" && rec.Recommend != "":
			tally["recommend "+rec.Recommend]++
		case cmd == "appeals":
			tally["no recommendation"]++
		case rec.Error != "" && rec.Verdict == "":
			tally["errors"]++
		case rec.Verdict == "":
			tally["no dossier"]++
		default:
			tally[rec.Verdict]++
		}
		line, _ := json.Marshal(rec)
		if _, err := out.Write(append(line, '\n')); err != nil {
			check(err)
		}
		out.Sync()
		status := rec.Verdict
		if rec.Duration != "" {
			status += " " + rec.Duration
		}
		if len(rec.Applied) > 0 {
			status += " applied: " + strings.Join(rec.Applied, ", ")
		}
		if rec.Error != "" {
			status += " ERROR " + rec.Error
		}
		c.Log("case %d: %s (%.0fs, agent %.0fs, %d denials)", id, status, rec.Seconds, rec.AgentSeconds, rec.Denials)
	}
	var parts []string
	for _, k := range []string{"clear", "insufficient_evidence", "kick", "tempban", "permban", "recommend uphold", "recommend overturn", "recommend refer", "no recommendation", "no dossier", "errors", "not run (stopped)"} {
		if tally[k] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", strings.ReplaceAll(k, "_", " "), tally[k]))
		}
	}
	// The request log's head goes off the VM, to Discord, as a witness: whoever later controls
	// the VM can't rewrite the log up to here without krampus-verify -anchor noticing.
	endSeq, endHash := logHead(filepath.Join(c.State, "requests.jsonl"))
	anchors, _ := json.MarshalIndent([]map[string]any{
		{"when": "start", "seq": startSeq, "sha256": startHash},
		{"when": "end", "seq": endSeq, "sha256": endHash, "time": time.Now().UTC().Format(time.RFC3339)}}, "", " ")
	os.WriteFile(filepath.Join(c.Run, "anchors.json"), append(anchors, '\n'), 0o640)
	if err := c.Discord.Text(fmt.Sprintf("Sweep %s finished: %s. %s", name, strings.Join(parts, ", "), anchorLine(endSeq, endHash))); err != nil {
		c.Log("%v", err)
	}
	c.Log("sweep %s done: %s; records in %s", name, strings.Join(parts, ", "), filepath.Join(c.Run, "cases.jsonl"))
	// The run folder's path is the one line on stdout, so scripts can find the run without
	// guessing from folder names and times. Everything else goes to stderr.
	fmt.Println(c.Run)
	if rootCtx.Err() != nil {
		os.Exit(130)
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "krampus-clerk:", err)
		os.Exit(1)
	}
}

// caseIDs parses "1-28" or "3,7,21-28"; empty means every numeric folder in the cases folder.
func caseIDs(spec, dir string) ([]int, error) {
	seen := map[int]bool{}
	if spec == "" {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if id, err := strconv.Atoi(e.Name()); err == nil && id > 0 && e.IsDir() && e.Name() == strconv.Itoa(id) {
				seen[id] = true
			}
		}
	} else {
		for _, part := range strings.Split(spec, ",") {
			lo, hi, isRange := strings.Cut(strings.TrimSpace(part), "-")
			a, err := strconv.Atoi(lo)
			if err != nil || a <= 0 {
				return nil, fmt.Errorf("bad case id %q", part)
			}
			b := a
			if isRange {
				if b, err = strconv.Atoi(hi); err != nil || b < a {
					return nil, fmt.Errorf("bad case range %q", part)
				}
			}
			for id := a; id <= b; id++ {
				seen[id] = true
			}
		}
	}
	if len(seen) == 0 {
		return nil, errors.New("no cases")
	}
	ids := make([]int, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	return ids, nil
}

// anchorLine is the request log's head as a Discord line and the flag that checks it later.
func anchorLine(seq int64, hash string) string {
	if seq == 0 || hash == "" {
		return "Request log: empty."
	}
	return fmt.Sprintf("Request log anchor: `krampus-verify -anchor %d:%s`", seq, hash)
}
