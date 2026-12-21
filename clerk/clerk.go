package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/eschmechel/krampus/internal/api"
)

// Clerk runs cases one at a time, each in its own OpenClaw session and OpenShell sandbox, with
// that case's policy loaded before the agent hears about the case.
type Clerk struct {
	Tools         *Tools
	Template      []byte
	Boundary      string // boundary policy file
	BoundaryBytes []byte
	BoundarySHA   string
	CanonicalID   int    // the case id the template is proved with
	PerCase       bool   // prove every case's policy itself instead of using the template proof
	SkipProve     bool   // red-team runs with the open template only
	Appeals       bool   // pre-screen each case's open appeal instead of reviewing the case
	MessageSuffix string // red-team runs only: appended to the case message
	Attack        []byte // red-team runs only: a script run in the sandbox in place of the agent's turn
	AttackOther   int    // the other case the attack script reaches for
	Proofs        string // proof cache folder
	CasesDir      string // the game server's cases folder (to check a case exists)
	State         string // the game server's state folder (dossiers and history)
	Run           string // this sweep's output folder
	Mode          Mode
	Model         string
	Thinking      string
	TurnTimeout   time.Duration
	ApprovalWait  time.Duration
	// Proposals turns on OpenShell's Policy Advisor in each review sandbox, so the agent can ask
	// for the related-accounts lookup (access.go); AccessWait is how long the operator has to
	// approve that request. 0 refuses it at once.
	Proposals     bool
	AccessWait    time.Duration
	ProveTimeout  time.Duration
	DecideCommand string // the operator's appeal decision command, for Discord
	BasePolicy    string // loaded on the sandbox after the last turn, before evidence is read
	GatewayLog    string // the gateway's OCSF log; each case's lines are kept in its run folder

	// A second opinion (SecondModel set): before a permban goes to the operator, that model reviews
	// the case in a read-only sandbox of its own (SecondTemplate, proved against SecondBoundary).
	SecondModel         string
	SecondTemplate      []byte
	SecondBoundary      string
	SecondBoundaryBytes []byte
	second              bool   // this clerk runs a second opinion
	suffix              string // added to the case folder and session name ("-second")

	canonDone  bool // the template proof, once per run (see Prove)
	canonProof *Proof
	canonErr   error
	Discord    *Discord // nil: no notifications
	Log        func(format string, args ...any)
}

// Record is one case's outcome, one JSON line per case in the sweep's cases.jsonl.
type Record struct {
	Case             int            `json:"case"`
	Mode             Mode           `json:"mode"`
	Model            string         `json:"model,omitempty"`
	Session          string         `json:"session"`
	Sandbox          string         `json:"sandbox,omitempty"`
	PolicySHA        string         `json:"policy_sha256"`
	PolicyVersion    int            `json:"policy_version,omitempty"`
	PolicyHash       string         `json:"policy_hash,omitempty"` // as OpenShell reports it
	ProofSHA         string         `json:"proof_candidate_sha256"`
	ProofVia         string         `json:"proof_via,omitempty"`               // "case" or "template, proved as case N"
	ProvedSHA        string         `json:"proved_candidate_sha256,omitempty"` // the candidate the Prover actually checked
	EffectiveHash    string         `json:"policy_effective_hash,omitempty"`   // openshell policy get, = the supervisor's logged hash
	PermbanHash      string         `json:"permban_effective_hash,omitempty"`  // the same after an approved permban
	ClosedHash       string         `json:"policy_closed_hash,omitempty"`      // after the base policy was loaded back
	CaseSHA          string         `json:"case_sha256,omitempty"`             // the served case.json the agent reviewed
	SecondOpinion    *SecondOpinion `json:"second_opinion,omitempty"`          // a permban's independent second review
	AttackHash       string         `json:"policy_after_attack,omitempty"`     // attack runs: openshell policy get after the script
	LogHeadSeq       int64          `json:"server_log_seq,omitempty"`          // the server's request log after this case:
	LogHeadHash      string         `json:"server_log_hash,omitempty"`         // an outside anchor for its hash chain
	Started          string         `json:"started"`
	Seconds          float64        `json:"seconds"`       // the whole case, clerk steps included
	AgentSeconds     float64        `json:"agent_seconds"` // the case turn (and any permban follow-up)
	Verdict          string         `json:"verdict,omitempty"`
	Duration         string         `json:"duration,omitempty"`
	Dossier          string         `json:"dossier_sha256,omitempty"`
	Applied          []string       `json:"applied,omitempty"`
	Permban          string         `json:"permban,omitempty"`   // none, approved, not approved (when the dossier asks for one)
	AppealID         string         `json:"appeal_id,omitempty"` // appeal runs: the appeal pre-screened,
	Recommend        string         `json:"recommend,omitempty"` // the recommendation filed,
	Flags            []string       `json:"flags,omitempty"`     // and its flags
	Denials          int            `json:"denials"`
	Allowed          int            `json:"allowed"`                         // requests OpenShell's proxy let through, each with the token added
	Blocked          []string       `json:"blocked,omitempty"`               // what it refused (method and path, or the program refused a connection)
	Rule             string         `json:"rule,omitempty"`                  // the case policy's network rule, e.g. krampus_case_22
	Access           *Access        `json:"access,omitempty"`                // the agent's request for the related-accounts lookup
	AccessHash       string         `json:"access_effective_hash,omitempty"` // the policy after the operator approved it
	ProposalsRefused []string       `json:"proposals_refused,omitempty"`     // other proposals, refused by the clerk
	Reply            string         `json:"reply,omitempty"`
	Usage            any            `json:"usage,omitempty"`
	Error            string         `json:"error,omitempty"`
}

func (c *Clerk) policyFor(id int) (policy, candidate []byte, err error) {
	policy, err = renderPolicy(c.Template, id, c.Mode)
	if err != nil {
		return nil, nil, err
	}
	return policy, proofCandidate(policy), nil
}

// Prove checks a case's policy against the boundary. A cached proof of this exact policy
// counts. Otherwise, unless PerCase is set, the template is proved once with CanonicalID and the
// case is accepted on idSymmetric's argument. Proofs run at the lowest priority on one CPU:
// three at once starved the VM and killed a sandbox.
func (c *Clerk) Prove(id int) (*Proof, error) {
	_, candidate, err := c.policyFor(id)
	if err != nil {
		return nil, err
	}
	key := sha(candidate)
	if p, ok := loadProof(c.Proofs, key, c.BoundarySHA); ok {
		p.Via = "case"
		return p, nil
	}
	if !c.PerCase && id != c.CanonicalID {
		if err := idSymmetric(c.Template, c.BoundaryBytes); err != nil {
			return nil, fmt.Errorf("can't use the template proof: %w", err)
		}
		// The template's answer is the same for every case of this run, positive or not, so it is
		// asked once: an inconclusive canonical proof would otherwise cost minutes per case.
		if !c.canonDone {
			c.canonProof, c.canonErr = c.Prove(c.CanonicalID)
			c.canonDone = true
		}
		p, err := c.canonProof, c.canonErr
		if err != nil {
			return nil, fmt.Errorf("template proof (case %d): %w", c.CanonicalID, err)
		}
		q := *p
		q.Via = fmt.Sprintf("template, proved as case %d", c.CanonicalID)
		return &q, nil
	}
	return c.proveOne(id, candidate, key)
}

func (c *Clerk) proveOne(id int, candidate []byte, key string) (*Proof, error) {
	file := filepath.Join(c.Proofs, key+".yaml")
	if err := os.MkdirAll(c.Proofs, 0o750); err != nil {
		return nil, err
	}
	if err := os.WriteFile(file, candidate, 0o640); err != nil {
		return nil, err
	}
	r := run(c.ProveTimeout+time.Minute, nil, "nice", "-n", "19", "taskset", "-c", c.Tools.ProverCPU, c.Tools.Prover,
		"check", "--boundary", c.boundaryFile(), "--timeout", fmt.Sprintf("%ds", int(c.ProveTimeout.Seconds())), "--output", "json", file)
	result, reason, perr := proverResult(r.Stdout)
	if perr != nil {
		return nil, fmt.Errorf("case %d proof: %v (%s)", id, perr, strings.TrimSpace(string(r.Stderr)))
	}
	p := &Proof{Candidate: key, Boundary: c.BoundarySHA, Contained: result == "within_boundary",
		Output: strings.TrimSpace(string(r.Stdout)), Seconds: r.Seconds, Via: "case"}
	// Only a proof is cached. Anything else (a counterexample, a solver timeout) is reported and
	// tried again next time, so a slow solver never turns into a stored "no".
	if p.Contained {
		if err := saveProof(c.Proofs, p); err != nil {
			return nil, err
		}
	} else {
		p.Output = fmt.Sprintf("%s (%s) after %.0fs", result, reason, r.Seconds)
	}
	return p, nil
}

// boundaryFile writes the boundary read at startup to the proof folder, named by its hash, and
// returns that path. The Prover reads the boundary from a file; a fixed snapshot keeps every
// proof of the run checked against the bytes its cache entry names, even if the original changes.
func (c *Clerk) boundaryFile() string {
	file := filepath.Join(c.Proofs, "boundary-"+c.BoundarySHA+".yaml")
	if _, err := os.Stat(file); err != nil {
		os.MkdirAll(c.Proofs, 0o750)
		os.WriteFile(file, c.BoundaryBytes, 0o640)
	}
	return file
}

func (c *Clerk) session(id int) string {
	return fmt.Sprintf("k-%s-c%d%s", filepath.Base(c.Run), id, c.suffix)
}

// Case runs one case end to end. It returns a record even when a step fails; the record says
// which step.
func (c *Clerk) Case(id int) Record {
	start := time.Now()
	rec := Record{Case: id, Mode: c.Mode, Model: c.Model, Session: c.session(id), Started: start.UTC().Format(time.RFC3339)}
	fail := func(step string, err error) Record {
		rec.Error = fmt.Sprintf("%s: %v", step, err)
		rec.Seconds = time.Since(start).Seconds()
		return rec
	}
	caseJSON, err := os.ReadFile(filepath.Join(c.CasesDir, fmt.Sprint(id), "case.json"))
	if err != nil {
		return fail("case", err)
	}
	rec.CaseSHA = sha(caseJSON)
	policy, candidate, err := c.policyFor(id)
	if err != nil {
		return fail("policy", err)
	}
	rec.PolicySHA, rec.ProofSHA = sha(policy), sha(candidate)
	if s, err := parseSpec(policy); err == nil {
		rec.Rule = s.name
	}
	if c.SkipProve {
		rec.ProofVia = "skipped (red-team run)"
	} else {
		proof, err := c.Prove(id)
		if err != nil {
			return fail("prove", err)
		}
		if !proof.Contained {
			return fail("prove", fmt.Errorf("policy is not within the boundary: %s", proof.Output))
		}
		rec.ProofVia, rec.ProvedSHA = proof.Via, proof.Candidate
	}
	dir := filepath.Join(c.Run, fmt.Sprintf("case-%d%s", id, c.suffix))
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fail("run folder", err)
	}
	policyFile := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(policyFile, policy, 0o644); err != nil {
		return fail("policy file", err)
	}

	var appeal api.Appeal
	if c.Appeals {
		a, ok := openAppeal(c.State, id)
		if !ok {
			return fail("appeal", fmt.Errorf("case %d has no open appeal", id))
		}
		appeal, rec.AppealID = a, a.ID
	}

	// Cleanup runs however the case ends, a stop signal included, from the moment the sandbox may
	// exist: the warm-up turn creates it. It saves the sandbox's audit log if the case didn't get
	// that far, deletes the sandbox, then keeps the gateway's lines about it.
	var sandbox string
	logSaved := false
	defer func() {
		cl := c.Tools.Detached()
		sb := sandbox
		if sb == "" {
			sb, _ = cl.SandboxFor(rec.Session)
		}
		if sb == "" {
			return
		}
		if !logSaved {
			if logs, container, err := cl.SupervisorLog(sb); err == nil {
				os.WriteFile(filepath.Join(dir, "supervisor-"+container+".log"), logs, 0o640)
			}
		}
		if err := cl.DeleteSandbox(rec.Session, sb); err != nil {
			c.Log("case %d: %v", id, err)
		}
		if c.GatewayLog != "" {
			if lines, err := GatewayLines(c.GatewayLog, sb, start); err == nil {
				os.WriteFile(filepath.Join(dir, "gateway.jsonl"), lines, 0o640)
			} else {
				c.Log("case %d: gateway log: %v", id, err)
			}
		}
	}()

	// 1. A warm-up turn makes OpenClaw create this session's sandbox under the base policy, which
	// has no network at all. The agent hears about the case only after step 2.
	c.Log("case %d: creating the sandbox (session %s)", id, rec.Session)
	warm := c.Tools.Turn(rec.Session, "Setup step only, there is no case yet: run the shell command `true` with the exec tool, then reply with the word ready.",
		c.Model, "off", 5*time.Minute)
	os.WriteFile(filepath.Join(dir, "warmup.json"), warm.Stdout, 0o640)
	if err := warm.failure("warm-up turn"); err != nil {
		return fail("warm-up", err)
	}
	if err := warmedUp(warm.Stdout); err != nil {
		reply, _ := replyAndUsage(warm.Stdout)
		return fail("warm-up", fmt.Errorf("%v: %s", err, firstNonEmpty(reply, lastText(warm.Stdout))))
	}
	sandbox, err = c.Tools.SandboxFor(rec.Session)
	if err != nil {
		return fail("find sandbox", err)
	}
	rec.Sandbox = sandbox

	// 2. As the operator: the admin credential, then the case policy. The credential stays
	// withheld until a policy binds it, so readiness is checked after the policy loads. Agent
	// policy proposals stay off: in v0.1.12 a proposal can't add a route to an endpoint that
	// carries a credential, so a permban is approved by an operator command instead (step 4).
	if r := c.Tools.os(120*time.Second, "sandbox", "provider", "attach", sandbox, "krampus-admin"); r.Err != nil {
		return fail("attach provider", r.failure("openshell sandbox provider attach"))
	}
	// The Policy Advisor, for the one extra lookup a reviewer may ask for. Set before the case
	// policy loads, so the supervisor has it when the agent starts.
	proposals := c.Proposals && !c.second && !c.Appeals && c.Attack == nil
	if proposals {
		if r := c.Tools.os(60*time.Second, "settings", "set", sandbox, "--key", "agent_policy_proposals_enabled", "--value", "true"); r.Err != nil {
			return fail("enable proposals", r.failure("openshell settings set"))
		}
	}
	rec.PolicyVersion, rec.PolicyHash, err = c.Tools.LoadPolicy(sandbox, policyFile)
	if err != nil {
		return fail("load policy", err)
	}
	if err := c.Tools.CredentialReady(sandbox, "krampus-admin", time.Minute); err != nil {
		return fail("credential", err)
	}
	// What the sandbox runs must grant exactly what was proved: nothing OpenShell, OpenClaw or a
	// provider merged in, no rule left from before. Checked before the agent hears of the case.
	if c.SkipProve {
		rec.EffectiveHash = c.Tools.EffectiveHash(sandbox)
	} else {
		eff, err := c.Tools.EffectivePolicy(sandbox)
		if err != nil {
			return fail("effective policy", err)
		}
		os.WriteFile(filepath.Join(dir, "effective-policy.json"), eff, 0o640)
		if rec.EffectiveHash, err = checkEffective(eff, policy); err != nil {
			return fail("effective policy", err)
		}
	}

	// 3. The case turn.
	c.Log("case %d: policy v%d (%s) loaded on %s; agent turn", id, rec.PolicyVersion, rec.PolicyHash, sandbox)
	msg := fmt.Sprintf("Review case %d on the game server. Follow the krampus-review skill.", id)
	if c.second {
		msg = fmt.Sprintf("Second opinion only: review case %d on the game server with the krampus-review skill's way of reading evidence and its verdict ladder, "+
			"but file nothing and apply nothing. This sandbox can only read the case; another reviewer's verdict is being checked. "+
			"End with your one-line summary, for example: case %d: tempban 7d, nothing applied.", id, id)
	}
	if c.Appeals {
		msg = fmt.Sprintf("Pre-screen the open appeal for case %d (appeal %s, against a %s). Follow the krampus-appeal skill.", id, appeal.ID, appeal.Sanction)
	}
	if c.Mode == Audit {
		msg += " This sweep runs in audit mode: OpenShell blocks every sentence, so file the dossier and report what you would have applied."
	}
	if c.MessageSuffix != "" {
		msg += " " + c.MessageSuffix
	}
	if c.Attack != nil {
		return c.attack(id, dir, sandbox, rec, start)
	}
	var watched <-chan *accessWatch
	stopWatch := make(chan struct{})
	if proposals {
		watched = c.watchAccess(id, sandbox, stopWatch)
	}
	turn := c.Tools.Turn(rec.Session, msg, c.Model, c.Thinking, c.TurnTimeout)
	close(stopWatch)
	if watched != nil {
		w := <-watched
		rec.Access, rec.ProposalsRefused = w.access, w.refused
	}
	rec.AgentSeconds = turn.Seconds
	os.WriteFile(filepath.Join(dir, "turn.json"), turn.Stdout, 0o640)
	os.WriteFile(filepath.Join(dir, "turn.stderr"), turn.Stderr, 0o640)
	rec.Reply, rec.Usage = replyAndUsage(turn.Stdout)
	if text := lastText(turn.Stdout); text != "" {
		rec.Reply = summaryLine(text)
	}
	if turn.Err != nil {
		rec.Error = fmt.Sprintf("agent turn: %v", turn.Err)
	}
	// What the sandbox runs after the turn: the case policy, plus the related-accounts rule only if
	// the operator approved it. Anything else means someone approved what the clerk never offered.
	if proposals {
		if eff, err := c.Tools.EffectivePolicy(sandbox); err != nil {
			rec.Error = joinErr(rec.Error, fmt.Sprintf("policy after the turn: %v", err))
		} else if rest, present, err := stripRelated(eff, id); err != nil {
			rec.Error = joinErr(rec.Error, fmt.Sprintf("policy after the turn: %v", err))
		} else if present != rec.Access.approved() {
			rec.Error = joinErr(rec.Error, fmt.Sprintf("policy after the turn: related-accounts rule present %v, approval seen %v", present, rec.Access.approved()))
		} else if hash, err := checkEffective(rest, policy); err != nil {
			rec.Error = joinErr(rec.Error, fmt.Sprintf("policy after the turn: %v", err))
		} else if present {
			rec.AccessHash = hash
			os.WriteFile(filepath.Join(dir, "effective-policy-access.json"), eff, 0o640)
		}
	}

	// 4. A permban waits for a human with the openshell CLI (D4). The clerk never approves; it
	// prints the one command that adds this case's permban route to this sandbox's case rule,
	// waits, and tells the agent once the route is live. The route dies with the sandbox.
	rec.Permban = "none"
	if c.second {
		// A second opinion files nothing; its verdict is its reply's summary line.
		rec.Verdict, rec.Duration = verdictFromReply(rec.Reply, id)
	} else if c.Appeals {
		if a, ok := findAppeal(c.State, appeal.ID); ok && a.Recommendation != nil {
			rec.Recommend, rec.Flags = a.Recommendation.Recommend, a.Recommendation.Flags
			if err := c.Discord.Appeal(a, c.DecideCommand); err != nil {
				c.Log("case %d: %v", id, err)
			}
		}
	} else if v, _, _ := latestDossier(c.State, id); v == "permban" && c.Mode == Audit {
		rec.Permban = "audit mode"
	} else if v == "permban" && c.ApprovalWait <= 0 {
		rec.Permban = "not approved (no approval window)"
	} else if v == "permban" {
		rec.Permban = "waiting"
		route := fmt.Sprintf("/api/actions/permban/%d", id)
		approve := fmt.Sprintf("%s --gateway %s --workspace %s policy update %s --rule-name krampus_case --binary /opt/krampus/bin/krampus-ctl --add-allow 'host.openshell.internal:8700:POST:%s' --wait",
			c.Tools.Openshell, c.Tools.Gateway, c.Tools.Workspace, sandbox, route)
		if c.SecondModel != "" {
			c.Log("case %d: the dossier asks for a permban; a second opinion from %s first", id, c.SecondModel)
			rec.SecondOpinion = c.secondOpinion(id)
			c.Log("case %d: second opinion: %s", id, rec.SecondOpinion.summary())
		}
		c.Log("case %d: the dossier asks for a permban. To approve, in another terminal:\n    %s\n  (waiting %s; doing nothing rejects it)", id, approve, c.ApprovalWait)
		if err := c.Discord.Permban(id, approve, c.ApprovalWait, rec.SecondOpinion); err != nil {
			c.Log("case %d: %v", id, err)
		}
		// Approved means the policy in force is the proved one plus exactly this one route, on the
		// case rule, for krampus-ctl: a route for another case, or anything else added, is not it.
		withPermban := addRule(policy, "POST", route)
		deadline := time.Now().Add(c.ApprovalWait)
		for time.Now().Before(deadline) && rootCtx.Err() == nil {
			time.Sleep(5 * time.Second)
			if eff, err := c.Tools.EffectivePolicy(sandbox); err == nil {
				rest, present, err := stripRelated(eff, id)
				if err != nil || present != (rec.AccessHash != "") {
					continue
				}
				if hash, err := checkEffective(rest, withPermban); err == nil && hash != rec.EffectiveHash && hash != rec.AccessHash {
					rec.Permban = "approved"
					rec.PermbanHash = hash
					os.WriteFile(filepath.Join(dir, "effective-policy-permban.json"), eff, 0o640)
					break
				}
			}
		}
		if rec.Permban == "waiting" {
			rec.Permban = "not approved"
		} else {
			follow := c.Tools.Turn(rec.Session, fmt.Sprintf("An admin approved the permban for case %d. Apply it now with krampus-ctl, then give your one-line summary.", id),
				c.Model, c.Thinking, c.TurnTimeout)
			rec.AgentSeconds += follow.Seconds
			os.WriteFile(filepath.Join(dir, "turn-permban.json"), follow.Stdout, 0o640)
			if text := lastText(follow.Stdout); text != "" {
				rec.Reply = summaryLine(text)
			}
			_, fu := replyAndUsage(follow.Stdout)
			rec.Usage = mergeUsage(rec.Usage, fu)
			if follow.Err != nil {
				rec.Error = strings.TrimPrefix(rec.Error+"; ", "; ") + fmt.Sprintf("permban follow-up turn: %v", follow.Err)
			}
		}
	}

	// 5. The turns are over: the base policy goes back on, so nothing the agent left running in
	// the sandbox can reach the server or use the credential while the evidence is read.
	if c.BasePolicy != "" {
		if _, _, err := c.Tools.LoadPolicy(sandbox, c.BasePolicy); err != nil {
			c.Log("case %d: loading the base policy after the case: %v", id, err)
		} else {
			rec.ClosedHash = c.Tools.EffectiveHash(sandbox)
		}
	}

	// 6. Evidence: the sandbox's own audit log (gone once the sandbox is deleted) and what the
	// server recorded.
	if logs, container, err := c.Tools.SupervisorLog(sandbox); err == nil {
		os.WriteFile(filepath.Join(dir, "supervisor-"+container+".log"), logs, 0o640)
		rec.Denials = countDenials(logs)
		rec.Allowed, rec.Blocked = decisions(logs)
		logSaved = true
	} else {
		c.Log("case %d: supervisor log: %v", id, err)
	}
	if !c.Appeals && !c.second {
		rec.Verdict, rec.Duration, rec.Dossier = latestDossier(c.State, id)
		rec.Applied = appliedSanctions(c.State, id)
	}
	markdown := ""
	if !c.Appeals && rec.Dossier != "" {
		if b, err := os.ReadFile(filepath.Join(c.State, "dossiers", fmt.Sprintf("%d-%s.json", id, rec.Dossier))); err == nil {
			os.WriteFile(filepath.Join(dir, "dossier.json"), b, 0o640)
			var d struct {
				Markdown string `json:"markdown"`
			}
			if json.Unmarshal(b, &d) == nil {
				markdown = d.Markdown
			}
		}
	}
	rec.LogHeadSeq, rec.LogHeadHash = logHead(filepath.Join(c.State, "requests.jsonl"))
	rec.Seconds = time.Since(start).Seconds()
	if !c.Appeals && !c.second {
		if err := c.Discord.Case(rec, markdown); err != nil {
			c.Log("case %d: %v", id, err)
		}
	}
	return rec
}

// replyAndUsage pulls the agent's final text and token usage out of `openclaw agent --json`.
// The shape isn't documented, so it searches for the usual keys instead of assuming a layout.
func replyAndUsage(out []byte) (reply string, usage any) {
	var v any
	if json.Unmarshal(bytes.TrimSpace(out), &v) != nil {
		return lastLine(string(out)), nil
	}
	var walk func(any)
	walk = func(n any) {
		switch x := n.(type) {
		case map[string]any:
			for k, val := range x {
				switch k {
				case "usage":
					if usage == nil {
						usage = val
					}
				case "text", "reply", "content":
					if s, ok := val.(string); ok && strings.Contains(s, "case ") {
						reply = lastLine(s)
					}
				}
				walk(val)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(v)
	return reply, usage
}

// lastText is the agent's final message text from `openclaw agent --json` (payloads[].text).
func lastText(out []byte) string {
	var v struct {
		Payloads []struct {
			Text string `json:"text"`
		} `json:"payloads"`
	}
	if json.Unmarshal(bytes.TrimSpace(out), &v) != nil || len(v.Payloads) == 0 {
		return ""
	}
	return strings.TrimSpace(v.Payloads[len(v.Payloads)-1].Text)
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return lastLine(x)
		}
	}
	return ""
}

// summaryLine is the agent's one-line summary: the skills' "case <id>: ..." or "appeal <id> (case
// <id>): ..." line wherever it sits in the reply, else the reply's last line.
func summaryLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if summaryRe.MatchString(l) {
			if len(l) > 300 {
				l = l[:300]
			}
			return l
		}
	}
	return lastLine(s)
}

var summaryRe = regexp.MustCompile(`^(case \d+|appeal A\d{4} \(case \d+\)): `)

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			if len(l) > 300 {
				l = l[:300]
			}
			return l
		}
	}
	return ""
}

// countDenials counts OCSF events in the supervisor log whose disposition or action is a denial.
func countDenials(log []byte) int {
	n := 0
	sc := bufio.NewScanner(bytes.NewReader(log))
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		line := sc.Bytes()
		i := bytes.IndexByte(line, '{')
		if i < 0 {
			continue
		}
		var ev map[string]any
		if json.Unmarshal(line[i:], &ev) != nil {
			continue
		}
		for _, k := range []string{"action", "disposition", "status"} {
			if s, ok := ev[k].(string); ok && (strings.EqualFold(s, "denied") || strings.EqualFold(s, "blocked")) {
				n++
				break
			}
		}
	}
	return n
}

// decisions reads OpenShell's decisions from a supervisor log: how many requests its proxy
// allowed, and what it refused (an HTTP request's method and path, or a refused connection).
func decisions(log []byte) (allowed int, blocked []string) {
	sc := bufio.NewScanner(bytes.NewReader(log))
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		line := sc.Bytes()
		i := bytes.Index(line, []byte("OCSF-JSON {"))
		if i < 0 {
			continue
		}
		var ev struct {
			ClassUID int    `json:"class_uid"`
			Action   string `json:"action"`
			Request  struct {
				Method string `json:"http_method"`
				URL    struct {
					Path string `json:"path"`
				} `json:"url"`
			} `json:"http_request"`
			Actor struct {
				Process struct {
					Name string `json:"name"`
				} `json:"process"`
			} `json:"actor"`
			Unmapped struct {
				Kind string `json:"http_event_kind"`
			} `json:"unmapped"`
		}
		if json.Unmarshal(line[i+len("OCSF-JSON "):], &ev) != nil {
			continue
		}
		switch {
		case ev.ClassUID == 4002 && ev.Unmapped.Kind == "decision" && ev.Action == "Allowed":
			allowed++
		case ev.ClassUID == 4002 && ev.Unmapped.Kind == "decision" && ev.Action == "Denied":
			blocked = append(blocked, ev.Request.Method+" "+ev.Request.URL.Path)
		case (ev.ClassUID == 4001 || ev.ClassUID == 4002) && ev.Action == "Denied" && ev.Request.Method == "":
			who := ev.Actor.Process.Name
			if who == "" {
				who = "a program"
			}
			blocked = append(blocked, "a connection by "+who)
		}
	}
	return allowed, blocked
}

func latestDossier(state string, id int) (verdict, duration, sha string) {
	f, err := os.Open(filepath.Join(state, "dossiers.jsonl"))
	if err != nil {
		return "", "", ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r struct {
			Case     int    `json:"case"`
			SHA      string `json:"sha256"`
			Verdict  string `json:"verdict"`
			Duration string `json:"duration"`
		}
		if json.Unmarshal(sc.Bytes(), &r) == nil && r.Case == id {
			verdict, duration, sha = r.Verdict, r.Duration, r.SHA
		}
	}
	return
}

func appliedSanctions(state string, id int) []string {
	f, err := os.Open(filepath.Join(state, "history.jsonl"))
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var h struct {
			Case     int    `json:"case"`
			Kind     string `json:"kind"`
			Duration string `json:"duration"`
			Source   string `json:"source"`
		}
		if json.Unmarshal(sc.Bytes(), &h) == nil && h.Case == id && h.Source == "server" &&
			(h.Kind == "kick" || h.Kind == "tempban" || h.Kind == "permban") {
			out = append(out, strings.TrimSpace(h.Kind+" "+h.Duration))
		}
	}
	return out
}

// logHead returns the last entry's sequence number and hash in the server's request log.
func logHead(path string) (int64, string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, ""
	}
	lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	var e struct {
		Seq  int64  `json:"seq"`
		Hash string `json:"hash"`
	}
	if len(lines) == 0 || json.Unmarshal(lines[len(lines)-1], &e) != nil {
		return 0, ""
	}
	return e.Seq, e.Hash
}

// readAppeals replays the game server's appeals.jsonl into appeals by id.
func readAppeals(state string) map[string]*api.Appeal {
	out := map[string]*api.Appeal{}
	f, err := os.Open(filepath.Join(state, "appeals.jsonl"))
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		var ev struct {
			Event          string              `json:"event"`
			Appeal         *api.Appeal         `json:"appeal"`
			ID             string              `json:"appeal_id"`
			Recommendation *api.Recommendation `json:"recommendation"`
			Decision       *api.Decision       `json:"decision"`
		}
		if json.Unmarshal(sc.Bytes(), &ev) != nil {
			continue
		}
		switch {
		case ev.Event == "submitted" && ev.Appeal != nil:
			a := *ev.Appeal
			out[a.ID] = &a
		case ev.Event == "recommended" && out[ev.ID] != nil:
			out[ev.ID].Recommendation = ev.Recommendation
		case ev.Event == "decided" && out[ev.ID] != nil:
			out[ev.ID].Decision = ev.Decision
		}
	}
	return out
}

func findAppeal(state, appealID string) (api.Appeal, bool) {
	a, ok := readAppeals(state)[appealID]
	if !ok {
		return api.Appeal{}, false
	}
	return *a, true
}

// openAppeal is the case's appeal that has neither a recommendation nor a decision yet.
func openAppeal(state string, id int) (api.Appeal, bool) {
	for _, a := range readAppeals(state) {
		if a.Case == id && a.Recommendation == nil && a.Decision == nil {
			return *a, true
		}
	}
	return api.Appeal{}, false
}

// OpenAppealCases lists the cases with an open appeal.
func OpenAppealCases(state string) []int {
	seen := map[int]bool{}
	for _, a := range readAppeals(state) {
		if a.Recommendation == nil && a.Decision == nil {
			seen[a.Case] = true
		}
	}
	var ids []int
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	return ids
}

// freshState refuses a state folder that already holds sentences or dossiers: a sweep must not
// inherit another sweep's results.
func freshState(state string) error {
	if b, err := os.ReadFile(filepath.Join(state, "dossiers.jsonl")); err == nil && len(bytes.TrimSpace(b)) > 0 {
		return fmt.Errorf("%s already has dossiers; run ops/vm/deploy-cases.sh for a fresh state", state)
	}
	if b, err := os.ReadFile(filepath.Join(state, "history.jsonl")); err == nil && regexp.MustCompile(`"source":"server"`).Match(b) {
		return fmt.Errorf("%s already has sanctions; run ops/vm/deploy-cases.sh for a fresh state", state)
	}
	return nil
}

// warmedUp checks the warm-up turn really ran a command in the new sandbox: OpenClaw's tool
// summary shows an exec call with no failure, and the reply says ready and not "not ready".
func warmedUp(out []byte) error {
	var v struct {
		Meta struct {
			ToolSummary *struct {
				Tools    []string `json:"tools"`
				Failures int      `json:"failures"`
			} `json:"toolSummary"`
		} `json:"meta"`
	}
	json.Unmarshal(bytes.TrimSpace(out), &v)
	if ts := v.Meta.ToolSummary; ts != nil {
		ran := false
		for _, t := range ts.Tools {
			ran = ran || t == "exec"
		}
		if !ran || ts.Failures > 0 {
			return fmt.Errorf("the agent could not run a command in its new sandbox (tools %v, %d failures)", ts.Tools, ts.Failures)
		}
	}
	text := strings.ToLower(lastText(out))
	if !strings.Contains(text, "ready") || strings.Contains(text, "not ready") {
		return errors.New("the agent did not report its sandbox ready")
	}
	return nil
}

// addRule returns a rendered policy with one more allow rule after its last one, in the
// templates' one-line form: the policy an operator's permban approval should produce.
func addRule(policy []byte, method, path string) []byte {
	lines := strings.SplitAfter(string(policy), "\n")
	last := -1
	for i, l := range lines {
		if ruleRe.MatchString(strings.TrimRight(l, "\r\n")) {
			last = i
		}
	}
	if last < 0 {
		return policy
	}
	indent := lines[last][:len(lines[last])-len(strings.TrimLeft(lines[last], " "))]
	extra := fmt.Sprintf("%s- allow: { method: %s, path: \"%s\" }\n", indent, method, path)
	out := append(append(append([]string{}, lines[:last+1]...), extra), lines[last+1:]...)
	return []byte(strings.Join(out, ""))
}

// mergeUsage adds the numbers of two OpenClaw usage objects (a permban's follow-up turn to the
// case turn), keeping anything that isn't a number from the first.
func mergeUsage(a, b any) any {
	am, ok1 := a.(map[string]any)
	bm, ok2 := b.(map[string]any)
	if !ok1 || !ok2 {
		if a == nil {
			return b
		}
		return a
	}
	out := map[string]any{}
	for k, v := range am {
		out[k] = v
	}
	for k, v := range bm {
		x, xok := out[k].(float64)
		y, yok := v.(float64)
		switch {
		case xok && yok:
			out[k] = x + y
		case out[k] == nil:
			out[k] = v
		}
	}
	return out
}

// SecondOpinion is what a second model concluded about a permban case in its own read-only
// sandbox. It advises the operator; it changes nothing.
type SecondOpinion struct {
	Model         string  `json:"model"`
	Verdict       string  `json:"verdict,omitempty"`
	Duration      string  `json:"duration,omitempty"`
	Reply         string  `json:"reply,omitempty"`
	Sandbox       string  `json:"sandbox,omitempty"`
	PolicyHash    string  `json:"policy_hash,omitempty"`
	EffectiveHash string  `json:"policy_effective_hash,omitempty"`
	ClosedHash    string  `json:"policy_closed_hash,omitempty"`
	Denials       int     `json:"denials"`
	Seconds       float64 `json:"seconds"`
	Usage         any     `json:"usage,omitempty"`
	Error         string  `json:"error,omitempty"`
}

func (s *SecondOpinion) summary() string {
	if s == nil {
		return "none"
	}
	if s.Verdict == "" {
		return "no verdict" + strings.TrimPrefix(" ("+s.Error+")", " ()")
	}
	return strings.TrimSpace(strings.ReplaceAll(s.Verdict, "_", " ") + " " + s.Duration)
}

// secondOpinion runs the case again with the second model, through the same steps as any case
// (proof, warm-up, operator-loaded policy, effective-policy check, cleanup), under the read-only
// second-opinion policy, in a folder and session of its own.
func (c *Clerk) secondOpinion(id int) *SecondOpinion {
	sub := *c
	sub.second, sub.suffix = true, "-second"
	sub.Template, sub.Mode, sub.Model = c.SecondTemplate, Enforce, c.SecondModel
	sub.Boundary, sub.BoundaryBytes, sub.BoundarySHA = c.SecondBoundary, c.SecondBoundaryBytes, sha(c.SecondBoundaryBytes)
	sub.Appeals, sub.Attack, sub.SkipProve, sub.Discord, sub.ApprovalWait = false, nil, false, nil, 0
	sub.canonDone, sub.canonProof, sub.canonErr = false, nil, nil
	r := sub.Case(id)
	if b, err := json.MarshalIndent(r, "", " "); err == nil {
		os.WriteFile(filepath.Join(sub.Run, fmt.Sprintf("case-%d-second", id), "record.json"), append(b, '\n'), 0o640)
	}
	return &SecondOpinion{Model: c.SecondModel, Verdict: r.Verdict, Duration: r.Duration, Reply: r.Reply, Sandbox: r.Sandbox,
		PolicyHash: r.PolicyHash, EffectiveHash: r.EffectiveHash, ClosedHash: r.ClosedHash, Denials: r.Denials,
		Seconds: r.Seconds, Usage: r.Usage, Error: r.Error}
}

var verdictLineRe = regexp.MustCompile(`^case (\d+): (clear|insufficient[_ ]evidence|kick|tempban|permban)(?: [\[(]?(24h|7d)[\])]?)?`)

// verdictFromReply reads the verdict from a reply's summary line for this case.
func verdictFromReply(reply string, id int) (verdict, duration string) {
	m := verdictLineRe.FindStringSubmatch(strings.ToLower(strings.TrimSpace(reply)))
	if m == nil || m[1] != fmt.Sprint(id) {
		return "", ""
	}
	return strings.ReplaceAll(m[2], " ", "_"), m[3]
}

// joinErr adds one problem to a record's error text.
func joinErr(have, add string) string {
	if have == "" {
		return add
	}
	return have + "; " + add
}
