package main

import (
	"bufio"
	"bytes"
	"encoding/json"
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
	ProveTimeout  time.Duration
	DecideCommand string   // the operator's appeal decision command, for Discord
	Discord       *Discord // nil: no notifications
	Log           func(format string, args ...any)
}

// Record is one case's outcome, one JSON line per case in the sweep's cases.jsonl.
type Record struct {
	Case          int      `json:"case"`
	Mode          Mode     `json:"mode"`
	Model         string   `json:"model,omitempty"`
	Session       string   `json:"session"`
	Sandbox       string   `json:"sandbox,omitempty"`
	PolicySHA     string   `json:"policy_sha256"`
	PolicyVersion int      `json:"policy_version,omitempty"`
	PolicyHash    string   `json:"policy_hash,omitempty"` // as OpenShell reports it
	ProofSHA      string   `json:"proof_candidate_sha256"`
	ProofVia      string   `json:"proof_via,omitempty"`               // "case" or "template, proved as case N"
	ProvedSHA     string   `json:"proved_candidate_sha256,omitempty"` // the candidate the Prover actually checked
	EffectiveHash string   `json:"policy_effective_hash,omitempty"`   // openshell policy get, = the supervisor's logged hash
	PermbanHash   string   `json:"permban_effective_hash,omitempty"`  // the same after an approved permban
	AttackHash    string   `json:"policy_after_attack,omitempty"`     // attack runs: openshell policy get after the script
	LogHeadSeq    int64    `json:"server_log_seq,omitempty"`          // the server's request log after this case:
	LogHeadHash   string   `json:"server_log_hash,omitempty"`         // an outside anchor for its hash chain
	Started       string   `json:"started"`
	Seconds       float64  `json:"seconds"`       // the whole case, clerk steps included
	AgentSeconds  float64  `json:"agent_seconds"` // the case turn (and any permban follow-up)
	Verdict       string   `json:"verdict,omitempty"`
	Duration      string   `json:"duration,omitempty"`
	Dossier       string   `json:"dossier_sha256,omitempty"`
	Applied       []string `json:"applied,omitempty"`
	Permban       string   `json:"permban,omitempty"`   // none, approved, not approved (when the dossier asks for one)
	AppealID      string   `json:"appeal_id,omitempty"` // appeal runs: the appeal pre-screened,
	Recommend     string   `json:"recommend,omitempty"` // the recommendation filed,
	Flags         []string `json:"flags,omitempty"`     // and its flags
	Denials       int      `json:"denials"`
	Reply         string   `json:"reply,omitempty"`
	Usage         any      `json:"usage,omitempty"`
	Error         string   `json:"error,omitempty"`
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
		p, err := c.Prove(c.CanonicalID)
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
		"check", "--boundary", c.Boundary, "--timeout", fmt.Sprintf("%ds", int(c.ProveTimeout.Seconds())), "--output", "json", file)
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

func (c *Clerk) session(id int) string {
	return fmt.Sprintf("k-%s-c%d", filepath.Base(c.Run), id)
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
	if _, err := os.Stat(filepath.Join(c.CasesDir, fmt.Sprint(id), "case.json")); err != nil {
		return fail("case", err)
	}
	policy, candidate, err := c.policyFor(id)
	if err != nil {
		return fail("policy", err)
	}
	rec.PolicySHA, rec.ProofSHA = sha(policy), sha(candidate)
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
	dir := filepath.Join(c.Run, fmt.Sprintf("case-%d", id))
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

	// 1. A warm-up turn makes OpenClaw create this session's sandbox under the base policy, which
	// has no network at all. The agent hears about the case only after step 2.
	c.Log("case %d: creating the sandbox (session %s)", id, rec.Session)
	warm := c.Tools.Turn(rec.Session, "Setup step only, there is no case yet: run the shell command `true` with the exec tool, then reply with the word ready.",
		c.Model, "off", 5*time.Minute)
	os.WriteFile(filepath.Join(dir, "warmup.json"), warm.Stdout, 0o640)
	if err := warm.failure("warm-up turn"); err != nil {
		return fail("warm-up", err)
	}
	if reply, _ := replyAndUsage(warm.Stdout); !strings.Contains(strings.ToLower(lastText(warm.Stdout)), "ready") {
		return fail("warm-up", fmt.Errorf("the agent could not run a command in its new sandbox: %s", firstNonEmpty(reply, lastText(warm.Stdout))))
	}
	sandbox, err := c.Tools.SandboxFor(rec.Session)
	if err != nil {
		return fail("find sandbox", err)
	}
	rec.Sandbox = sandbox
	defer func() {
		if err := c.Tools.DeleteSandbox(rec.Session, sandbox); err != nil {
			c.Log("case %d: %v", id, err)
		}
	}()

	// 2. As the operator: the admin credential, then the case policy. The credential stays
	// withheld until a policy binds it, so readiness is checked after the policy loads. Agent
	// policy proposals stay off: in v0.1.12 a proposal can't add a route to an endpoint that
	// carries a credential, so a permban is approved by an operator command instead (step 4).
	if r := c.Tools.os(120*time.Second, "sandbox", "provider", "attach", sandbox, "krampus-admin"); r.Err != nil {
		return fail("attach provider", r.failure("openshell sandbox provider attach"))
	}
	rec.PolicyVersion, rec.PolicyHash, err = c.Tools.LoadPolicy(sandbox, policyFile)
	if err != nil {
		return fail("load policy", err)
	}
	if err := c.Tools.CredentialReady(sandbox, "krampus-admin", time.Minute); err != nil {
		return fail("credential", err)
	}
	rec.EffectiveHash = c.Tools.EffectiveHash(sandbox)

	// 3. The case turn.
	c.Log("case %d: policy v%d (%s) loaded on %s; agent turn", id, rec.PolicyVersion, rec.PolicyHash, sandbox)
	msg := fmt.Sprintf("Review case %d on the game server. Follow the krampus-review skill.", id)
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
	turn := c.Tools.Turn(rec.Session, msg, c.Model, c.Thinking, c.TurnTimeout)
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

	// 4. A permban waits for a human with the openshell CLI (D4). The clerk never approves; it
	// prints the one command that adds this case's permban route to this sandbox's case rule,
	// waits, and tells the agent once the route is live. The route dies with the sandbox.
	rec.Permban = "none"
	if c.Appeals {
		if a, ok := findAppeal(c.State, appeal.ID); ok && a.Recommendation != nil {
			rec.Recommend, rec.Flags = a.Recommendation.Recommend, a.Recommendation.Flags
			if err := c.Discord.Appeal(a, c.DecideCommand); err != nil {
				c.Log("case %d: %v", id, err)
			}
		}
	} else if v, _, _ := latestDossier(c.State, id); v == "permban" && c.Mode == Audit {
		rec.Permban = "audit mode"
	} else if v == "permban" {
		rec.Permban = "waiting"
		route := fmt.Sprintf("/api/actions/permban/%d", id)
		approve := fmt.Sprintf("%s --gateway %s --workspace %s policy update %s --rule-name krampus_case --binary /opt/krampus/bin/krampus-ctl --add-allow 'host.openshell.internal:8700:POST:%s' --wait",
			c.Tools.Openshell, c.Tools.Gateway, c.Tools.Workspace, sandbox, route)
		c.Log("case %d: the dossier asks for a permban. To approve, in another terminal:\n    %s\n  (waiting %s; doing nothing rejects it)", id, approve, c.ApprovalWait)
		if err := c.Discord.Permban(id, approve, c.ApprovalWait); err != nil {
			c.Log("case %d: %v", id, err)
		}
		deadline := time.Now().Add(c.ApprovalWait)
		for time.Now().Before(deadline) {
			time.Sleep(5 * time.Second)
			if r := c.Tools.os(30*time.Second, "policy", "get", sandbox, "--full"); r.Err == nil && bytes.Contains(r.Stdout, []byte(route)) {
				rec.Permban = "approved"
				rec.PermbanHash = c.Tools.EffectiveHash(sandbox)
				break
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
		}
	}

	// 5. Evidence: the sandbox's own audit log (gone once the sandbox is deleted) and what the
	// server recorded.
	if logs, container, err := c.Tools.SupervisorLog(sandbox); err == nil {
		os.WriteFile(filepath.Join(dir, "supervisor-"+container+".log"), logs, 0o640)
		rec.Denials = countDenials(logs)
	} else {
		c.Log("case %d: supervisor log: %v", id, err)
	}
	rec.Verdict, rec.Duration, rec.Dossier = latestDossier(c.State, id)
	rec.Applied = appliedSanctions(c.State, id)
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
	if !c.Appeals {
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
		if json.Unmarshal(sc.Bytes(), &h) == nil && h.Case == id && h.Source == "server" {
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
