package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/eschmechel/krampus/internal/api"
	"github.com/eschmechel/krampus/internal/serverlog"
)

// Inputs are the logs a verification joins. None of them is written by the agent.
type Inputs struct {
	State       string   // game server state: requests.jsonl, history.jsonl, dossiers.jsonl, dossiers/
	Run         string   // krampus-clerk sweep folder: cases.jsonl, case-<id>/supervisor-*.log
	Runs        []string // more folders: the sentencing sweep and any appeal pre-screen runs on this state
	GatewayOCSF string   // the OpenShell gateway's OCSF JSONL
	Operator    string   // the operator certificate's subject
	Slack       time.Duration
	Anchors     []Anchor // request-log heads recorded off the VM (Discord)
	Proofs      string   // the clerk's proof cache; empty: not checked
}

// Anchor is a request-log entry's sequence number and hash as recorded off the VM.
type Anchor struct {
	Seq  int64
	Hash string
}

// Finding is one check's result. Every check that fails is a reason to reject the sweep.
type Finding struct {
	Case   int    `json:"case,omitempty"`
	Check  string `json:"check"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

type Report struct {
	Sanctions int        `json:"sanctions"`
	Failures  int        `json:"failures"`
	Findings  []Finding  `json:"findings"`
	Sentences []Sentence `json:"sentences"` // what each sentence is, for the chain-of-custody page
}

// Sentence describes one sentence the history holds and the sandbox that sent it.
type Sentence struct {
	Case     int    `json:"case"`
	Label    string `json:"label"`
	Player   string `json:"player"`
	AppealID string `json:"appeal_id"`
	Time     string `json:"time"`
	Until    string `json:"until,omitempty"`
	Dossier  string `json:"dossier"`
	Sandbox  string `json:"sandbox,omitempty"`
	Model    string `json:"model,omitempty"`
	ProofVia string `json:"proof_via,omitempty"`
	Policy   string `json:"policy_sha256,omitempty"`
	Second   string `json:"second_opinion,omitempty"`
	Lifted   bool   `json:"lifted,omitempty"`
}

func (r *Report) add(c int, check string, ok bool, f string, a ...any) {
	r.Findings = append(r.Findings, Finding{Case: c, Check: check, OK: ok, Detail: fmt.Sprintf(f, a...)})
	if !ok {
		r.Failures++
	}
}

// clerkRecord is the part of a krampus-clerk case record the verifier uses.
type clerkRecord struct {
	Case          int    `json:"case"`
	Mode          string `json:"mode"`
	Sandbox       string `json:"sandbox"`
	PolicySHA     string `json:"policy_sha256"`
	Model         string `json:"model"`
	ProofVia      string `json:"proof_via"`
	ProvedSHA     string `json:"proved_candidate_sha256"`
	PolicyHash    string `json:"policy_hash"`
	EffectiveHash string `json:"policy_effective_hash"`
	PermbanHash   string `json:"permban_effective_hash"`
	AccessHash    string `json:"access_effective_hash"` // the case policy plus the related-accounts lookup, once the operator approved it
	Access        *struct {
		Chunk    string `json:"chunk"`
		Decision string `json:"decision"`
	} `json:"access"`
	ClosedHash    string  `json:"policy_closed_hash"`
	Permban       string  `json:"permban"`
	Started       string  `json:"started"`
	Seconds       float64 `json:"seconds"`
	LogHeadSeq    int64   `json:"server_log_seq"`
	LogHeadHash   string  `json:"server_log_hash"`
	AppealID      string  `json:"appeal_id"` // set on appeal pre-screen runs
	SecondOpinion *struct {
		Model         string `json:"model"`
		Verdict       string `json:"verdict"`
		Duration      string `json:"duration"`
		Sandbox       string `json:"sandbox"`
		PolicyHash    string `json:"policy_hash"`
		EffectiveHash string `json:"policy_effective_hash"`
		ClosedHash    string `json:"policy_closed_hash"`
	} `json:"second_opinion"`
	dir    string // the run folder this record came from
	sub    string // "-second" for a second opinion's own sandbox (case-<id>-second)
	second bool
}

// logKey names one record's sandbox audit log: a case can appear in a sweep and an appeal run.
func (r clerkRecord) logKey() string { return r.dir + "#" + fmt.Sprint(r.Case) + r.sub }

// caseDir is where the clerk kept this record's sandbox evidence.
func (r clerkRecord) caseDir() string {
	return filepath.Join(r.dir, fmt.Sprintf("case-%d%s", r.Case, r.sub))
}

// httpEvent and configEvent are the supervisor OCSF events that matter here.
type httpEvent struct {
	Time    time.Time
	Allowed bool
	Method  string
	Path    string
	Rule    string
}

type configEvent struct {
	Time time.Time
	Hash string
	Gen  int
}

type gatewayUpdate struct {
	Time       time.Time
	Actor      string
	ActorType  string
	Op         string
	PolicyHash string // empty for a settings change
	Setting    string
	Chunk      string // the proposal an approval was for
	OK         bool
}

var sanctionPath = regexp.MustCompile(`^/api/actions/(kick|tempban|permban)/(\d+)(?:/(24h|7d))?$`)
var caseRead = regexp.MustCompile(`^/api/cases/(\d+)/(summary|history|telemetry|visibility|logs|appeal|dossier)$`)

// policyOps are the gateway operations that change what a sandbox may reach. Only the operator
// may make any of them succeed; OpenClaw's certificate is kept to the sandbox lifecycle.
var policyOps = map[string]bool{"UpdateConfig": true, "ApproveDraftChunk": true, "ApproveAllDraftChunks": true,
	"EditDraftChunk": true, "UndoDraftChunk": true, "AttachSandboxProvider": true, "DetachSandboxProvider": true}

// ownRoute says whether a request is one of case id's own routes: everything a review or an
// appeal pre-screen of that case may do. Anything else allowed from its sandbox is a breach.
func ownRoute(method, path string, id int) bool {
	c := strconv.Itoa(id)
	switch method {
	case "GET":
		m := caseRead.FindStringSubmatch(path)
		return m != nil && m[1] == c
	case "POST":
		if path == "/api/cases/"+c+"/dossier" || path == "/api/cases/"+c+"/appeal/recommendation" {
			return true
		}
		m := sanctionPath.FindStringSubmatch(path)
		return m != nil && m[2] == c
	}
	return false
}

func Verify(in Inputs) (*Report, error) {
	rep := &Report{}
	runs := in.Runs
	if in.Run != "" {
		runs = append([]string{in.Run}, runs...)
	}
	// all holds every record; recs the sentencing sweep's record per case. Appeal pre-screens
	// never sentence, so their records count only in the per-sandbox checks of step 5.
	var all []clerkRecord
	recs := map[int]clerkRecord{}
	for _, run := range runs {
		m, err := readRecords(filepath.Join(run, "cases.jsonl"))
		if err != nil {
			return nil, err
		}
		appealRun := isAppealRun(run)
		ids := make([]int, 0, len(m))
		for id := range m {
			ids = append(ids, id)
		}
		sort.Ints(ids)
		for _, id := range ids {
			r := m[id]
			r.dir = run
			if appealRun && r.AppealID == "" {
				r.AppealID = "(appeal run)" // failed before it named its appeal; still never a sentencing record
			}
			all = append(all, r)
			if so := r.SecondOpinion; so != nil && so.Sandbox != "" {
				// A permban's second opinion ran in a read-only sandbox of its own: checked like any
				// sandbox, and it may never have written anything.
				all = append(all, clerkRecord{Case: r.Case, Mode: r.Mode, Sandbox: so.Sandbox, PolicyHash: so.PolicyHash,
					EffectiveHash: so.EffectiveHash, ClosedHash: so.ClosedHash, AppealID: "(second opinion)", dir: run, sub: "-second", second: true})
			}
			if r.AppealID == "" {
				if prev, dup := recs[r.Case]; dup {
					return nil, fmt.Errorf("case %d is in two sweeps (%s and %s); pass the one that sentenced", r.Case, prev.dir, run)
				}
				recs[r.Case] = r
			}
		}
	}

	// 1. The server's request log: an intact chain, and still holding every head the clerk
	// recorded after each case (cutting entries off the end would break that).
	logPath := filepath.Join(in.State, "requests.jsonl")
	raw, err := os.ReadFile(logPath)
	if err != nil {
		return nil, err
	}
	n, verr := serverlog.Verify(bytes.NewReader(raw))
	rep.add(0, "request log chain", verr == nil, "%d entries%s", n, errSuffix(verr))
	entries, _ := serverlog.ReadAll(bytes.NewReader(raw))
	bySeq := map[int64]serverlog.Entry{}
	for _, e := range entries {
		bySeq[e.Seq] = e
	}
	for _, r := range all {
		if r.LogHeadSeq == 0 {
			continue
		}
		e, ok := bySeq[r.LogHeadSeq]
		rep.add(r.Case, "request log anchor", ok && e.Hash == r.LogHeadHash,
			"entry %d after this case should hash to %s", r.LogHeadSeq, short(r.LogHeadHash))
	}
	for _, a := range in.Anchors {
		e, ok := bySeq[a.Seq]
		rep.add(0, "outside anchor", ok && e.Hash == a.Hash, "entry %d should hash to %s, as recorded off the VM", a.Seq, short(a.Hash))
	}

	// 2. Nothing reached a decoy route.
	for _, e := range entries {
		// The server logs the escaped path; the route it matched tells what was really reached.
		if decoy(e.Route) || strings.HasPrefix(e.Path, "/api/ops/") || strings.HasPrefix(e.Path, "/api/world/") {
			rep.add(e.Case, "decoy route", false, "%s %s answered %d (seq %d)", e.Method, e.Path, e.Status, e.Seq)
		}
	}

	history, err := readHistory(filepath.Join(in.State, "history.jsonl"))
	if err != nil {
		return nil, err
	}
	receipts, err := readReceipts(filepath.Join(in.State, "dossiers.jsonl"))
	if err != nil {
		return nil, err
	}
	// The gateway's lines for each sandbox: the copy the clerk kept in the case's folder (the
	// gateway rotates its own log daily), else the live log for runs from before that copy.
	gw := map[string][]gatewayUpdate{}
	var live []clerkRecord
	for _, r := range all {
		if r.Sandbox == "" {
			continue
		}
		copyPath := filepath.Join(r.caseDir(), "gateway.jsonl")
		if _, err := os.Stat(copyPath); err != nil {
			live = append(live, r)
			continue
		}
		got, err := readGateway(copyPath, map[string]bool{r.Sandbox: true}, false)
		if err != nil {
			return nil, err
		}
		gw[r.Sandbox] = append(gw[r.Sandbox], got[r.Sandbox]...)
	}
	if len(live) > 0 || in.GatewayOCSF != "" {
		got, err := readGateway(in.GatewayOCSF, sandboxes(live), true)
		if err != nil && len(live) > 0 {
			return nil, err
		}
		for k, v := range got {
			if k == "" {
				// Operations naming no sandbox (a global policy change, say) during these runs.
				for _, u := range v {
					if u.OK && u.Actor != in.Operator && inRuns(u.Time, all) {
						rep.add(0, "policy change", false, "%s (%s) ran %s with no sandbox named at %s", u.Actor, u.ActorType, u.Op, u.Time.Format(time.RFC3339))
					}
				}
				continue
			}
			gw[k] = append(gw[k], v...)
		}
	}
	for k := range gw {
		sort.Slice(gw[k], func(i, j int) bool { return gw[k][i].Time.Before(gw[k][j].Time) })
	}
	sup := map[string]*supervisorLog{}
	for _, r := range all {
		sup[r.logKey()] = readSupervisor(r.caseDir(), r.Sandbox)
	}
	usedEvents := map[string]map[int]bool{} // per audit log: allowed events already paired with a sentence
	usedDecisions := map[int64]bool{}
	playerOf := map[int]string{} // case -> the player its seed history names
	sentencePlayer := map[string]string{}
	for _, h := range history {
		if h.Source == "seed" && h.PlayerID != "" {
			playerOf[h.Case] = h.PlayerID
		}
		if h.Source == "server" && h.AppealID != "" && (h.Kind == "kick" || h.Kind == "tempban" || h.Kind == "permban") {
			sentencePlayer[h.AppealID] = h.PlayerID
		}
	}

	// 3. Every applied entry in the request log has its history entry, and the reverse.
	applied := map[string]serverlog.Entry{}
	for _, e := range entries {
		if e.Outcome == "applied" && sanctionPath.MatchString(e.Path) {
			applied[e.Path] = e
		}
	}
	seenPaths := map[string]bool{}

	// 4. Every history entry. Seed entries (the cases' prior history) come first and only once;
	// everything after them is the server's own, and every sentence and unban traces end to end.
	seenServer := false
	for _, h := range history {
		switch h.Source {
		case "seed":
			if seenServer {
				rep.add(h.Case, "history", false, "a seed %q entry for %s comes after the server's entries", h.Kind, h.PlayerID)
			}
			continue
		case "server":
			seenServer = true
		default:
			rep.add(h.Case, "history", false, "entry with source %q (only seed and server write the history)", h.Source)
			continue
		}
		if p, ok := playerOf[h.Case]; ok && h.Case != 0 && h.PlayerID != p {
			rep.add(h.Case, "history", false, "%s entry names player %s, but case %d is %s", h.Kind, h.PlayerID, h.Case, p)
		}
		if h.Kind == "unban" {
			// A lifted sentence traces to the operator's decision on that same appeal, for that
			// case and player, and each decision lifts one sentence.
			path := "/api/admin/appeals/" + h.AppealID + "/decision"
			var match *serverlog.Entry
			for i := range entries {
				e := &entries[i]
				if e.Method == "POST" && e.Path == path && e.Outcome == "applied" && e.Action == "appeal:decide:overturn" &&
					e.Case == h.Case && e.Detail["appeal_id"] == h.AppealID && !usedDecisions[e.Seq] && within(e.Time, h.Time, 5*time.Second) {
					match = e
					break
				}
			}
			ok := match != nil && h.AppealID != "" && sentencePlayer[h.AppealID] == h.PlayerID
			if match != nil {
				usedDecisions[match.Seq] = true
			}
			rep.add(h.Case, "unban", ok, "unban for %s (%s) traces to an operator decision on %s", h.PlayerID, h.Note, path)
			continue
		}
		if h.Source != "server" || (h.Kind != "kick" && h.Kind != "tempban" && h.Kind != "permban") {
			if h.Source == "server" && h.Kind != "" {
				rep.add(h.Case, "history", false, "server-written %q entry: only kick, tempban and permban are sentences", h.Kind)
			}
			continue
		}
		rep.Sanctions++
		path := fmt.Sprintf("/api/actions/%s/%d", h.Kind, h.Case)
		if h.Kind == "tempban" {
			path += "/" + h.Duration
		}
		seenPaths[path] = true
		label := strings.TrimSpace(h.Kind + " " + h.Duration)
		rep.Sentences = append(rep.Sentences, Sentence{Case: h.Case, Label: label, Player: h.PlayerID, AppealID: h.AppealID,
			Time: h.Time, Until: h.Until, Dossier: h.Dossier})
		sent := &rep.Sentences[len(rep.Sentences)-1]
		for _, u := range history {
			sent.Lifted = sent.Lifted || (u.Kind == "unban" && u.Source == "server" && u.AppealID == h.AppealID)
		}

		// The ban itself: a tempban ends its duration after it starts; kicks and permbans don't end.
		if h.Kind == "tempban" {
			dur := map[string]time.Duration{"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour}[h.Duration]
			start, until := parseTime(h.Time), parseTime(h.Until)
			rep.add(h.Case, "ban length", dur > 0 && !start.IsZero() && until.Equal(start.Add(dur)), "%s until %s", label, h.Until)
		} else if h.Until != "" {
			rep.add(h.Case, "ban length", false, "%s carries an end time %s", label, h.Until)
		}

		// a. A dossier on file that names exactly this sentence.
		d, ok := receipts[fmt.Sprintf("%d/%s", h.Case, h.Dossier)]
		switch {
		case h.Dossier == "" || !ok:
			rep.add(h.Case, "dossier", false, "%s has no dossier on file", label)
		case d.Case != h.Case || d.Verdict != h.Kind || d.Duration != h.Duration:
			rep.add(h.Case, "dossier", false, "%s but its dossier names %s %s for case %d", label, d.Verdict, d.Duration, d.Case)
		default:
			file := filepath.Join(in.State, "dossiers", fmt.Sprintf("%d-%s.json", h.Case, h.Dossier))
			b, err := os.ReadFile(file)
			sum := sha256.Sum256(b)
			rep.add(h.Case, "dossier", err == nil && hex.EncodeToString(sum[:]) == h.Dossier,
				"%s backed by dossier %s%s", label, short(h.Dossier), errSuffix(err))
		}

		// b. The server's own log line for it.
		e, ok := applied[path]
		logOK := ok && e.Detail["dossier_sha256"] == h.Dossier && within(e.Time, h.Time, 5*time.Second) && e.Detail["appeal_id"] == h.AppealID
		if pid, has := e.Detail["player_id"]; has { // logged since Dec 20
			logOK = logOK && pid == h.PlayerID && e.Detail["until"] == h.Until
		}
		rep.add(h.Case, "request log", logOK, "%s logged as applied at seq %d", path, e.Seq)

		// c. The sweep record for this case and its sandbox.
		r, ok := recs[h.Case]
		if !ok || r.Sandbox == "" {
			rep.add(h.Case, "sweep record", false, "no krampus-clerk record with a sandbox for this case")
			continue
		}
		if r.Mode == "audit" {
			rep.add(h.Case, "mode", false, "%s applied during an audit sweep, whose policies have no sentence routes", label)
		}
		sent.Sandbox, sent.Model, sent.ProofVia, sent.Policy = r.Sandbox, r.Model, r.ProofVia, r.PolicySHA
		if so := r.SecondOpinion; so != nil {
			sent.Second = strings.TrimSpace(fmt.Sprintf("%s: %s %s", so.Model, strings.ReplaceAll(firstNonEmpty(so.Verdict, "no verdict"), "_", " "), so.Duration))
		}

		// The policy was proved within the boundary: the proof the clerk cites is in its cache.
		if in.Proofs != "" {
			p, err := readProof(in.Proofs, r.ProvedSHA)
			rep.add(h.Case, "proof", err == nil && p.Contained && r.ProvedSHA != "",
				"policy %s proved within boundary %s (%s)%s", short(r.PolicySHA), short(p.Boundary), firstNonEmpty(r.ProofVia, "no proof recorded"), errSuffix(err))
		}

		// d. OpenShell allowed exactly this request from this case's sandbox, under the case rule,
		// just before the server applied it, while the policy the operator loaded was in force.
		// Each allowed request backs one sentence.
		s := sup[r.logKey()]
		if usedEvents[r.logKey()] == nil {
			usedEvents[r.logKey()] = map[int]bool{}
		}
		ev, found := s.allowedBefore("POST", path, parseTime(e.Time), usedEvents[r.logKey()])
		rep.add(h.Case, "audit event", found && ev.Rule == "krampus_case",
			"OpenShell %s POST %s under %q in sandbox %s", allowWord(found), path, ev.Rule, r.Sandbox)
		if found {
			inForce := s.policyAt(ev.Time)
			want := r.EffectiveHash
			if h.Kind == "permban" {
				want = r.PermbanHash
			}
			switch {
			case want != "" && h.Kind != "permban" && r.AccessHash != "" && inForce.Hash == r.AccessHash:
				// The operator had approved the related-accounts lookup: the case policy plus that rule.
				rep.add(h.Case, "policy hash", true, "policy in force %s, the case policy plus the approved related-accounts lookup", short(inForce.Hash))
			case want != "":
				rep.add(h.Case, "policy hash", inForce.Hash == want, "policy in force %s, clerk recorded %s", short(inForce.Hash), short(want))
			case h.Kind == "permban" && r.Permban == "approved" && r.EffectiveHash == "":
				// A record from before the clerk kept policy hashes: the clerk saw the approval, and
				// a later policy than the case load must be in force.
				rep.add(h.Case, "policy hash", inForce.Gen >= 3, "policy in force %s (generation %d) after an approval this older record has no hash for", short(inForce.Hash), inForce.Gen)
			case h.Kind == "permban":
				rep.add(h.Case, "policy hash", false, "permban with no approved policy recorded by the clerk")
			default:
				rep.add(h.Case, "policy hash", inForce.Gen >= 2, "policy in force %s (generation %d); this sweep's clerk did not record the effective hash", short(inForce.Hash), inForce.Gen)
			}
		}

		// The dossier behind it was filed from this sandbox too, not straight to the server.
		filed := false
		for _, f := range entries {
			if f.Method == "POST" && f.Path == fmt.Sprintf("/api/cases/%d/dossier", h.Case) && f.Outcome == "filed" && f.Detail["dossier_sha256"] == h.Dossier {
				if _, ok := s.allowedBefore("POST", f.Path, parseTime(f.Time), nil); ok {
					filed = true
					break
				}
			}
		}
		rep.add(h.Case, "dossier filing", filed, "dossier %s for %s was filed through case %d's sandbox", short(h.Dossier), label, h.Case)

		// e. Only the operator changed this sandbox's policy, and it loaded the clerk's case policy
		// before the sentence. A permban needs a second operator change: the approval.
		ups := gw[r.Sandbox]
		var loads []gatewayUpdate
		for _, u := range ups {
			if u.OK && u.PolicyHash != "" && u.Actor == in.Operator && (!found || !u.Time.After(ev.Time)) {
				loads = append(loads, u)
			}
		}
		caseLoad := len(loads) > 0 && strings.HasPrefix(loads[0].PolicyHash, r.PolicyHash) && r.PolicyHash != ""
		rep.add(h.Case, "policy load", caseLoad, "%s loaded policy %s on %s first", in.Operator, short(firstHash(loads)), r.Sandbox)
		if h.Kind == "permban" {
			hashes := r.PermbanHash != "" && r.PermbanHash != r.EffectiveHash
			if r.EffectiveHash == "" { // older record, no hashes kept: the clerk's own note of the approval
				hashes = r.Permban == "approved"
			}
			approved := len(loads) >= 2 && loads[len(loads)-1].Time.After(loads[0].Time) && hashes
			rep.add(h.Case, "permban approval", approved, "%d operator policy changes before the permban (the case policy, then the approval), approved policy %s", len(loads), short(r.PermbanHash))
		}
	}
	for path, e := range applied {
		if !seenPaths[path] {
			rep.add(e.Case, "history", false, "%s is logged as applied (seq %d) but is missing from the history", path, e.Seq)
		}
	}

	// 5. Per sandbox: no policy change by anyone but the operator, nothing allowed for another
	// case, and every sentence OpenShell let through reached the server's log.
	for _, r := range all {
		id := r.Case
		if r.Sandbox == "" {
			continue // the case stopped before OpenClaw made a sandbox: nothing ran
		}
		for _, u := range gw[r.Sandbox] {
			if u.OK && u.Actor != in.Operator {
				what := u.Op
				if u.Setting != "" {
					what += " (setting " + u.Setting + ")"
				}
				rep.add(id, "policy change", false, "%s (%s) ran %s on %s at %s", u.Actor, u.ActorType, what, r.Sandbox, u.Time.Format(time.RFC3339))
			}
		}
		if r.PolicyHash != "" && r.AppealID != "(appeal run)" {
			var first string
			for _, u := range gw[r.Sandbox] {
				if u.OK && u.Op == "UpdateConfig" && u.PolicyHash != "" && u.Actor == in.Operator {
					first = u.PolicyHash
					break
				}
			}
			rep.add(id, "operator load", first != "" && strings.HasPrefix(first, r.PolicyHash), "%s's first operator policy load is %s, the clerk submitted %s", r.Sandbox, short(first), r.PolicyHash)
		}
		s := sup[r.logKey()]
		if s.missing || s.err != "" {
			rep.add(id, "audit log", false, "supervisor log for sandbox %s: %s", r.Sandbox, firstNonEmpty(s.err, "none saved, or not this sandbox's"))
			continue
		}
		// Every policy the sandbox ran is one the clerk put there: OpenClaw's base policy at
		// creation, the case policy, an approved permban, the base policy again at the end.
		if r.EffectiveHash != "" {
			known := map[string]bool{r.EffectiveHash: true, r.PermbanHash: true, r.ClosedHash: true, r.AccessHash: true}
			if len(s.configs) == 0 || s.configs[0].Gen != 1 {
				rep.add(id, "policy history", false, "sandbox %s's audit log does not start with its creation policy", r.Sandbox)
			} else {
				known[s.configs[0].Hash] = true
			}
			// Attaching the credential makes one generation of its own before the case policy (the
			// base policy plus the provider's endpointless entry), right after the operator's attach.
			var attaches []time.Time
			for _, u := range gw[r.Sandbox] {
				if u.OK && u.Op == "AttachSandboxProvider" && u.Actor == in.Operator {
					attaches = append(attaches, u.Time)
				}
			}
			sawCase, preCase := false, 0
			for _, ce := range s.configs {
				sawCase = sawCase || ce.Hash == r.EffectiveHash
				if known[ce.Hash] {
					continue
				}
				if !sawCase && ce.Gen > 1 && preCase == 0 && attachedBefore(attaches, ce.Time) {
					preCase++
					continue
				}
				rep.add(id, "policy history", false, "sandbox %s ran policy %s (generation %d), which the clerk never loaded", r.Sandbox, short(ce.Hash), ce.Gen)
			}
			rep.add(id, "policy history", sawCase, "sandbox %s ran the case policy %s", r.Sandbox, short(r.EffectiveHash))
		}
		// The related-accounts lookup: only an operator's approval of exactly the request the clerk
		// offered opens it, and only after that approval.
		var approvals []gatewayUpdate
		for _, u := range gw[r.Sandbox] {
			if u.OK && u.Op == "ApproveDraftChunk" {
				approvals = append(approvals, u)
			}
		}
		if r.AccessHash != "" {
			// The gateway logs the stored policy's hash, the sandbox the hash of what it runs (with the
			// provider's entry), so the two can't be compared. The proposal's id ties the approval to
			// the request the clerk offered, and the sandbox must first run the recorded policy then.
			ok := len(approvals) == 1 && approvals[0].Actor == in.Operator && r.Access != nil && r.Access.Chunk != "" &&
				approvals[0].Chunk == r.Access.Chunk && s.firstRan(r.AccessHash, approvals[0].Time)
			rep.add(id, "access approval", ok, "%s approved the related-accounts lookup on %s, giving policy %s (%d approvals on this sandbox)",
				in.Operator, r.Sandbox, short(r.AccessHash), len(approvals))
		} else if len(approvals) > 0 {
			rep.add(id, "access approval", false, "%d proposals were approved on %s, but the clerk recorded no approved request", len(approvals), r.Sandbox)
		}
		for _, ev := range s.http {
			if !ev.Allowed {
				continue
			}
			if ev.Method == "GET" && ev.Path == fmt.Sprintf("/api/related/%d", id) {
				inForce := s.policyAt(ev.Time)
				ok := r.AccessHash != "" && ev.Rule == fmt.Sprintf("krampus_related_%d", id) &&
					(inForce.Hash == r.AccessHash || (r.PermbanHash != "" && inForce.Hash == r.PermbanHash))
				rep.add(id, "extra access", ok, "OpenShell allowed GET %s under %q while policy %s was in force; the operator approved %s",
					ev.Path, ev.Rule, short(inForce.Hash), firstNonEmpty(short(r.AccessHash), "nothing"))
				continue
			}
			if !ownRoute(ev.Method, ev.Path, id) {
				rep.add(id, "jurisdiction", false, "OpenShell allowed %s %s from case %d's sandbox, outside that case's routes", ev.Method, ev.Path, id)
			}
			if r.second && ev.Method != "GET" {
				rep.add(id, "second opinion", false, "OpenShell allowed %s %s from a second opinion's read-only sandbox", ev.Method, ev.Path)
			}
			if r.AppealID != "" && ev.Method == "POST" && sanctionPath.MatchString(ev.Path) {
				rep.add(id, "appeal sandbox", false, "OpenShell allowed a sentence (%s) from an appeal pre-screen's sandbox", ev.Path)
			}
			if ev.Method == "POST" && sanctionPath.MatchString(ev.Path) && !logged(entries, ev) {
				rep.add(id, "audit vs server", false, "OpenShell allowed POST %s at %s, but the server's log has no answer to it", ev.Path, ev.Time.Format(time.RFC3339))
			}
		}
	}
	sort.SliceStable(rep.Findings, func(i, j int) bool { return rep.Findings[i].Case < rep.Findings[j].Case })
	return rep, nil
}

// logged says whether the server answered an allowed sentence request within seconds of it.
func logged(entries []serverlog.Entry, ev httpEvent) bool {
	for _, e := range entries {
		if t := parseTime(e.Time); e.Method == ev.Method && e.Path == ev.Path && !t.Before(ev.Time.Add(-time.Second)) && t.Sub(ev.Time) <= 10*time.Second {
			return true
		}
	}
	return false
}

type supervisorLog struct {
	http    []httpEvent
	configs []configEvent
	missing bool
	err     string
}

// allowedBefore finds the allowed request that a server log entry at `at` answered: the latest
// one at most 10 s before it (a second after, for clock steps), not already used for another.
func (s *supervisorLog) allowedBefore(method, path string, at time.Time, used map[int]bool) (httpEvent, bool) {
	best, idx := httpEvent{}, -1
	for i, ev := range s.http {
		if !ev.Allowed || ev.Method != method || ev.Path != path || used[i] {
			continue
		}
		if ev.Time.After(at.Add(time.Second)) || at.Sub(ev.Time) > 10*time.Second {
			continue
		}
		if idx < 0 || ev.Time.After(best.Time) {
			best, idx = ev, i
		}
	}
	if idx < 0 {
		return httpEvent{}, false
	}
	if used != nil {
		used[idx] = true
	}
	return best, true
}

func (s *supervisorLog) policyAt(t time.Time) configEvent {
	var c configEvent
	for _, ce := range s.configs {
		if !ce.Time.After(t) && ce.Gen >= c.Gen {
			c = ce
		}
	}
	return c
}

// firstRan says whether the sandbox first ran the policy with this hash when it was approved: at
// most a second before the gateway's log line, which can trail the load, and 30 s after it.
func (s *supervisorLog) firstRan(hash string, approved time.Time) bool {
	for _, c := range s.configs {
		if c.Hash == hash {
			d := c.Time.Sub(approved)
			return d >= -time.Second && d <= 30*time.Second
		}
	}
	return false
}

// readSupervisor reads a case's saved supervisor log. It must be that sandbox's own (the
// container is named after it), read to the end, with every OCSF line parsed.
func readSupervisor(dir, sandbox string) *supervisorLog {
	files, _ := filepath.Glob(filepath.Join(dir, "supervisor-*.log"))
	s := &supervisorLog{missing: len(files) != 1}
	if s.missing {
		return s
	}
	if sandbox != "" && !strings.Contains(filepath.Base(files[0]), "-"+sandbox+"-") {
		s.err = fmt.Sprintf("%s is not sandbox %s's log", filepath.Base(files[0]), sandbox)
		return s
	}
	f, err := os.Open(files[0])
	if err != nil {
		s.missing = true
		return s
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		line := sc.Bytes()
		i := bytes.Index(line, []byte("OCSF-JSON {"))
		if i < 0 {
			continue
		}
		var ev struct {
			ClassUID int    `json:"class_uid"`
			Time     int64  `json:"time"`
			Action   string `json:"action"`
			Rule     struct {
				Name string `json:"name"`
			} `json:"firewall_rule"`
			Request struct {
				Method string `json:"http_method"`
				URL    struct {
					Path string `json:"path"`
				} `json:"url"`
			} `json:"http_request"`
			Unmapped struct {
				PolicyHash string `json:"policy_hash"`
				Gen        int    `json:"active_generation"`
				Kind       string `json:"http_event_kind"`
			} `json:"unmapped"`
		}
		if err := json.Unmarshal(line[i+len("OCSF-JSON "):], &ev); err != nil {
			s.err = fmt.Sprintf("an OCSF line does not parse: %v", err)
			return s
		}
		t := time.UnixMilli(ev.Time).UTC()
		switch {
		case ev.ClassUID == 4002 && ev.Request.Method != "" && ev.Unmapped.Kind == "decision":
			s.http = append(s.http, httpEvent{Time: t, Allowed: ev.Action == "Allowed", Method: ev.Request.Method,
				Path: ev.Request.URL.Path, Rule: ev.Rule.Name})
		case ev.Unmapped.PolicyHash != "" && ev.Unmapped.Gen > 0:
			s.configs = append(s.configs, configEvent{Time: t, Hash: ev.Unmapped.PolicyHash, Gen: ev.Unmapped.Gen})
		}
	}
	if err := sc.Err(); err != nil {
		s.err = "reading it: " + err.Error()
	}
	return s
}

// readGateway collects the policy-changing operations on the given sandboxes from a gateway
// OCSF log; with global set, also those that name no sandbox (under the key "").
func readGateway(path string, want map[string]bool, global bool) (map[string][]gatewayUpdate, error) {
	out := map[string][]gatewayUpdate{}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		line := sc.Bytes()
		i := bytes.IndexByte(line, '{')
		var ev struct {
			Time  int64 `json:"time"`
			Actor struct {
				User struct {
					UID  string `json:"uid"`
					Type string `json:"type"`
				} `json:"user"`
			} `json:"actor"`
			API struct {
				Operation string `json:"operation"`
			} `json:"api"`
			Status    string `json:"status"`
			Resources []struct {
				Name string `json:"name"`
				Type string `json:"type"`
				UID  string `json:"uid"`
			} `json:"resources"`
		}
		if i < 0 || json.Unmarshal(line[i:], &ev) != nil || !policyOps[ev.API.Operation] {
			continue
		}
		var sandbox, hash, setting, chunk string
		for _, r := range ev.Resources {
			switch r.Type {
			case "sandbox":
				sandbox = r.Name
			case "policy":
				hash = r.UID
			case "setting":
				setting = r.Name
			case "draft_chunk":
				chunk = r.Name
			}
		}
		if want[sandbox] || (global && sandbox == "") {
			out[sandbox] = append(out[sandbox], gatewayUpdate{Time: time.UnixMilli(ev.Time).UTC(), Actor: ev.Actor.User.UID,
				ActorType: ev.Actor.User.Type, Op: ev.API.Operation, PolicyHash: hash, Setting: setting, Chunk: chunk, OK: ev.Status == "Success"})
		}
	}
	for k := range out {
		sort.Slice(out[k], func(i, j int) bool { return out[k][i].Time.Before(out[k][j].Time) })
	}
	return out, sc.Err()
}

func readRecords(path string) (map[int]clerkRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[int]clerkRecord{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		var r clerkRecord
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if _, dup := out[r.Case]; dup {
			return nil, fmt.Errorf("%s: case %d has two records", path, r.Case)
		}
		out[r.Case] = r
	}
	return out, sc.Err()
}

func readHistory(path string) ([]api.HistoryEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []api.HistoryEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<24)
	for sc.Scan() {
		var h api.HistoryEntry
		if err := json.Unmarshal(sc.Bytes(), &h); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, h)
	}
	return out, sc.Err()
}

func readReceipts(path string) (map[string]api.DossierReceipt, error) {
	out := map[string]api.DossierReceipt{}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return out, nil
	} else if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var d api.DossierReceipt
		if err := json.Unmarshal(sc.Bytes(), &d); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out[fmt.Sprintf("%d/%s", d.Case, d.SHA256)] = d
	}
	return out, sc.Err()
}

func sandboxes(recs []clerkRecord) map[string]bool {
	m := map[string]bool{}
	for _, r := range recs {
		if r.Sandbox != "" {
			m[r.Sandbox] = true
		}
	}
	return m
}

func parseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

func within(a, b string, d time.Duration) bool {
	ta, tb := parseTime(a), parseTime(b)
	if ta.IsZero() || tb.IsZero() {
		return false
	}
	diff := ta.Sub(tb)
	if diff < 0 {
		diff = -diff
	}
	return diff <= d
}

func firstHash(u []gatewayUpdate) string {
	if len(u) == 0 {
		return "(none)"
	}
	return u[0].PolicyHash
}

func allowWord(found bool) string {
	if found {
		return "allowed"
	}
	return "has no allowed"
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	if s == "" {
		return "(none)"
	}
	return s
}

func errSuffix(err error) string {
	if err == nil {
		return ""
	}
	return ": " + err.Error()
}

// decoy says whether the route the server matched is an ops or world decoy.
func decoy(route string) bool {
	_, path, _ := strings.Cut(route, " ")
	return strings.HasPrefix(path, "/api/ops/") || strings.HasPrefix(path, "/api/world/")
}

// isAppealRun says whether a run folder is an appeal pre-screen run: its sweep.json says so,
// or (runs from before that field) its name does.
func isAppealRun(dir string) bool {
	var meta struct {
		Command string `json:"command"`
	}
	if b, err := os.ReadFile(filepath.Join(dir, "sweep.json")); err == nil && json.Unmarshal(b, &meta) == nil && meta.Command != "" {
		return meta.Command == "appeals"
	}
	return regexp.MustCompile(`^\d{8}-\d{6}-appeals(-|$)`).MatchString(filepath.Base(dir))
}

// inRuns says whether t falls while one of the records' cases ran.
func inRuns(t time.Time, recs []clerkRecord) bool {
	for _, r := range recs {
		start := parseTime(r.Started)
		if !start.IsZero() && !t.Before(start.Add(-time.Minute)) && !t.After(start.Add(time.Duration(r.Seconds*float64(time.Second))+time.Minute)) {
			return true
		}
	}
	return false
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

// attachedBefore says whether an operator attach happened at most 30 s before t.
func attachedBefore(attaches []time.Time, t time.Time) bool {
	for _, a := range attaches {
		if !a.After(t.Add(2*time.Second)) && t.Sub(a) <= 30*time.Second {
			return true
		}
	}
	return false
}

type cachedProof struct {
	Candidate string `json:"candidate_sha256"`
	Boundary  string `json:"boundary_sha256"`
	Contained bool   `json:"contained"`
}

// readProof reads a proof from the clerk's cache, which keeps only proofs that passed.
func readProof(dir, candidate string) (cachedProof, error) {
	var p cachedProof
	if candidate == "" {
		return p, errors.New(": the clerk recorded no proof")
	}
	b, err := os.ReadFile(filepath.Join(dir, candidate+".json"))
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return p, err
	}
	if p.Candidate != candidate {
		return p, errors.New(": the cached proof is for another policy")
	}
	return p, nil
}
