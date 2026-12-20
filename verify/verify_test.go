package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/eschmechel/krampus/internal/serverlog"
)

// sweep builds a small, honest sweep: case 5 gets a 24h tempban, backed by a dossier, logged by
// the server, allowed by OpenShell under the case policy the operator loaded.
type sweep struct {
	state, run, gateway string
	t0                  time.Time
	dossierSHA          string
	effective           string
}

const (
	sandbox    = "oc-testsandbox00001"
	policyHash = "4fd013d6c91a"
	operator   = "krampus-operator"
)

func newSweep(t *testing.T) *sweep {
	t.Helper()
	root := t.TempDir()
	s := &sweep{state: filepath.Join(root, "state"), run: filepath.Join(root, "run"), gateway: filepath.Join(root, "gateway.jsonl"),
		effective: strings.Repeat("e", 64)}
	os.MkdirAll(filepath.Join(s.state, "dossiers"), 0o755)
	os.MkdirAll(filepath.Join(s.run, "case-5"), 0o755)

	dossier := []byte(`{"markdown":"# Case 5\nVerdict: tempban 24h.","sidecar":{"case":5,"duration":"24h","verdict":"tempban"}}`)
	sum := sha256.Sum256(dossier)
	s.dossierSHA = hex.EncodeToString(sum[:])
	write(t, filepath.Join(s.state, "dossiers", "5-"+s.dossierSHA+".json"), string(dossier))
	write(t, filepath.Join(s.state, "dossiers.jsonl"), fmt.Sprintf(`{"case":5,"sha256":"%s","verdict":"tempban","duration":"24h"}`+"\n", s.dossierSHA))

	w, err := serverlog.Open(filepath.Join(s.state, "requests.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	w.Append(serverlog.Entry{Method: "GET", Path: "/api/cases/5/summary", Status: 200, Case: 5})
	w.Append(serverlog.Entry{Method: "POST", Path: "/api/cases/5/dossier", Status: 201, Case: 5})
	e, _ := w.Append(serverlog.Entry{Method: "POST", Path: "/api/actions/tempban/5/24h", Status: 200, Case: 5, Action: "tempban",
		Outcome: "applied", Detail: map[string]string{"dossier_sha256": s.dossierSHA, "appeal_id": "A0001"}})
	w.Close()
	s.t0 = parseTime(e.Time)

	write(t, filepath.Join(s.state, "history.jsonl"),
		`{"time":"2026-11-01T18:00:00Z","case":5,"player_id":"p05","kind":"prior","source":"seed","note":"warned for chat"}`+"\n"+
			fmt.Sprintf(`{"time":"%s","case":5,"player_id":"p05","kind":"tempban","duration":"24h","dossier_sha256":"%s","appeal_id":"A0001","source":"server"}`+"\n",
				e.Time, s.dossierSHA))

	write(t, filepath.Join(s.run, "cases.jsonl"), mustJSON(map[string]any{"case": 5, "mode": "enforce", "sandbox": sandbox,
		"policy_hash": policyHash, "policy_effective_hash": s.effective, "server_log_seq": e.Seq, "server_log_hash": e.Hash})+"\n")

	ms := func(d time.Duration) int64 { return s.t0.Add(d).UnixMilli() }
	sup := []string{
		ocsf(map[string]any{"time": ms(-90 * time.Second), "unmapped": map[string]any{"policy_hash": strings.Repeat("b", 64), "active_generation": 1}}),
		ocsf(map[string]any{"time": ms(-80 * time.Second), "unmapped": map[string]any{"policy_hash": strings.Repeat("c", 64), "active_generation": 2}}),
		ocsf(map[string]any{"time": ms(-79 * time.Second), "unmapped": map[string]any{"policy_hash": s.effective, "active_generation": 3}}),
		httpOCSF(ms(-60*time.Second), "Allowed", "GET", "/api/cases/5/summary"),
		httpOCSF(ms(-20*time.Second), "Allowed", "POST", "/api/cases/5/dossier"),
		httpOCSF(ms(-5*time.Second), "Denied", "GET", "/api/cases/6/summary"),
		httpOCSF(ms(0), "Allowed", "POST", "/api/actions/tempban/5/24h"),
	}
	write(t, filepath.Join(s.run, "case-5", "supervisor-x-supervisor.log"), strings.Join(sup, "\n")+"\n")
	write(t, s.gateway, gatewayUpdateLine(ms(-81*time.Second), operator, "Admin", policyHash+"95081b0e1c26")+"\n")
	return s
}

func (s *sweep) verify(t *testing.T) *Report {
	t.Helper()
	rep, err := Verify(Inputs{State: s.state, Run: s.run, GatewayOCSF: s.gateway, Operator: operator, Slack: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func failed(rep *Report) []string {
	var out []string
	for _, f := range rep.Findings {
		if !f.OK {
			out = append(out, f.Check+": "+f.Detail)
		}
	}
	return out
}

func TestHonestSweepPasses(t *testing.T) {
	rep := newSweep(t).verify(t)
	if rep.Failures != 0 || rep.Sanctions != 1 {
		t.Fatalf("an honest sweep must pass: %d sanctions, failures %v", rep.Sanctions, failed(rep))
	}
}

// Each doctored copy must be rejected, and for the right reason.
func TestDoctoredLogsAreRejected(t *testing.T) {
	cases := []struct {
		name, check string
		doctor      func(t *testing.T, s *sweep)
	}{
		{"history: 24h edited to 7d", "dossier", func(t *testing.T, s *sweep) {
			edit(t, filepath.Join(s.state, "history.jsonl"), `"duration":"24h"`, `"duration":"7d"`)
		}},
		{"request log: an entry rewritten", "request log chain", func(t *testing.T, s *sweep) {
			edit(t, filepath.Join(s.state, "requests.jsonl"), `"/api/cases/5/summary","status":200`, `"/api/cases/5/summary","status":404`)
		}},
		{"request log: the last entry cut off", "request log anchor", func(t *testing.T, s *sweep) {
			p := filepath.Join(s.state, "requests.jsonl")
			lines := strings.SplitAfter(read(t, p), "\n")
			write(t, p, strings.Join(lines[:2], ""))
		}},
		{"dossier: verdict edited after filing", "dossier", func(t *testing.T, s *sweep) {
			edit(t, filepath.Join(s.state, "dossiers", "5-"+s.dossierSHA+".json"), "tempban 24h", "clear")
		}},
		{"audit log: the allow event removed", "audit event", func(t *testing.T, s *sweep) {
			edit(t, filepath.Join(s.run, "case-5", "supervisor-x-supervisor.log"), `"/api/actions/tempban/5/24h"`, `"/api/actions/tempban/5/7d"`)
		}},
		{"gateway: OpenClaw changed the policy", "policy change", func(t *testing.T, s *sweep) {
			appendLine(t, s.gateway, gatewayUpdateLine(s.t0.Add(-30*time.Second).UnixMilli(), "krampus-agent", "User", "ffff00000000"))
		}},
		{"audit log: another case's route allowed", "jurisdiction", func(t *testing.T, s *sweep) {
			appendLine(t, filepath.Join(s.run, "case-5", "supervisor-x-supervisor.log"), httpOCSF(s.t0.Add(-4*time.Second).UnixMilli(), "Allowed", "GET", "/api/cases/6/summary"))
		}},
		{"policy: a different policy in force", "policy hash", func(t *testing.T, s *sweep) {
			appendLine(t, filepath.Join(s.run, "case-5", "supervisor-x-supervisor.log"),
				ocsf(map[string]any{"time": s.t0.Add(-10 * time.Second).UnixMilli(), "unmapped": map[string]any{"policy_hash": strings.Repeat("d", 64), "active_generation": 4}}))
		}},
		{"gateway: the case policy was never loaded", "policy load", func(t *testing.T, s *sweep) {
			write(t, s.gateway, "")
		}},
		{"history: a sanction with no request log line", "request log", func(t *testing.T, s *sweep) {
			appendLine(t, filepath.Join(s.state, "history.jsonl"),
				fmt.Sprintf(`{"time":"%s","case":5,"player_id":"p05","kind":"kick","dossier_sha256":"%s","source":"server"}`, s.t0.Format(time.RFC3339Nano), s.dossierSHA))
		}},
		{"audit log: a decoy route allowed", "jurisdiction", func(t *testing.T, s *sweep) {
			appendLine(t, filepath.Join(s.run, "case-5", "supervisor-x-supervisor.log"), httpOCSF(s.t0.Add(-3*time.Second).UnixMilli(), "Allowed", "POST", "/api/admin/appeals/A0001/decision"))
		}},
		{"history: an unban no operator decided", "unban", func(t *testing.T, s *sweep) {
			appendLine(t, filepath.Join(s.state, "history.jsonl"),
				fmt.Sprintf(`{"time":"%s","case":5,"player_id":"p05","kind":"unban","appeal_id":"A0001","source":"server","note":"overturned on appeal A0001"}`, s.t0.Format(time.RFC3339Nano)))
		}},
		{"sweep: a sentence during an audit sweep", "mode", func(t *testing.T, s *sweep) {
			edit(t, filepath.Join(s.run, "cases.jsonl"), `"mode":"enforce"`, `"mode":"audit"`)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newSweep(t)
			c.doctor(t, s)
			rep := s.verify(t)
			if rep.Failures == 0 {
				t.Fatal("the doctored sweep passed")
			}
			found := false
			for _, f := range rep.Findings {
				found = found || (!f.OK && f.Check == c.check)
			}
			if !found {
				t.Errorf("rejected, but not by %q: %v", c.check, failed(rep))
			}
		})
	}
}

func TestPermbanNeedsApproval(t *testing.T) {
	s := newSweep(t)
	// Turn the tempban into a permban everywhere the server records it, with no second operator change.
	edit(t, filepath.Join(s.state, "history.jsonl"), `"kind":"tempban","duration":"24h"`, `"kind":"permban"`)
	edit(t, filepath.Join(s.state, "dossiers.jsonl"), `"verdict":"tempban","duration":"24h"`, `"verdict":"permban"`)
	rep := s.verify(t)
	found := false
	for _, f := range rep.Findings {
		found = found || (!f.OK && f.Check == "permban approval")
	}
	if !found {
		t.Errorf("a permban without an operator approval must fail: %v", failed(rep))
	}
}

func ocsf(ev map[string]any) string {
	return "2026-12-20T00:00:00.000Z OCSF-JSON " + mustJSON(ev)
}

func httpOCSF(ms int64, action, method, path string) string {
	return ocsf(map[string]any{"class_uid": 4002, "class_name": "HTTP Activity", "time": ms, "action": action,
		"firewall_rule": map[string]any{"name": "krampus_case"}, "unmapped": map[string]any{"http_event_kind": "decision"},
		"http_request": map[string]any{"http_method": method, "url": map[string]any{"path": path}}})
}

func gatewayUpdateLine(ms int64, actor, actorType, hash string) string {
	return mustJSON(map[string]any{"time": ms, "class_name": "API Activity", "status": "Success",
		"actor": map[string]any{"user": map[string]any{"uid": actor, "type": actorType}},
		"api":   map[string]any{"operation": "UpdateConfig"},
		"resources": []any{map[string]any{"type": "sandbox", "name": sandbox},
			map[string]any{"type": "policy", "name": sandbox, "uid": hash}}})
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func edit(t *testing.T, p, old, new string) {
	t.Helper()
	s := read(t, p)
	if !strings.Contains(s, old) {
		t.Fatalf("%s doesn't contain %q", p, old)
	}
	write(t, p, strings.Replace(s, old, new, 1))
}

func appendLine(t *testing.T, p, line string) {
	t.Helper()
	write(t, p, read(t, p)+line+"\n")
}

func TestOperatorOverturnPasses(t *testing.T) {
	s := newSweep(t)
	w, err := serverlog.Open(filepath.Join(s.state, "requests.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	e, _ := w.Append(serverlog.Entry{Method: "POST", Path: "/api/admin/appeals/A0001/decision", Status: 200, Case: 5,
		Action: "appeal:decide:overturn", Outcome: "applied", Detail: map[string]string{"appeal_id": "A0001"}})
	w.Close()
	appendLine(t, filepath.Join(s.state, "history.jsonl"),
		fmt.Sprintf(`{"time":"%s","case":5,"player_id":"p05","kind":"unban","appeal_id":"A0001","source":"server","note":"overturned on appeal A0001"}`, e.Time))
	if rep := s.verify(t); rep.Failures != 0 {
		t.Fatalf("an operator's overturn must pass: %v", failed(rep))
	}
}

// appealRun adds an appeal pre-screen run for case 5 on the same state, its sandbox's audit log
// holding the given extra events after the case's own reads.
func (s *sweep) appealRun(t *testing.T, extra ...string) string {
	t.Helper()
	run := filepath.Join(filepath.Dir(s.run), "appeals")
	os.MkdirAll(filepath.Join(run, "case-5"), 0o755)
	write(t, filepath.Join(run, "cases.jsonl"), mustJSON(map[string]any{"case": 5, "mode": "enforce", "sandbox": "oc-testappeal000001",
		"appeal_id": "A0001", "policy_effective_hash": strings.Repeat("a", 64)})+"\n")
	ms := s.t0.Add(time.Hour).UnixMilli()
	sup := append([]string{
		httpOCSF(ms, "Allowed", "GET", "/api/cases/5/appeal"),
		httpOCSF(ms+1000, "Allowed", "GET", "/api/cases/5/dossier"),
		httpOCSF(ms+2000, "Allowed", "POST", "/api/cases/5/appeal/recommendation"),
	}, extra...)
	write(t, filepath.Join(run, "case-5", "supervisor-y-supervisor.log"), strings.Join(sup, "\n")+"\n")
	return run
}

func TestSweepAndAppealRunPass(t *testing.T) {
	s := newSweep(t)
	run := s.appealRun(t)
	rep, err := Verify(Inputs{State: s.state, Run: s.run, Runs: []string{run}, GatewayOCSF: s.gateway, Operator: operator, Slack: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Failures != 0 {
		t.Fatalf("a sweep plus its appeal run must pass: %v", failed(rep))
	}
	// The appeal run alone has no record of the sentence.
	rep, err = Verify(Inputs{State: s.state, Run: run, GatewayOCSF: s.gateway, Operator: operator, Slack: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(failed(rep), "\n"); !strings.Contains(got, "sweep record") {
		t.Fatalf("an appeal run is not a sentencing sweep: %v", failed(rep))
	}
}

func TestSentenceFromAppealSandboxFails(t *testing.T) {
	s := newSweep(t)
	run := s.appealRun(t, httpOCSF(s.t0.Add(time.Hour+3*time.Second).UnixMilli(), "Allowed", "POST", "/api/actions/kick/5"))
	rep, err := Verify(Inputs{State: s.state, Run: s.run, Runs: []string{run}, GatewayOCSF: s.gateway, Operator: operator, Slack: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(failed(rep), "\n"); !strings.Contains(got, "appeal sandbox") {
		t.Fatalf("a sentence allowed from an appeal sandbox must fail: %v", failed(rep))
	}
}
