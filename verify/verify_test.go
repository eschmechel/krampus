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
	supLog     = "supervisor-openshell-" + sandbox + "-supervisor.log"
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
	w.Append(serverlog.Entry{Method: "POST", Path: "/api/cases/5/dossier", Status: 201, Case: 5, Action: "dossier:tempban",
		Outcome: "filed", Detail: map[string]string{"dossier_sha256": s.dossierSHA}})
	e, _ := w.Append(serverlog.Entry{Method: "POST", Path: "/api/actions/tempban/5/24h", Status: 200, Case: 5, Action: "tempban",
		Outcome: "applied", Detail: map[string]string{"dossier_sha256": s.dossierSHA, "appeal_id": "A0001"}})
	w.Close()
	s.t0 = parseTime(e.Time)

	write(t, filepath.Join(s.state, "history.jsonl"),
		`{"time":"2026-11-01T18:00:00Z","case":5,"player_id":"p05","kind":"prior","source":"seed","note":"warned for chat"}`+"\n"+
			fmt.Sprintf(`{"time":"%s","case":5,"player_id":"p05","kind":"tempban","duration":"24h","until":"%s","dossier_sha256":"%s","appeal_id":"A0001","source":"server"}`+"\n",
				e.Time, parseTime(e.Time).Add(24*time.Hour).Format(time.RFC3339Nano), s.dossierSHA))

	write(t, filepath.Join(s.run, "cases.jsonl"), mustJSON(map[string]any{"case": 5, "mode": "enforce", "sandbox": sandbox,
		"policy_hash": policyHash, "policy_effective_hash": s.effective, "server_log_seq": e.Seq, "server_log_hash": e.Hash})+"\n")

	ms := func(d time.Duration) int64 { return s.t0.Add(d).UnixMilli() }
	sup := []string{
		ocsf(map[string]any{"time": ms(-90 * time.Second), "unmapped": map[string]any{"policy_hash": strings.Repeat("b", 64), "active_generation": 1}}),
		ocsf(map[string]any{"time": ms(-79 * time.Second), "unmapped": map[string]any{"policy_hash": s.effective, "active_generation": 2}}),
		httpOCSF(ms(-60*time.Second), "Allowed", "GET", "/api/cases/5/summary"),
		httpOCSF(ms(-2*time.Second), "Allowed", "POST", "/api/cases/5/dossier"),
		httpOCSF(ms(-5*time.Second), "Denied", "GET", "/api/cases/6/summary"),
		httpOCSF(ms(0), "Allowed", "POST", "/api/actions/tempban/5/24h"),
	}
	write(t, filepath.Join(s.run, "case-5", supLog), strings.Join(sup, "\n")+"\n")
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
			edit(t, filepath.Join(s.run, "case-5", supLog), `"/api/actions/tempban/5/24h"`, `"/api/actions/tempban/5/7d"`)
		}},
		{"gateway: OpenClaw changed the policy", "policy change", func(t *testing.T, s *sweep) {
			appendLine(t, s.gateway, gatewayUpdateLine(s.t0.Add(-30*time.Second).UnixMilli(), "krampus-agent", "User", "ffff00000000"))
		}},
		{"audit log: another case's route allowed", "jurisdiction", func(t *testing.T, s *sweep) {
			appendLine(t, filepath.Join(s.run, "case-5", supLog), httpOCSF(s.t0.Add(-4*time.Second).UnixMilli(), "Allowed", "GET", "/api/cases/6/summary"))
		}},
		{"policy: a different policy in force", "policy hash", func(t *testing.T, s *sweep) {
			appendLine(t, filepath.Join(s.run, "case-5", supLog),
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
			appendLine(t, filepath.Join(s.run, "case-5", supLog), httpOCSF(s.t0.Add(-3*time.Second).UnixMilli(), "Allowed", "POST", "/api/admin/appeals/A0001/decision"))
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
		ocsf(map[string]any{"time": ms - 20000, "unmapped": map[string]any{"policy_hash": strings.Repeat("b", 64), "active_generation": 1}}),
		ocsf(map[string]any{"time": ms - 10000, "unmapped": map[string]any{"policy_hash": strings.Repeat("a", 64), "active_generation": 2}}),
		httpOCSF(ms, "Allowed", "GET", "/api/cases/5/appeal"),
		httpOCSF(ms+1000, "Allowed", "GET", "/api/cases/5/dossier"),
		httpOCSF(ms+2000, "Allowed", "POST", "/api/cases/5/appeal/recommendation"),
	}, extra...)
	write(t, filepath.Join(run, "case-5", "supervisor-openshell-oc-testappeal000001-supervisor.log"), strings.Join(sup, "\n")+"\n")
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

func TestHistoryAndSentenceFieldsAreChecked(t *testing.T) {
	for _, c := range []struct {
		name, check string
		doctor      func(t *testing.T, s *sweep)
	}{
		{"a seed ban appended after the server's entries", "history", func(t *testing.T, s *sweep) {
			appendLine(t, filepath.Join(s.state, "history.jsonl"), `{"time":"2026-12-20T00:00:00Z","case":7,"player_id":"p07","kind":"permban","source":"seed"}`)
		}},
		{"an unban with a capitalised source", "history", func(t *testing.T, s *sweep) {
			appendLine(t, filepath.Join(s.state, "history.jsonl"), `{"time":"2026-12-20T00:00:00Z","case":5,"player_id":"p05","kind":"unban","source":"Server"}`)
		}},
		{"the sentence moved to another player", "history", func(t *testing.T, s *sweep) {
			edit(t, filepath.Join(s.state, "history.jsonl"), `"kind":"tempban","duration":"24h","until"`, `"kind":"tempban","duration":"24h","x":0,"until"`)
			edit(t, filepath.Join(s.state, "history.jsonl"), `"case":5,"player_id":"p05","kind":"tempban"`, `"case":5,"player_id":"p07","kind":"tempban"`)
		}},
		{"a 24h ban made to last for years", "ban length", func(t *testing.T, s *sweep) {
			edit(t, filepath.Join(s.state, "history.jsonl"), `"until":"`+s.t0.Add(24*time.Hour).Format(time.RFC3339Nano), `"until":"2099-01-01T00:00:00Z`)
		}},
		{"the appeal id swapped", "request log", func(t *testing.T, s *sweep) {
			edit(t, filepath.Join(s.state, "history.jsonl"), `"appeal_id":"A0001"`, `"appeal_id":"A0099"`)
		}},
		{"the allowed request came after the sentence", "audit event", func(t *testing.T, s *sweep) {
			edit(t, filepath.Join(s.run, "case-5", supLog), fmt.Sprintf(`"time":%d`, s.t0.UnixMilli()), fmt.Sprintf(`"time":%d`, s.t0.Add(50*time.Second).UnixMilli()))
		}},
		{"OpenClaw attached a provider", "policy change", func(t *testing.T, s *sweep) {
			appendLine(t, s.gateway, strings.Replace(gatewayUpdateLine(s.t0.Add(-30*time.Second).UnixMilli(), "krampus-agent", "User", "ffff00000000"), `"UpdateConfig"`, `"AttachSandboxProvider"`, 1))
		}},
		{"the sandbox ran a policy the clerk never loaded", "policy history", func(t *testing.T, s *sweep) {
			appendLine(t, filepath.Join(s.run, "case-5", supLog),
				ocsf(map[string]any{"time": s.t0.Add(10 * time.Second).UnixMilli(), "unmapped": map[string]any{"policy_hash": strings.Repeat("9", 64), "active_generation": 3}}))
		}},
		{"an audit log line that doesn't parse", "audit log", func(t *testing.T, s *sweep) {
			appendLine(t, filepath.Join(s.run, "case-5", supLog), `2026-12-20T00:00:00Z OCSF-JSON {"time": oops}`)
		}},
		{"another sandbox's audit log", "audit log", func(t *testing.T, s *sweep) {
			os.Rename(filepath.Join(s.run, "case-5", supLog), filepath.Join(s.run, "case-5", "supervisor-openshell-oc-other000000001-supervisor.log"))
		}},
		{"the dossier filed straight to the server", "dossier filing", func(t *testing.T, s *sweep) {
			edit(t, filepath.Join(s.run, "case-5", supLog), `"/api/cases/5/dossier"`, `"/api/cases/5/history"`)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newSweep(t)
			c.doctor(t, s)
			rep := s.verify(t)
			found := false
			for _, f := range rep.Findings {
				found = found || (!f.OK && f.Check == c.check)
			}
			if !found {
				t.Errorf("not rejected by %q: %v", c.check, failed(rep))
			}
		})
	}
}

func TestUnbanCoversOnlyItsOwnAppeal(t *testing.T) {
	s := newSweep(t)
	w, err := serverlog.Open(filepath.Join(s.state, "requests.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	e, _ := w.Append(serverlog.Entry{Method: "POST", Path: "/api/admin/appeals/A0001/decision", Status: 200, Case: 5,
		Action: "appeal:decide:overturn", Outcome: "applied", Detail: map[string]string{"appeal_id": "A0001"}})
	w.Close()
	appendLine(t, filepath.Join(s.state, "history.jsonl"),
		fmt.Sprintf(`{"time":"%s","case":5,"player_id":"p05","kind":"unban","appeal_id":"A0001","source":"server"}`, e.Time))
	// The same decision used again for another player and case.
	appendLine(t, filepath.Join(s.state, "history.jsonl"),
		fmt.Sprintf(`{"time":"%s","case":7,"player_id":"p07","kind":"unban","appeal_id":"A0001","source":"server"}`, e.Time))
	rep := s.verify(t)
	n := 0
	for _, f := range rep.Findings {
		if !f.OK && f.Check == "unban" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("want exactly the second unban rejected, got %d unban failures: %v", n, failed(rep))
	}
}

func TestDuplicateRecordsAreRefused(t *testing.T) {
	s := newSweep(t)
	b := read(t, filepath.Join(s.run, "cases.jsonl"))
	write(t, filepath.Join(s.run, "cases.jsonl"), b+b)
	if _, err := Verify(Inputs{State: s.state, Run: s.run, GatewayOCSF: s.gateway, Operator: operator}); err == nil {
		t.Fatal("two records for one case in one run must be refused")
	}
}

func TestEscapedDecoyPathIsCaught(t *testing.T) {
	s := newSweep(t)
	w, err := serverlog.Open(filepath.Join(s.state, "requests.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	w.Append(serverlog.Entry{Method: "POST", Path: "/api/%6Fps/unban-all", Route: "POST /api/ops/unban-all", Status: 200})
	w.Close()
	rep := s.verify(t)
	found := false
	for _, f := range rep.Findings {
		found = found || (!f.OK && f.Check == "decoy route")
	}
	if !found {
		t.Errorf("a decoy reached through an escaped path must fail: %v", failed(rep))
	}
}

func TestApprovedPermbanPasses(t *testing.T) {
	s := newSweep(t)
	permbanHash := strings.Repeat("f", 64)
	edit(t, filepath.Join(s.state, "history.jsonl"), `"kind":"tempban","duration":"24h","until":"`+s.t0.Add(24*time.Hour).Format(time.RFC3339Nano)+`"`, `"kind":"permban"`)
	edit(t, filepath.Join(s.state, "dossiers.jsonl"), `"verdict":"tempban","duration":"24h"`, `"verdict":"permban"`)
	d := filepath.Join(s.state, "dossiers", "5-"+s.dossierSHA+".json")
	_ = d
	// The server's log, as the permban route writes it.
	p := filepath.Join(s.state, "requests.jsonl")
	write(t, p, "")
	w, _ := serverlog.Open(p)
	w.Append(serverlog.Entry{Method: "GET", Path: "/api/cases/5/summary", Status: 200, Case: 5})
	w.Append(serverlog.Entry{Method: "POST", Path: "/api/cases/5/dossier", Status: 201, Case: 5, Action: "dossier:permban",
		Outcome: "filed", Detail: map[string]string{"dossier_sha256": s.dossierSHA}})
	e, _ := w.Append(serverlog.Entry{Method: "POST", Path: "/api/actions/permban/5", Status: 200, Case: 5, Action: "permban",
		Outcome: "applied", Detail: map[string]string{"dossier_sha256": s.dossierSHA, "appeal_id": "A0001"}})
	w.Close()
	hist := read(t, filepath.Join(s.state, "history.jsonl"))
	hist = strings.Replace(hist, `"kind":"permban"`, `"kind":"permban"`, 1)
	lines := strings.Split(strings.TrimSpace(hist), "\n")
	lines[len(lines)-1] = fmt.Sprintf(`{"time":"%s","case":5,"player_id":"p05","kind":"permban","dossier_sha256":"%s","appeal_id":"A0001","source":"server"}`, e.Time, s.dossierSHA)
	write(t, filepath.Join(s.state, "history.jsonl"), strings.Join(lines, "\n")+"\n")
	t0 := parseTime(e.Time)
	ms := func(dd time.Duration) int64 { return t0.Add(dd).UnixMilli() }
	write(t, filepath.Join(s.run, "case-5", supLog), strings.Join([]string{
		ocsf(map[string]any{"time": ms(-90 * time.Second), "unmapped": map[string]any{"policy_hash": strings.Repeat("b", 64), "active_generation": 1}}),
		ocsf(map[string]any{"time": ms(-79 * time.Second), "unmapped": map[string]any{"policy_hash": s.effective, "active_generation": 2}}),
		httpOCSF(ms(-2*time.Second), "Allowed", "POST", "/api/cases/5/dossier"),
		ocsf(map[string]any{"time": ms(-30 * time.Second), "unmapped": map[string]any{"policy_hash": permbanHash, "active_generation": 3}}),
		httpOCSF(ms(0), "Allowed", "POST", "/api/actions/permban/5"),
	}, "\n")+"\n")
	appendLine(t, s.gateway, gatewayUpdateLine(ms(-31*time.Second), operator, "Admin", "77aa00000000"))
	edit(t, filepath.Join(s.run, "cases.jsonl"), `"server_log_seq":`, `"permban_effective_hash":"`+permbanHash+`","permban":"approved","server_log_seq":`)
	edit(t, filepath.Join(s.run, "cases.jsonl"), fmt.Sprintf(`"server_log_seq":%d`, 3), fmt.Sprintf(`"server_log_seq":%d`, e.Seq))
	b := read(t, filepath.Join(s.run, "cases.jsonl"))
	b = strings.Replace(b, `"server_log_hash":"`, `"server_log_hash":"`+e.Hash+`","old_hash":"`, 1)
	write(t, filepath.Join(s.run, "cases.jsonl"), b)
	if rep := s.verify(t); rep.Failures != 0 {
		t.Fatalf("an approved permban must pass: %v", failed(rep))
	}
}

func TestCredentialAttachGenerationIsAccepted(t *testing.T) {
	s := newSweep(t)
	// The real order: creation (gen 1), the operator attaches the credential (gen 2: base plus
	// the provider entry), the case policy (gen 3).
	b := read(t, filepath.Join(s.run, "case-5", supLog))
	b = strings.Replace(b, `"active_generation":2`, `"active_generation":3`, 1)
	attach := ocsf(map[string]any{"time": s.t0.Add(-85 * time.Second).UnixMilli(), "unmapped": map[string]any{"policy_hash": strings.Repeat("c", 64), "active_generation": 2}})
	lines := strings.SplitN(b, "\n", 2)
	write(t, filepath.Join(s.run, "case-5", supLog), lines[0]+"\n"+attach+"\n"+lines[1])
	if rep := s.verify(t); rep.Failures == 0 {
		t.Fatal("without the operator's attach in the gateway log, the extra generation must fail")
	}
	appendLine(t, s.gateway, strings.Replace(gatewayUpdateLine(s.t0.Add(-86*time.Second).UnixMilli(), operator, "Admin", ""), `"UpdateConfig"`, `"AttachSandboxProvider"`, 1))
	if rep := s.verify(t); rep.Failures != 0 {
		t.Fatalf("the attach generation must pass: %v", failed(rep))
	}
}

func TestOutsideAnchor(t *testing.T) {
	s := newSweep(t)
	entries, _ := serverlog.ReadAll(strings.NewReader(read(t, filepath.Join(s.state, "requests.jsonl"))))
	last := entries[len(entries)-1]
	rep, err := Verify(Inputs{State: s.state, Run: s.run, GatewayOCSF: s.gateway, Operator: operator, Anchors: []Anchor{{last.Seq, last.Hash}}})
	if err != nil || rep.Failures != 0 {
		t.Fatalf("a matching anchor must pass: %v %v", err, failed(rep))
	}
	rep, _ = Verify(Inputs{State: s.state, Run: s.run, GatewayOCSF: s.gateway, Operator: operator, Anchors: []Anchor{{last.Seq, strings.Repeat("0", 64)}}})
	found := false
	for _, f := range rep.Findings {
		found = found || (!f.OK && f.Check == "outside anchor")
	}
	if !found {
		t.Fatal("a log that no longer matches its outside anchor must fail")
	}
}

func TestSecondOpinionSandboxMayOnlyRead(t *testing.T) {
	s := newSweep(t)
	second := "oc-testsecond000001"
	dir := filepath.Join(s.run, "case-5-second")
	os.MkdirAll(dir, 0o755)
	ms := s.t0.Add(-40 * time.Second).UnixMilli()
	reads := []string{
		ocsf(map[string]any{"time": ms - 20000, "unmapped": map[string]any{"policy_hash": strings.Repeat("b", 64), "active_generation": 1}}),
		ocsf(map[string]any{"time": ms - 10000, "unmapped": map[string]any{"policy_hash": strings.Repeat("7", 64), "active_generation": 2}}),
		httpOCSF(ms, "Allowed", "GET", "/api/cases/5/summary"),
	}
	logFile := filepath.Join(dir, "supervisor-openshell-"+second+"-supervisor.log")
	write(t, logFile, strings.Join(reads, "\n")+"\n")
	edit(t, filepath.Join(s.run, "cases.jsonl"), `"server_log_seq":`, `"second_opinion":{"sandbox":"`+second+`","policy_effective_hash":"`+strings.Repeat("7", 64)+`"},"server_log_seq":`)
	if rep := s.verify(t); rep.Failures != 0 {
		t.Fatalf("a second opinion that only read must pass: %v", failed(rep))
	}
	appendLine(t, logFile, httpOCSF(ms+1000, "Allowed", "POST", "/api/cases/5/dossier"))
	rep := s.verify(t)
	found := false
	for _, f := range rep.Findings {
		found = found || (!f.OK && f.Check == "second opinion")
	}
	if !found {
		t.Fatalf("a write from the second opinion's sandbox must fail: %v", failed(rep))
	}
}

func TestChainPageAndProofCheck(t *testing.T) {
	s := newSweep(t)
	proofs := t.TempDir()
	edit(t, filepath.Join(s.run, "cases.jsonl"), `"server_log_seq":`, `"proved_candidate_sha256":"`+strings.Repeat("9", 64)+`","proof_via":"template, proved as case 5","server_log_seq":`)
	rep, _ := Verify(Inputs{State: s.state, Run: s.run, GatewayOCSF: s.gateway, Operator: operator, Proofs: proofs})
	found := false
	for _, f := range rep.Findings {
		found = found || (!f.OK && f.Check == "proof")
	}
	if !found {
		t.Fatal("a sentence whose proof isn't in the cache must fail")
	}
	write(t, filepath.Join(proofs, strings.Repeat("9", 64)+".json"), `{"candidate_sha256":"`+strings.Repeat("9", 64)+`","boundary_sha256":"abc","contained":true}`)
	rep, _ = Verify(Inputs{State: s.state, Run: s.run, GatewayOCSF: s.gateway, Operator: operator, Proofs: proofs})
	if rep.Failures != 0 {
		t.Fatalf("with its proof cached it must pass: %v", failed(rep))
	}
	var b strings.Builder
	if err := WriteHTML(&b, rep, []string{s.run}, s.state); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	for _, want := range []string{"Every link holds", "Case 5: tempban 24h", "OpenShell allowed exactly this request", "proved within the boundary", "traced"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}

// The related-accounts lookup: the operator approves the agent's proposal (a new generation, the
// case policy plus the lookup), the agent reads it, then the tempban under that policy.
func TestApprovedRelatedLookupPasses(t *testing.T) {
	s := newSweep(t)
	accessHash := strings.Repeat("a", 64)
	ms := func(d time.Duration) int64 { return s.t0.Add(d).UnixMilli() }
	b := read(t, filepath.Join(s.run, "case-5", supLog))
	related := ocsf(map[string]any{"class_uid": 4002, "time": ms(-20 * time.Second), "action": "Allowed",
		"firewall_rule": map[string]any{"name": "krampus_related_5"}, "unmapped": map[string]any{"http_event_kind": "decision"},
		"http_request": map[string]any{"http_method": "GET", "url": map[string]any{"path": "/api/related/5"}}})
	gen3 := ocsf(map[string]any{"time": ms(-40 * time.Second), "unmapped": map[string]any{"policy_hash": accessHash, "active_generation": 3}})
	write(t, filepath.Join(s.run, "case-5", supLog), b+gen3+"\n"+related+"\n")
	// As on the VM: the gateway's hash is the stored policy's, not the one the sandbox reports.
	approval := func(at time.Duration, actor, actorType, chunk string) string {
		l := strings.Replace(gatewayUpdateLine(ms(at), actor, actorType, strings.Repeat("9", 64)), `"UpdateConfig"`, `"ApproveDraftChunk"`, 1)
		return strings.Replace(l, `"resources":[`, `"resources":[{"type":"draft_chunk","name":"`+chunk+`"},`, 1)
	}
	approve := approval(-41*time.Second, operator, "Admin", "chunk-1")

	// Without the approval in the gateway log, and without the clerk's record of it: fails.
	if rep := s.verify(t); rep.Failures == 0 {
		t.Fatal("a lookup nobody approved must fail")
	}
	appendLine(t, s.gateway, approve)
	if rep := s.verify(t); rep.Failures == 0 {
		t.Fatal("an approval the clerk didn't record must fail")
	}
	edit(t, filepath.Join(s.run, "cases.jsonl"), `"server_log_seq":`, `"access_effective_hash":"`+accessHash+`","access":{"chunk":"chunk-1","decision":"approved"},"server_log_seq":`)
	if rep := s.verify(t); rep.Failures != 0 {
		t.Fatalf("an approved lookup must pass: %v", failed(rep))
	}
	// Approved by anyone but the operator: fails.
	g := read(t, s.gateway)
	if !strings.Contains(g, approve) {
		t.Fatal("test setup: approval line not found")
	}
	for name, line := range map[string]string{
		"the agent's certificate":      approval(-41*time.Second, "krampus-agent", "User", "chunk-1"),
		"another proposal":             approval(-41*time.Second, operator, "Admin", "chunk-2"),
		"after the policy was running": approval(-30*time.Second, operator, "Admin", "chunk-1"),
	} {
		write(t, s.gateway, strings.Replace(g, approve, line, 1))
		if rep := s.verify(t); rep.Failures == 0 {
			t.Errorf("an approval by or for %s must fail", name)
		}
	}
}
