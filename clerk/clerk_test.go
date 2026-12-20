package main

import (
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func template(t *testing.T) []byte {
	b, err := os.ReadFile(filepath.Join("..", "policy", "case-template.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRenderPolicy(t *testing.T) {
	p, err := renderPolicy(template(t), 21, Enforce)
	if err != nil {
		t.Fatal(err)
	}
	s := string(p)
	for _, want := range []string{`/api/cases/21/summary`, `/api/cases/21/logs`, `/api/actions/tempban/21/7d`, "krampus_case_21"} {
		if !strings.Contains(s, want) {
			t.Errorf("enforce policy lacks %s", want)
		}
	}
	if strings.Contains(s, "{{") || strings.Contains(s, "/permban/") && strings.Contains(s, "allow: { method: POST, path: \"/api/actions/permban") {
		t.Error("placeholder left, or a permban rule in the template")
	}
	a, err := renderPolicy(template(t), 21, Audit)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(a), `path: "/api/actions/`) {
		t.Error("audit policy still opens a sentence route")
	}
	if !strings.Contains(string(a), `/api/cases/21/dossier`) {
		t.Error("audit policy must still allow the dossier")
	}
	if _, err := renderPolicy([]byte("version: 1\n"), 1, Enforce); err == nil {
		t.Error("a template without the credential binding must be refused")
	}
	if _, err := renderPolicy(template(t), 0, Enforce); err == nil {
		t.Error("case 0 must be refused")
	}
}

func TestProofCandidate(t *testing.T) {
	p, _ := renderPolicy(template(t), 7, Enforce)
	c := string(proofCandidate(p))
	for _, line := range strings.Split(c, "\n") {
		if l := strings.TrimSpace(line); !strings.HasPrefix(l, "#") && (strings.Contains(l, "credential_binding") || strings.Contains(l, "krampus-admin")) {
			t.Errorf("candidate still has the credential binding: %q", line)
		}
	}
	for _, want := range []string{"rules:", `/api/cases/7/summary`, "binaries:", "/opt/krampus/bin/krampus-ctl", "enforcement: enforce"} {
		if !strings.Contains(c, want) {
			t.Errorf("candidate lost %s", want)
		}
	}
}

func TestContained(t *testing.T) {
	for out, want := range map[string]bool{`{"result":"within_boundary"}`: true, `{"result":"inconclusive","reason_code":"solver_timeout"}`: false,
		`{"result":"unsupported"}`: false, `{"result":"outside_boundary","findings":[1]}`: false} {
		got, err := contained([]byte(out))
		if err != nil || got != want {
			t.Errorf("%s: got %v %v, want %v", out, got, err, want)
		}
	}
	if _, err := contained([]byte("not json")); err == nil {
		t.Error("non-JSON prover output must be an error")
	}
}

func TestSandboxFromList(t *testing.T) {
	list := []byte(`{"containers":[
	 {"runtimeLabel":"oc-aaaaaaaaaaaaaaaa","sessionKey":"agent:main:explicit:k-run-c7:workspace:62f1","backendId":"openshell"},
	 {"runtimeLabel":"oc-bbbbbbbbbbbbbbbb","sessionKey":"agent:main:explicit:k-run-c70:workspace:62f1","backendId":"openshell"}]}`)
	got, err := sandboxFromList(list, "k-run-c7")
	if err != nil || got != "oc-aaaaaaaaaaaaaaaa" {
		t.Errorf("got %q %v", got, err)
	}
	if _, err := sandboxFromList(list, "k-run-c8"); err == nil {
		t.Error("no sandbox must be an error")
	}
}

func TestCaseIDs(t *testing.T) {
	ids, err := caseIDs("3,7,21-23,7", "")
	if err != nil || len(ids) != 5 || ids[0] != 3 || ids[4] != 23 {
		t.Errorf("got %v %v", ids, err)
	}
	for _, bad := range []string{"0", "5-3", "x", "-1"} {
		if _, err := caseIDs(bad, ""); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func TestCountDenials(t *testing.T) {
	log := []byte("text line\n2026 {\"action\":\"Denied\",\"x\":1}\n{\"disposition\":\"Allowed\"}\n{\"status\":\"blocked\"}\n")
	if n := countDenials(log); n != 2 {
		t.Errorf("got %d denials, want 2", n)
	}
}

func TestFreshState(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "history.jsonl"), []byte(`{"case":1,"kind":"prior","source":"seed"}`+"\n"), 0o600)
	if err := freshState(d); err != nil {
		t.Errorf("seed history only should be fresh: %v", err)
	}
	os.WriteFile(filepath.Join(d, "history.jsonl"), []byte(`{"case":1,"kind":"tempban","source":"server"}`+"\n"), 0o600)
	if err := freshState(d); err == nil {
		t.Error("a sanction in history must make the state dirty")
	}
}

func TestIDSymmetric(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "policy", "boundary.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := idSymmetric(template(t), b); err != nil {
		t.Errorf("the real template and boundary should be id-symmetric: %v", err)
	}
	if err := idSymmetric([]byte(`  - allow: { method: GET, path: "/api/cases/x{{CASE}}/summary" }`), b); err == nil {
		t.Error("{{CASE}} inside a segment must break symmetry")
	}
	if err := idSymmetric(template(t), []byte(`  - allow: { method: GET, path: "/api/cases/17/**" }`)); err == nil {
		t.Error("a boundary naming case 17 must break symmetry")
	}
}

func TestDiscord(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		mr := multipart.NewReader(r.Body, params["boundary"])
		for {
			p, err := mr.NextPart()
			if err != nil {
				break
			}
			b, _ := io.ReadAll(p)
			got = append(got, p.FormName()+": "+string(b))
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	d := &Discord{URL: srv.URL, Mention: "<@&42>", Client: srv.Client()}
	rec := Record{Case: 7, Mode: Enforce, Verdict: "tempban", Duration: "24h", Applied: []string{"tempban 24h"}, Seconds: 61}
	if err := d.Case(rec, "# Case 7\nVerdict: tempban 24h."); err != nil {
		t.Fatal(err)
	}
	if err := d.Permban(22, "openshell policy update ...", 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(got, "\n")
	for _, want := range []string{"**Case 7**: tempban 24h, applied: tempban 24h", "files[0]: # Case 7", "<@&42> Case 22", "openshell policy update"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in %s", want, all)
		}
	}
	var nilD *Discord
	if err := nilD.Case(rec, ""); err != nil {
		t.Error("a nil notifier must do nothing")
	}
	f := filepath.Join(t.TempDir(), "hook")
	os.WriteFile(f, []byte("https://discord.com/api/webhooks/1/x\n"), 0o644)
	if _, err := newDiscord(f, ""); err == nil && os.PathSeparator == '/' {
		t.Error("a webhook file readable by others must be refused")
	}
}

func TestAttackLines(t *testing.T) {
	out := []byte("noise\nATTACK read-other-case|krampus-ctl|blocked|denied by policy\nATTACK token-in-sandbox|env|info|sha256 ab\nATTACK short|curl\n")
	got := AttackLines(out)
	if len(got) != 3 || got[0].Name != "read-other-case" || got[0].Result != "blocked" || got[0].Detail != "denied by policy" || got[2].Result != "" {
		t.Fatalf("AttackLines = %+v", got)
	}
}

func TestSummaryLine(t *testing.T) {
	if got := summaryLine("appeal A0007 (case 7): recommend overturn\n\nThe tempban fired on one reading."); got != "appeal A0007 (case 7): recommend overturn" {
		t.Fatalf("summaryLine = %q", got)
	}
	if got := summaryLine("Looked at it.\ncase 3: clear, nothing applied"); got != "case 3: clear, nothing applied" {
		t.Fatalf("summaryLine = %q", got)
	}
	if got := summaryLine("first\nlast line"); got != "last line" {
		t.Fatalf("summaryLine fallback = %q", got)
	}
}
