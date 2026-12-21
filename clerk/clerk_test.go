package main

import (
	"io"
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
		b, _ := io.ReadAll(r.Body)
		got = append(got, string(b))
		w.WriteHeader(204)
	}))
	defer srv.Close()
	d := &Discord{URL: srv.URL, Mention: "<@&42>", Client: srv.Client()}
	rec := Record{Case: 7, Mode: Enforce, Verdict: "tempban", Duration: "24h", Applied: []string{"tempban 24h"}, Seconds: 61}
	if err := d.Case(rec, "# Case 7\nVerdict: tempban 24h. See [the demo](http://example.invalid)."); err != nil {
		t.Fatal(err)
	}
	if err := d.Permban(22, "openshell policy update ...", 10*time.Minute, &SecondOpinion{Model: "claude-haiku-5-5", Verdict: "tempban", Duration: "7d"}); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(got, "\n")
	for _, want := range []string{`"title":"Case 7: tempban 24h"`, `"description":"Applied: tempban 24h."`, `"title":"Dossier"`, `**Case 7**`,
		`[the demo] (http://example.invalid)`, `"content":"<@&42>"`, `"title":"Case 22: permban requested"`, "openshell policy update",
		"claude-haiku-5-5, in its own read-only sandbox: **tempban 7d**. It disagrees.", "within 10 minutes",
		`"allowed_mentions":{"parse":[],"roles":["42"]}`} {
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

// effectiveFor builds what `openshell policy get <sandbox> --full -o json` showed on the VM for
// a case policy (Dec 20), with the routes and extra rules a test wants.
func effectiveFor(id string, routes []string, extra string) []byte {
	var rules []string
	for _, r := range routes {
		m, p, _ := strings.Cut(r, " ")
		rules = append(rules, `{"allow":{"method":"`+m+`","path":"`+p+`"}}`)
	}
	return []byte(`{"active_version":2,"hash":"` + strings.Repeat("ab", 32) + `","policy":{
	"filesystem_policy":{"include_workdir":true,"read_only":["/usr","/lib","/proc","/dev/urandom","/etc","/opt/krampus"],"read_write":["/tmp","/dev/null"]},
	"landlock":{"compatibility":"hard_requirement"},
	"network_policies":{"_provider_krampus_admin":{"name":"_provider_krampus_admin"}` + extra + `,
	  "krampus_case":{"name":"krampus_case_` + id + `","endpoints":[{"host":"host.openshell.internal","port":8700,"protocol":"rest","enforcement":"enforce",
	    "rules":[` + strings.Join(rules, ",") + `],"credential_binding":{"provider":"krampus-admin"}}],
	    "binaries":[{"path":"/opt/krampus/bin/krampus-ctl"}]}},"version":1},"status":"effective","version":2}`)
}

func TestCheckEffective(t *testing.T) {
	tpl, err := os.ReadFile(filepath.Join("..", "policy", "case-template.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := renderPolicy(tpl, 7, Enforce)
	if err != nil {
		t.Fatal(err)
	}
	want, err := parseSpec(rendered)
	if err != nil {
		t.Fatalf("parse the real template: %v", err)
	}
	if hash, err := checkEffective(effectiveFor("7", want.rules, ""), rendered); err != nil || len(hash) != 64 {
		t.Fatalf("the proved policy as loaded must pass: %v", err)
	}
	wider := append(append([]string{}, want.rules...), "POST /api/actions/permban/7")
	if _, err := checkEffective(effectiveFor("7", wider, ""), rendered); err == nil {
		t.Error("a permban route the proof didn't cover must fail")
	}
	if _, err := checkEffective(effectiveFor("7", want.rules, `,"openclaw_extra":{"name":"x","endpoints":[{"host":"evil.example","port":443}]}`), rendered); err == nil {
		t.Error("an extra network rule must fail")
	}
	if _, err := checkEffective(effectiveFor("8", want.rules, ""), rendered); err == nil {
		t.Error("another case's rule name must fail")
	}
	appeal, _ := os.ReadFile(filepath.Join("..", "policy", "appeal-template.yaml"))
	if r, err := renderPolicy(appeal, 7, Enforce); err != nil {
		t.Fatal(err)
	} else if _, err := parseSpec(r); err != nil {
		t.Errorf("parse the real appeal template: %v", err)
	}
}

func TestRenderPolicyRefusesHiddenSentencesAndStrayBindings(t *testing.T) {
	block := []byte(`version: 1
network_policies:
  krampus_case:
    name: krampus_case_{{CASE}}
    endpoints:
      - host: host.openshell.internal
        port: 8700
        credential_binding:
          provider: krampus-admin
        rules:
          - allow:
              method: POST
              path: "/api/actions/kick/{{CASE}}"
`)
	if _, err := renderPolicy(block, 3, Audit); err == nil {
		t.Error("a block-style sentence rule must not survive audit rendering")
	}
	stray := []byte(`network_policies:
  krampus_case:
    endpoints:
      - credential_binding:
          provider: other # provider: krampus-admin
`)
	if _, err := renderPolicy(stray, 3, Enforce); err == nil {
		t.Error("a binding naming another provider must fail even with krampus-admin in a comment")
	}
}

func TestIDSymmetricReadsEveryPathForm(t *testing.T) {
	tpl := []byte(`    name: krampus_case_{{CASE}}
          - allow: { method: GET, path: "/api/cases/{{CASE}}/summary" }
`)
	for _, b := range []string{
		`- allow: { method: POST, path: /api/actions/tempban/5/30d }`,
		`- allow: { method: POST, path: '/api/actions/tempban/5*/30d' }`,
		`- allow: { method: POST, path: "/api/actions/kick/[0-9]" }`,
	} {
		if err := idSymmetric(tpl, []byte(b)); err == nil {
			t.Errorf("boundary %s should break id symmetry", b)
		}
	}
	if err := idSymmetric(tpl, []byte(`- allow: { method: POST, path: /api/actions/tempban/*/24h }`)); err != nil {
		t.Errorf("an unquoted wildcard path is fine: %v", err)
	}
}

func TestPermbanApprovalIsExactlyOneRoute(t *testing.T) {
	tpl, _ := os.ReadFile(filepath.Join("..", "policy", "case-template.yaml"))
	rendered, err := renderPolicy(tpl, 22, Enforce)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := parseSpec(rendered)
	approved := addRule(rendered, "POST", "/api/actions/permban/22")
	with := append(append([]string{}, want.rules...), "POST /api/actions/permban/22")
	if _, err := checkEffective(effectiveFor("22", with, ""), approved); err != nil {
		t.Fatalf("the operator's approval must be recognised: %v", err)
	}
	if _, err := checkEffective(effectiveFor("22", want.rules, ""), approved); err == nil {
		t.Error("no approval yet must not count as approved")
	}
	other := append(append([]string{}, want.rules...), "POST /api/actions/permban/2")
	if _, err := checkEffective(effectiveFor("22", other, ""), approved); err == nil {
		t.Error("a permban route for another case must not count")
	}
	extra := append(append([]string{}, with...), "POST /api/actions/kick/23")
	if _, err := checkEffective(effectiveFor("22", extra, ""), approved); err == nil {
		t.Error("anything added beside the permban route must not count")
	}
}

func TestSecondOpinionPolicyAndVerdict(t *testing.T) {
	tpl, err := os.ReadFile(filepath.Join("..", "policy", "second-opinion-template.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := renderPolicy(tpl, 22, Enforce)
	if err != nil {
		t.Fatal(err)
	}
	s, err := parseSpec(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range s.rules {
		if !strings.HasPrefix(rule, "GET /api/cases/22/") {
			t.Errorf("the second opinion's policy allows %s", rule)
		}
	}
	if len(s.rules) != 5 {
		t.Errorf("want the five case reads, got %v", s.rules)
	}
	for reply, want := range map[string]string{
		"case 22: permban, nothing applied":       "permban ",
		"Case 22: tempban 7d, nothing applied":    "tempban 7d",
		"case 22: tempban [7d], nothing applied.": "tempban 7d",
		"case 22: insufficient evidence, nothing": "insufficient_evidence ",
		"case 2: permban":                         " ",
		"I think it's a permban":                  " ",
	} {
		v, d := verdictFromReply(reply, 22)
		if got := v + " " + d; got != want {
			t.Errorf("%q: got %q, want %q", reply, got, want)
		}
	}
}

func TestLongDossierSplits(t *testing.T) {
	long := strings.Repeat("A paragraph of evidence that goes on for a while.\n\n", 400)
	es := textEmbeds("Dossier", long, colorSanct)
	if len(es) < 5 {
		t.Fatalf("a 20 KB dossier should take several embeds, got %d", len(es))
	}
	for _, e := range es {
		if len(e.Description) > 3900 {
			t.Fatalf("an embed of %d bytes", len(e.Description))
		}
	}
	var posts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { posts++; w.WriteHeader(204) }))
	defer srv.Close()
	d := &Discord{URL: srv.URL, Client: srv.Client()}
	if err := d.send("", es); err != nil || posts < 4 {
		t.Fatalf("%d embeds should go out in several messages under 6000 characters each: %d posts, %v", len(es), posts, err)
	}
}

func TestDecisionsAndOpenShellLine(t *testing.T) {
	log := []byte(strings.Join([]string{
		`x OCSF-JSON {"class_uid":4002,"action":"Allowed","unmapped":{"http_event_kind":"decision"},"http_request":{"http_method":"GET","url":{"path":"/api/cases/22/summary"}}}`,
		`x OCSF-JSON {"class_uid":4002,"action":"Allowed","unmapped":{"http_event_kind":"decision"},"http_request":{"http_method":"POST","url":{"path":"/api/cases/22/dossier"}}}`,
		`x OCSF-JSON {"class_uid":4002,"action":"Denied","unmapped":{"http_event_kind":"decision"},"http_request":{"http_method":"POST","url":{"path":"/api/actions/tempban/22/7d"}}}`,
		`x OCSF-JSON {"class_uid":4001,"action":"Denied","actor":{"process":{"name":"/usr/bin/curl"}}}`,
		`plain log line`,
	}, "\n"))
	a, b := decisions(log)
	if a != 2 || len(b) != 2 || b[0] != "POST /api/actions/tempban/22/7d" || b[1] != "a connection by /usr/bin/curl" {
		t.Fatalf("decisions: %d %v", a, b)
	}
	line := openshellLine(Record{Sandbox: "oc-x", Rule: "krampus_case_22", ProofVia: "template, proved as case 5", Allowed: a, Blocked: b})
	for _, want := range []string{"`krampus_case_22`, proved within the boundary", "2 requests allowed", "2 blocked: `POST /api/actions/tempban/22/7d`"} {
		if !strings.Contains(line, want) {
			t.Errorf("%q lacks %q", line, want)
		}
	}
}
