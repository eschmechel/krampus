package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The text `openshell rule get` printed on the VM (v0.1.12, Dec 21), one chunk the clerk may
// offer and one it must refuse.
const ruleGetOutput = `Network Rules:  (version 2, 2 chunks)

  Chunk: 2bd60066-4e97-4d73-bbf7-d4efd81f9540
  Status: pending
  Rule: krampus_related_22
  Binary: /opt/krampus/bin/krampus-ctl
  Confidence: 75%
  Rationale: Case 22: check whether this player is a returning banned player.
  Prover: prover: no new findings
  Candidate: bf8bb10abb5a
  Endpoints: host.openshell.internal:8702 [L7 rest, allow GET /api/related/22]
  Binaries: /opt/krampus/bin/krampus-ctl

  Chunk: aa663736-5259-4ea1-9b27-c6edf209abe2
  Status: pending
  Rule: wide
  Binary: /usr/bin/curl
  Confidence: 75%
  Rationale: wide
  Prover: prover: no new findings
  Candidate: b2c489737ebf
  Endpoints: host.openshell.internal:8700 [L7 rest, allow POST /**]
  Binaries: /usr/bin/curl
`

func TestParseChunksAndWantRelated(t *testing.T) {
	cs := parseChunks([]byte(ruleGetOutput))
	if len(cs) != 2 || cs[0].Status != "pending" || cs[0].Rationale != "Case 22: check whether this player is a returning banned player." {
		t.Fatalf("parsed %+v", cs)
	}
	if why := wantRelated(cs[0], 22); why != "" {
		t.Errorf("the exact request was refused: %s", why)
	}
	if why := wantRelated(cs[0], 21); why == "" {
		t.Error("another case's lookup was accepted")
	}
	if why := wantRelated(cs[1], 22); why == "" {
		t.Error("a wide proposal was accepted")
	}
	// A second endpoint, another binary, or a line the parser doesn't know: refused.
	two := strings.Replace(ruleGetOutput, "  Binaries: /opt/krampus/bin/krampus-ctl\n",
		"  Endpoints: host.openshell.internal:8700 [L7 rest, allow GET /api/cases/22/summary]\n  Binaries: /opt/krampus/bin/krampus-ctl\n", 1)
	if why := wantRelated(parseChunks([]byte(two))[0], 22); why == "" {
		t.Error("a request with a second endpoint was accepted")
	}
	curl := strings.Replace(ruleGetOutput, "  Binaries: /opt/krampus/bin/krampus-ctl\n", "  Binaries: /opt/krampus/bin/krampus-ctl, /usr/bin/curl\n", 1)
	if why := wantRelated(parseChunks([]byte(curl))[0], 22); why == "" {
		t.Error("a request for a second binary was accepted")
	}
	odd := strings.Replace(ruleGetOutput, "  Confidence: 75%\n", "  Confidence: 75%\n  Allowed IPs: 0.0.0.0/0\n", 1)
	if why := wantRelated(parseChunks([]byte(odd))[0], 22); why == "" {
		t.Error("a request with an unknown part was accepted")
	}
	if cs := parseChunks([]byte("No network rules for sandbox 'x'\n")); len(cs) != 0 {
		t.Errorf("no rules parsed as %+v", cs)
	}
}

const relatedRuleJSON = `,"krampus_related_7":{"binaries":[{"path":"/opt/krampus/bin/krampus-ctl"}],"endpoints":[{"enforcement":"enforce","host":"host.openshell.internal","port":8702,"protocol":"rest","rules":[{"allow":{"method":"GET","path":"/api/related/7"}}]}],"name":"krampus_related_7"}`

func TestStripRelated(t *testing.T) {
	tpl, err := os.ReadFile(filepath.Join("..", "policy", "case-template.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	rendered, _ := renderPolicy(tpl, 7, Enforce)
	want, _ := parseSpec(rendered)

	// As OpenShell showed it after `openshell rule approve` (Dec 21): the case policy plus the rule.
	eff := effectiveFor("7", want.rules, relatedRuleJSON)
	rest, present, err := stripRelated(eff, 7)
	if err != nil || !present {
		t.Fatalf("strip: present %v, %v", present, err)
	}
	if hash, err := checkEffective(rest, rendered); err != nil || len(hash) != 64 {
		t.Fatalf("the case policy plus the approved lookup must pass: %v", err)
	}
	if _, err := checkEffective(eff, rendered); err == nil {
		t.Error("checkEffective must not pass the related rule unstripped")
	}
	if _, present, err := stripRelated(effectiveFor("7", want.rules, ""), 7); err != nil || present {
		t.Errorf("no rule: present %v, %v", present, err)
	}
	for name, bad := range map[string]string{
		"POST":         strings.Replace(relatedRuleJSON, `"method":"GET"`, `"method":"POST"`, 1),
		"wider path":   strings.Replace(relatedRuleJSON, `/api/related/7"`, `/api/related/**"`, 1),
		"another port": strings.Replace(relatedRuleJSON, `"port":8702`, `"port":8700`, 1),
		"audit only":   strings.Replace(relatedRuleJSON, `"enforcement":"enforce"`, `"enforcement":"audit"`, 1),
		"curl too":     strings.Replace(relatedRuleJSON, `[{"path":"/opt/krampus/bin/krampus-ctl"}]`, `[{"path":"/opt/krampus/bin/krampus-ctl"},{"path":"/usr/bin/curl"}]`, 1),
		"a credential": strings.Replace(relatedRuleJSON, `"protocol":"rest",`, `"protocol":"rest","credential_binding":{"provider":"krampus-admin"},`, 1),
		"extra field":  strings.Replace(relatedRuleJSON, `"protocol":"rest",`, `"protocol":"rest","allowed_ips":["0.0.0.0/0"],`, 1),
		"second route": strings.Replace(relatedRuleJSON, `"rules":[{"allow":{"method":"GET","path":"/api/related/7"}}]`, `"rules":[{"allow":{"method":"GET","path":"/api/related/7"}},{"allow":{"method":"GET","path":"/api/related/8"}}]`, 1),
	} {
		if _, _, err := stripRelated(effectiveFor("7", want.rules, bad), 7); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAccessLine(t *testing.T) {
	rec := Record{Access: &Access{Decision: "approved"}, ProposalsRefused: []string{"wide: x by y"}}
	if got := accessLine(rec); !strings.Contains(got, "related-accounts lookup: approved.") || !strings.Contains(got, "1 other proposal refused") {
		t.Errorf("accessLine: %q", got)
	}
	if accessLine(Record{}) != "" {
		t.Error("no proposals should print nothing")
	}
}
