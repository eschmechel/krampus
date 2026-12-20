package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Mode decides which routes a case policy opens. Enforce opens the dossier and the sentence
// routes; audit opens only the reads and the dossier, so every sentence the agent tries is
// blocked by OpenShell and shows up in the audit log instead of on the server.
type Mode string

const (
	Enforce Mode = "enforce"
	Audit   Mode = "audit"
)

// renderPolicy fills the case template for one case. In audit mode it drops every rule line for
// a sentence route. It refuses a template that doesn't bind exactly the krampus-admin provider
// once, because that binding is the only thing the Prover can't check for us (v0.1.12 reports
// any policy with credential_binding as unsupported).
func renderPolicy(template []byte, id int, mode Mode) ([]byte, error) {
	if id <= 0 {
		return nil, fmt.Errorf("bad case id %d", id)
	}
	var out bytes.Buffer
	for _, line := range strings.SplitAfter(string(template), "\n") {
		if mode == Audit && strings.Contains(line, "/api/actions/") && strings.Contains(line, "allow:") {
			continue
		}
		out.WriteString(strings.ReplaceAll(line, "{{CASE}}", strconv.Itoa(id)))
	}
	p := out.Bytes()
	if bytes.Contains(p, []byte("{{")) {
		return nil, errors.New("template has a placeholder other than {{CASE}}")
	}
	if n := bytes.Count(p, []byte("credential_binding:")); n != 1 {
		return nil, fmt.Errorf("template has %d credential_binding blocks, want 1", n)
	}
	if !bytes.Contains(p, []byte("provider: krampus-admin")) {
		return nil, errors.New("template's credential_binding does not name krampus-admin")
	}
	return p, nil
}

// proofCandidate removes the credential_binding block (the key line and its indented body) so
// the Prover can check the rest. The binding grants no reach; it only narrows where the token
// resolves, and renderPolicy has already checked it.
func proofCandidate(policy []byte) []byte {
	var out bytes.Buffer
	skipIndent := -1
	for _, line := range strings.SplitAfter(string(policy), "\n") {
		trimmed := strings.TrimLeft(line, " ")
		indent := len(line) - len(trimmed)
		if skipIndent >= 0 {
			if strings.TrimSpace(line) == "" || indent > skipIndent {
				continue
			}
			skipIndent = -1
		}
		if strings.HasPrefix(trimmed, "credential_binding:") {
			skipIndent = indent
			continue
		}
		out.WriteString(line)
	}
	return out.Bytes()
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Proof is the Prover's answer for one candidate policy, cached by the candidate's hash.
type Proof struct {
	Candidate string  `json:"candidate_sha256"`
	Boundary  string  `json:"boundary_sha256"`
	Contained bool    `json:"contained"`
	Output    string  `json:"output"`
	Seconds   float64 `json:"seconds"`
	Via       string  `json:"-"`
}

func loadProof(dir, candidate, boundary string) (*Proof, bool) {
	b, err := os.ReadFile(filepath.Join(dir, candidate+".json"))
	if err != nil {
		return nil, false
	}
	var p Proof
	if json.Unmarshal(b, &p) != nil || p.Candidate != candidate || p.Boundary != boundary {
		return nil, false
	}
	return &p, true
}

func saveProof(dir string, p *Proof) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(p, "", " ")
	tmp := filepath.Join(dir, p.Candidate+".json.tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, p.Candidate+".json"))
}

// proverResult reads the Prover's JSON answer: its "result" field ("within_boundary" when the
// policy is proved inside the boundary) and reason code. Only within_boundary is a pass; an
// inconclusive answer (a solver timeout, say) or an unsupported policy is not.
func proverResult(output []byte) (result, reason string, err error) {
	var v struct {
		Result     string `json:"result"`
		ReasonCode string `json:"reason_code"`
	}
	if err := json.Unmarshal(output, &v); err != nil {
		return "", "", fmt.Errorf("prover output is not JSON: %w", err)
	}
	if v.Result == "" {
		return "", "", errors.New("prover output has no result")
	}
	return v.Result, v.ReasonCode, nil
}

func contained(output []byte) (bool, error) {
	r, _, err := proverResult(output)
	return r == "within_boundary", err
}

var (
	pathRe     = regexp.MustCompile(`path:\s*"([^"]*)"`)
	caseSlotRe = regexp.MustCompile(`\{\{CASE\}\}`)
	slotOK     = regexp.MustCompile(`(/\{\{CASE\}\}(/|"))|(name: krampus_[a-z]+_\{\{CASE\}\}\s*$)`)
)

// idSymmetric says whether a proof of the template filled with one case id holds for every id.
// It does when the template uses {{CASE}} only as a whole path segment (or in the policy's
// name), and the boundary never names a particular id: its id segments are all "*". Then
// swapping one id for another changes no path's match against the boundary, so containment is
// the same for every id. The clerk proves the template once and checks this instead of proving
// every case: the v0.1.12 solver takes 10 s on some ids and more than 300 s on others.
func idSymmetric(template, boundary []byte) error {
	for i, line := range strings.Split(string(template), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") || !caseSlotRe.MatchString(line) {
			continue
		}
		if len(caseSlotRe.FindAllString(line, -1)) != len(slotOK.FindAllString(line, -1)) {
			return fmt.Errorf("template line %d uses {{CASE}} inside a path segment: %s", i+1, strings.TrimSpace(line))
		}
	}
	for _, m := range pathRe.FindAllStringSubmatch(string(boundary), -1) {
		for _, seg := range strings.Split(m[1], "/") {
			if seg != "" && strings.Trim(seg, "0123456789") == "" {
				return fmt.Errorf("boundary path %q names a particular id", m[1])
			}
		}
	}
	return nil
}
