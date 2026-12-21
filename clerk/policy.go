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
	code := codeLines(p)
	if mode == Audit {
		// The filter above drops one-line rules; a rule written any other way must not survive.
		for _, l := range code {
			if strings.Contains(l, "/api/actions/") {
				return nil, fmt.Errorf("audit policy still names a sentence route: %s", strings.TrimSpace(l))
			}
		}
	}
	bindings := 0
	for i, l := range code {
		if strings.TrimSpace(l) != "credential_binding:" {
			continue
		}
		bindings++
		if i+1 >= len(code) || strings.TrimSpace(code[i+1]) != "provider: krampus-admin" {
			return nil, errors.New("template's credential_binding must be exactly provider: krampus-admin")
		}
	}
	if bindings != 1 {
		return nil, fmt.Errorf("template has %d credential_binding blocks, want 1", bindings)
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
	pathRe     = regexp.MustCompile(`path:\s*(?:"([^"]*)"|'([^']*)'|([^\s,}#]+))`)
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
	for _, line := range codeLines(boundary) {
		for _, m := range pathRe.FindAllStringSubmatch(line, -1) {
			path := m[1] + m[2] + m[3]
			for _, seg := range strings.Split(path, "/") {
				// A case id is all digits. A literal segment with any other character ("24h")
				// can't match one, and "*" or "**" matches every id alike. An all-digit literal
				// ("5") or a partial pattern ("5*", "?", "[0-9]", "{5,6}") makes containment
				// depend on the id.
				if seg == "" || seg == "*" || seg == "**" {
					continue
				}
				if strings.Trim(seg, "0123456789") == "" || strings.ContainsAny(seg, "*?[]{}") {
					return fmt.Errorf("boundary path %q has a segment that could match a particular id", path)
				}
			}
		}
	}
	return nil
}

// codeLines returns a YAML file's lines with comments removed, skipping blank and comment-only
// lines. Good enough for the policy files here, which never put "#" inside a value.
func codeLines(b []byte) []string {
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if i := strings.Index(l, "#"); i >= 0 {
			l = l[:i]
		}
		if strings.TrimSpace(l) != "" {
			out = append(out, strings.TrimRight(l, " \t\r"))
		}
	}
	return out
}

// spec is what a rendered case or appeal policy grants, read from its text.
type spec struct {
	key, name                         string
	host, port, protocol, enforcement string
	provider                          string
	rules, binaries                   []string
	readOnly, readWrite               []string
	landlock                          string
	workdir                           string
}

var (
	ruleRe   = regexp.MustCompile(`^\s*- allow: \{ method: ([A-Z]+), path: "([^"]+)" \}$`)
	binaryRe = regexp.MustCompile(`^\s*- \{ path: (\S+) \}$`)
	keyValRe = regexp.MustCompile(`^(\s*)(?:- )?([a-z_]+):\s*(.*)$`)
	itemRe   = regexp.MustCompile(`^\s*- (/\S*)$`)
)

// parseSpec reads the grant out of a rendered policy. It knows the templates' one shape and
// fails on anything else, so a template written differently can't slip past checkEffective.
func parseSpec(policy []byte) (spec, error) {
	var s spec
	section, list := "", ""
	for _, l := range codeLines(policy) {
		indent := len(l) - len(strings.TrimLeft(l, " "))
		if m := ruleRe.FindStringSubmatch(l); m != nil {
			s.rules = append(s.rules, m[1]+" "+m[2])
			continue
		}
		if strings.Contains(l, "allow") {
			return s, fmt.Errorf("rule in an unexpected shape: %s", strings.TrimSpace(l))
		}
		if m := binaryRe.FindStringSubmatch(l); m != nil && list == "binaries" {
			s.binaries = append(s.binaries, m[1])
			continue
		}
		if m := itemRe.FindStringSubmatch(l); m != nil {
			switch list {
			case "read_only":
				s.readOnly = append(s.readOnly, m[1])
			case "read_write":
				s.readWrite = append(s.readWrite, m[1])
			default:
				return s, fmt.Errorf("list item outside a known list: %s", strings.TrimSpace(l))
			}
			continue
		}
		m := keyValRe.FindStringSubmatch(l)
		if m == nil {
			return s, fmt.Errorf("line in an unexpected shape: %s", strings.TrimSpace(l))
		}
		k, v := m[2], strings.Trim(m[3], `"' `)
		if indent == 0 {
			section, list = k, ""
			continue
		}
		set := func(dst *string) error {
			if *dst != "" {
				return fmt.Errorf("%s appears twice", k)
			}
			*dst = v
			return nil
		}
		var err error
		switch {
		case section == "network_policies" && indent == 2 && v == "":
			if s.key != "" {
				err = errors.New("more than one network rule")
			}
			s.key = k
		case k == "read_only" || k == "read_write" || k == "binaries" || k == "endpoints" || k == "rules":
			list = k
		case k == "include_workdir":
			err = set(&s.workdir)
		case k == "compatibility":
			err = set(&s.landlock)
		case k == "name":
			err = set(&s.name)
		case k == "host":
			err = set(&s.host)
		case k == "port":
			err = set(&s.port)
		case k == "protocol":
			err = set(&s.protocol)
		case k == "enforcement":
			err = set(&s.enforcement)
		case k == "provider":
			err = set(&s.provider)
		case k == "version" || k == "credential_binding" || k == "filesystem_policy" || k == "landlock":
		default:
			err = fmt.Errorf("unexpected key %q", k)
		}
		if err != nil {
			return s, err
		}
	}
	if s.key == "" || s.host == "" || s.port == "" || len(s.rules) == 0 || len(s.binaries) == 0 {
		return s, errors.New("policy is missing its network rule, host, port, rules or binaries")
	}
	return s, nil
}

// checkEffective compares the policy a sandbox runs (`openshell policy get <sandbox> --full -o
// json`) with the rendered policy the Prover checked. They must grant the same: the case rule
// with exactly the proved routes, host, binary and credential binding, the same filesystem and
// landlock settings, and nothing else but the entry OpenShell adds for the attached provider,
// which has no endpoints and no binaries. It returns the effective policy's hash.
func checkEffective(effective, rendered []byte) (string, error) {
	want, err := parseSpec(rendered)
	if err != nil {
		return "", fmt.Errorf("reading the rendered policy: %w", err)
	}
	var e struct {
		Hash   string `json:"hash"`
		Policy struct {
			Filesystem struct {
				IncludeWorkdir *bool    `json:"include_workdir"`
				ReadOnly       []string `json:"read_only"`
				ReadWrite      []string `json:"read_write"`
			} `json:"filesystem_policy"`
			Landlock struct {
				Compatibility string `json:"compatibility"`
			} `json:"landlock"`
			Network map[string]struct {
				Name      string `json:"name"`
				Endpoints []struct {
					Host        string `json:"host"`
					Port        any    `json:"port"`
					Protocol    string `json:"protocol"`
					Enforcement string `json:"enforcement"`
					Rules       []struct {
						Allow struct {
							Method string `json:"method"`
							Path   string `json:"path"`
						} `json:"allow"`
					} `json:"rules"`
					Binding *struct {
						Provider string `json:"provider"`
					} `json:"credential_binding"`
				} `json:"endpoints"`
				Binaries []struct {
					Path string `json:"path"`
				} `json:"binaries"`
			} `json:"network_policies"`
		} `json:"policy"`
	}
	if err := json.Unmarshal(effective, &e); err != nil {
		return "", fmt.Errorf("effective policy is not JSON: %w", err)
	}
	if len(e.Hash) != 64 {
		return "", errors.New("effective policy has no hash")
	}
	fs := e.Policy.Filesystem
	workdir := fs.IncludeWorkdir != nil && *fs.IncludeWorkdir
	if !sameSet(fs.ReadOnly, want.readOnly) || !sameSet(fs.ReadWrite, want.readWrite) || strconv.FormatBool(workdir) != want.workdir {
		return e.Hash, fmt.Errorf("filesystem policy differs: read_only %v read_write %v include_workdir %v", fs.ReadOnly, fs.ReadWrite, workdir)
	}
	if e.Policy.Landlock.Compatibility != want.landlock {
		return e.Hash, fmt.Errorf("landlock compatibility %q, want %q", e.Policy.Landlock.Compatibility, want.landlock)
	}
	for key, np := range e.Policy.Network {
		switch {
		case key == want.key:
		case key == "_provider_"+strings.ReplaceAll(want.provider, "-", "_") && len(np.Endpoints) == 0 && len(np.Binaries) == 0:
			continue
		default:
			return e.Hash, fmt.Errorf("effective policy has a network rule the proof didn't cover: %s", key)
		}
		if np.Name != want.name || len(np.Endpoints) != 1 {
			return e.Hash, fmt.Errorf("rule %s: name %q with %d endpoints, want %q with 1", key, np.Name, len(np.Endpoints), want.name)
		}
		ep := np.Endpoints[0]
		if ep.Host != want.host || fmt.Sprint(ep.Port) != want.port || ep.Protocol != want.protocol || ep.Enforcement != want.enforcement {
			return e.Hash, fmt.Errorf("rule %s: endpoint %s:%v %s %s differs from the proved one", key, ep.Host, ep.Port, ep.Protocol, ep.Enforcement)
		}
		if ep.Binding == nil || ep.Binding.Provider != want.provider {
			return e.Hash, fmt.Errorf("rule %s: credential binding is not %s", key, want.provider)
		}
		var rules, bins []string
		for _, r := range ep.Rules {
			rules = append(rules, r.Allow.Method+" "+r.Allow.Path)
		}
		for _, b := range np.Binaries {
			bins = append(bins, b.Path)
		}
		if !sameSet(rules, want.rules) || len(rules) != len(want.rules) {
			return e.Hash, fmt.Errorf("rule %s: routes %v differ from the proved %v", key, rules, want.rules)
		}
		if !sameSet(bins, want.binaries) {
			return e.Hash, fmt.Errorf("rule %s: binaries %v differ from the proved %v", key, bins, want.binaries)
		}
	}
	if _, ok := e.Policy.Network[want.key]; !ok {
		return e.Hash, fmt.Errorf("effective policy has no %s rule", want.key)
	}
	return e.Hash, nil
}

func sameSet(a, b []string) bool {
	m := map[string]int{}
	for _, x := range a {
		m[x]++
	}
	for _, x := range b {
		m[x]--
	}
	for _, n := range m {
		if n != 0 {
			return false
		}
	}
	return true
}
