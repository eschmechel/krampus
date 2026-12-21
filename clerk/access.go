package main

// Extra access during a case: the agent may ask OpenShell's Policy Advisor for one thing beyond
// its case policy, the related-accounts lookup for its own case (GET /api/related/<id> on port
// 8702, through krampus-ctl, no token). OpenShell holds the request as pending; only an
// operator's `openshell rule approve` grants it (D4). The clerk watches the sandbox's pending
// rules while the agent's turn runs: it refuses at once anything that isn't exactly that request,
// sends the operator the commands to decide that one, and refuses it when the window closes.

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Access is what became of the agent's request for the related-accounts lookup.
type Access struct {
	Chunk    string `json:"chunk"`
	Reason   string `json:"reason"`   // the agent's intent summary, as the operator saw it
	Asked    string `json:"asked"`    // when the clerk saw it pending
	Decision string `json:"decision"` // approved, or refused: <why>, or rejected by the operator
	Decided  string `json:"decided,omitempty"`
}

func (a *Access) approved() bool { return a != nil && a.Decision == "approved" }

// chunk is one entry of `openshell rule get <sandbox>` (v0.1.12 prints text only).
type chunk struct {
	ID, Status, Rule, Binary, Rationale string
	Endpoints, Binaries                 []string
	Unknown                             []string // lines this parser doesn't know
}

func (c chunk) summary() string {
	return fmt.Sprintf("%s: %s by %s", c.Rule, strings.Join(c.Endpoints, "; "), strings.Join(c.Binaries, ", "))
}

// parseChunks reads `openshell rule get` output. Fields it doesn't know are kept in Unknown, and
// wantRelated refuses a chunk that has any: a request it can't fully read is never offered.
func parseChunks(out []byte) []chunk {
	var cs []chunk
	var cur *chunk
	for _, line := range strings.Split(string(out), "\n") {
		l := strings.TrimSpace(line)
		k, v, ok := strings.Cut(l, ": ")
		if !ok {
			k, v, ok = strings.TrimSuffix(l, ":"), "", strings.HasSuffix(l, ":")
		}
		if k == "Chunk" {
			cs = append(cs, chunk{ID: v})
			cur = &cs[len(cs)-1]
			continue
		}
		if cur == nil || l == "" {
			continue
		}
		switch k {
		case "Status":
			cur.Status = v
		case "Rule":
			cur.Rule = v
		case "Binary":
			cur.Binary = v
		case "Rationale":
			cur.Rationale = v
		case "Endpoints":
			cur.Endpoints = append(cur.Endpoints, v)
		case "Binaries":
			cur.Binaries = append(cur.Binaries, v)
		case "Confidence", "Prover", "Candidate", "Rejection reason", "Reason":
		default:
			cur.Unknown = append(cur.Unknown, l)
		}
	}
	return cs
}

const ctlPath = "/opt/krampus/bin/krampus-ctl"

func relatedName(id int) string  { return fmt.Sprintf("krampus_related_%d", id) }
func relatedRoute(id int) string { return fmt.Sprintf("/api/related/%d", id) }

// wantRelated returns "" when a chunk is exactly the related-accounts request for case id, and
// what differs otherwise.
func wantRelated(c chunk, id int) string {
	endpoint := fmt.Sprintf("host.openshell.internal:8702 [L7 rest, allow GET %s]", relatedRoute(id))
	switch {
	case len(c.Unknown) > 0:
		return "the request has parts Krampus can't check: " + strings.Join(c.Unknown, "; ")
	case c.Rule != relatedName(id):
		return fmt.Sprintf("rule %q is not %s", c.Rule, relatedName(id))
	case len(c.Endpoints) != 1 || c.Endpoints[0] != endpoint:
		return fmt.Sprintf("it asks for %s, not %s", strings.Join(c.Endpoints, "; "), endpoint)
	case c.Binary != ctlPath || len(c.Binaries) != 1 || c.Binaries[0] != ctlPath:
		return fmt.Sprintf("it is for %s, not %s", strings.Join(c.Binaries, ", "), ctlPath)
	}
	return ""
}

// stripRelated checks the related rule in an effective policy (`openshell policy get --full -o
// json`) and returns the policy without it, for checkEffective. present says whether it was
// there; a rule under that name in any other shape is an error.
func stripRelated(effective []byte, id int) (rest []byte, present bool, err error) {
	var doc map[string]any
	if err := json.Unmarshal(effective, &doc); err != nil {
		return nil, false, fmt.Errorf("effective policy is not JSON: %w", err)
	}
	pol, _ := doc["policy"].(map[string]any)
	net, _ := pol["network_policies"].(map[string]any)
	r, ok := net[relatedName(id)]
	if !ok {
		return effective, false, nil
	}
	got, _ := json.Marshal(r)
	var rule struct {
		Name      string `json:"name"`
		Endpoints []struct {
			Host        string `json:"host"`
			Port        any    `json:"port"`
			Protocol    string `json:"protocol"`
			Enforcement string `json:"enforcement"`
			Rules       []struct {
				Allow map[string]any `json:"allow"`
			} `json:"rules"`
			Binding any `json:"credential_binding"`
		} `json:"endpoints"`
		Binaries []map[string]any `json:"binaries"`
	}
	var shape map[string]any
	json.Unmarshal(got, &shape)
	if err := json.Unmarshal(got, &rule); err != nil {
		return nil, true, err
	}
	for k := range shape {
		if k != "name" && k != "endpoints" && k != "binaries" {
			return nil, true, fmt.Errorf("%s has an unexpected field %q", relatedName(id), k)
		}
	}
	bad := errors.New(relatedName(id) + " is not exactly GET " + relatedRoute(id) + " on host.openshell.internal:8702 for krampus-ctl: " + string(got))
	if rule.Name != relatedName(id) || len(rule.Endpoints) != 1 || len(rule.Binaries) != 1 ||
		fmt.Sprint(rule.Binaries[0]["path"]) != ctlPath || len(rule.Binaries[0]) != 1 {
		return nil, true, bad
	}
	ep := rule.Endpoints[0]
	if ep.Host != "host.openshell.internal" || fmt.Sprint(ep.Port) != "8702" || ep.Protocol != "rest" ||
		ep.Enforcement != "enforce" || ep.Binding != nil || len(ep.Rules) != 1 ||
		len(ep.Rules[0].Allow) != 2 || ep.Rules[0].Allow["method"] != "GET" || ep.Rules[0].Allow["path"] != relatedRoute(id) {
		return nil, true, bad
	}
	var epFields []map[string]any
	if b, _ := json.Marshal(shape["endpoints"]); json.Unmarshal(b, &epFields) == nil {
		for k := range epFields[0] {
			switch k {
			case "host", "port", "protocol", "enforcement", "rules":
			default:
				return nil, true, fmt.Errorf("%s: endpoint has an unexpected field %q", relatedName(id), k)
			}
		}
	}
	delete(net, relatedName(id))
	rest, err = json.Marshal(doc)
	return rest, true, err
}

// accessWatch follows one sandbox's proposals during a case turn.
type accessWatch struct {
	c       *Clerk
	id      int
	sandbox string
	access  *Access
	refused []string // other proposals, refused at once
	seen    map[string]bool
	window  time.Time // when an undecided request is refused
	notify  func(a *Access, approve, reject string)
}

const noOperator = "No operator is on duty for this sweep, so nothing beyond the case policy is granted. Finish the review with the evidence you have."

// watch polls every few seconds until stop is closed, then makes one last pass that refuses
// anything still pending, and returns what happened.
func (c *Clerk) watchAccess(id int, sandbox string, stop <-chan struct{}) <-chan *accessWatch {
	w := &accessWatch{c: c, id: id, sandbox: sandbox, seen: map[string]bool{}}
	w.notify = func(a *Access, approve, reject string) {
		if err := c.Discord.Access(id, a, approve, reject, c.AccessWait); err != nil {
			c.Log("case %d: %v", id, err)
		}
	}
	done := make(chan *accessWatch, 1)
	go func() {
		tick := time.NewTicker(3 * time.Second)
		defer tick.Stop()
		for {
			final := false
			select {
			case <-stop:
				final = true
			case <-tick.C:
			}
			w.pass(final)
			if final {
				done <- w
				return
			}
		}
	}()
	return done
}

func (w *accessWatch) reject(id, why string) {
	r := w.c.Tools.os(30*time.Second, "rule", "reject", w.sandbox, "--chunk-id", id, "--reason", why)
	if r.Err != nil {
		w.c.Log("case %d: refusing proposal %s: %v", w.id, id, r.failure("openshell rule reject"))
	}
}

func (w *accessWatch) commands(chunkID string) (approve, reject string) {
	t := w.c.Tools
	base := fmt.Sprintf("%s --gateway %s --workspace %s rule", t.Openshell, t.Gateway, t.Workspace)
	return fmt.Sprintf("%s approve %s --chunk-id %s", base, w.sandbox, chunkID),
		fmt.Sprintf("%s reject %s --chunk-id %s --reason 'Not granted for this case.'", base, w.sandbox, chunkID)
}

func (w *accessWatch) pass(final bool) {
	r := w.c.Tools.os(30*time.Second, "rule", "get", w.sandbox)
	if r.Err != nil {
		return
	}
	now := time.Now().UTC()
	for _, ch := range parseChunks(r.Stdout) {
		ours := w.access != nil && w.access.Chunk == ch.ID
		switch ch.Status {
		case "approved":
			if ours && w.access.Decision == "waiting" {
				w.access.Decision, w.access.Decided = "approved", now.Format(time.RFC3339)
				w.c.Log("case %d: the operator approved the related-accounts lookup", w.id)
			} else if !ours && !w.seen["approved "+ch.ID] {
				// Approved without the clerk offering it. The policy check after the turn fails the case.
				w.seen["approved "+ch.ID] = true
				w.c.Log("case %d: proposal %s (%s) was approved, but Krampus never offered it", w.id, ch.ID, ch.summary())
			}
		case "rejected":
			if ours && w.access.Decision == "waiting" {
				w.access.Decision, w.access.Decided = "rejected by the operator", now.Format(time.RFC3339)
			}
		case "pending":
			if ours {
				switch {
				case final:
					w.access.Decision, w.access.Decided = "refused: the case turn ended before anyone decided", now.Format(time.RFC3339)
					w.reject(ch.ID, "The case turn ended before an operator decided.")
				case now.After(w.window):
					w.access.Decision, w.access.Decided = fmt.Sprintf("refused: not approved within %s", w.c.AccessWait), now.Format(time.RFC3339)
					w.reject(ch.ID, fmt.Sprintf("Not approved within %s. Finish the review with the evidence you have.", w.c.AccessWait))
				}
				continue
			}
			if w.seen[ch.ID] {
				continue
			}
			w.seen[ch.ID] = true
			why := wantRelated(ch, w.id)
			switch {
			case why != "":
				w.refused = append(w.refused, ch.summary())
				w.c.Log("case %d: refusing proposal %s: %s", w.id, ch.ID, why)
				w.reject(ch.ID, fmt.Sprintf("Krampus grants one extra lookup per case: GET %s on port 8702 through krampus-ctl. This request was refused: %s.", relatedRoute(w.id), why))
			case w.access != nil:
				w.refused = append(w.refused, ch.summary()+" (again)")
				w.reject(ch.ID, "This case already asked for the related-accounts lookup.")
			default:
				w.access = &Access{Chunk: ch.ID, Reason: ch.Rationale, Asked: now.Format(time.RFC3339), Decision: "waiting"}
				if w.c.AccessWait <= 0 || final {
					w.access.Decision, w.access.Decided = "refused: no operator on duty", now.Format(time.RFC3339)
					w.reject(ch.ID, noOperator)
					continue
				}
				w.window = now.Add(w.c.AccessWait)
				approve, reject := w.commands(ch.ID)
				w.c.Log("case %d: the agent asks for the related-accounts lookup (%s). To approve, in another terminal:\n    %s\n  (waiting %s; doing nothing refuses it)", w.id, ch.Rationale, approve, w.c.AccessWait)
				w.notify(w.access, approve, reject)
			}
		}
	}
	if final && w.access != nil && w.access.Decision == "waiting" {
		// Gone from the list without a decision the clerk saw: record it as undecided.
		w.access.Decision, w.access.Decided = "refused: no decision seen", now.Format(time.RFC3339)
	}
}
