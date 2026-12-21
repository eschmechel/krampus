// Command krampus-ctl is the agent's only way to reach the game server. Inside the sandbox it
// is the one binary the case policy lets through to the server (D22), and it never holds the
// admin token: KRAMPUS_TOKEN carries an OpenShell credential placeholder that the proxy swaps
// for the real token on the way out (audit row 14).
//
//	krampus-ctl case <id> summary|history|telemetry|visibility|logs|appeal|dossier
//	krampus-ctl dossier <id> <markdown-file> <sidecar-json-file>
//	krampus-ctl recommend <id> <markdown-file> <json-file>   appeal pre-screen only
//	krampus-ctl kick <id>
//	krampus-ctl tempban <id> 24h|7d
//	krampus-ctl permban <id>
//	krampus-ctl related <id>                  the related-accounts lookup (port 8702, no token)
//	krampus-ctl ask-related <id> <reason>     ask OpenShell for that lookup, wait for the operator
//
// The case policy never reaches the related-accounts lookup. ask-related files a Policy Advisor
// proposal through http://policy.local for exactly GET /api/related/<id> on port 8702 from this
// binary, with the reason as its intent summary, then waits on OpenShell for the operator's
// decision (`openshell rule approve` or `reject`). Approved, it runs the lookup and prints it.
//
// Exit codes: 0 done, 1 refused by the game server, 2 usage error, 3 blocked before reaching
// the server (OpenShell policy, or no connection at all), 4 other failure. A POST that fails
// after it was sent (timeout, reset, a gateway error) exits 4 with "outcome unknown": the
// sanction may have been applied, so check the case's history before trying again (the
// server refuses a second sentence for a case anyway). ask-related exits 1 when the request is
// refused (by OpenShell or the operator) and 4 when nobody decided in time.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	exitOK = iota
	exitRefused
	exitUsage
	exitBlocked
	exitFailed
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	base := envOr("KRAMPUS_API", "http://host.openshell.internal:8700")
	token := os.Getenv("KRAMPUS_TOKEN")
	c := &client{base: base, token: token, http: &http.Client{
		Timeout: 20 * time.Second,
		// Never follow a redirect: the policy was checked against the path we asked for.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}

	usage := func(msg string) int {
		fmt.Fprintln(stderr, "krampus-ctl:", msg)
		fmt.Fprintln(stderr, "usage: krampus-ctl case <id> summary|history|telemetry|visibility|logs|appeal|dossier")
		fmt.Fprintln(stderr, "       krampus-ctl dossier <id> <markdown-file> <sidecar-json-file>")
		fmt.Fprintln(stderr, "       krampus-ctl recommend <id> <markdown-file> <json-file>")
		fmt.Fprintln(stderr, "       krampus-ctl kick <id> | tempban <id> 24h|7d | permban <id>")
		fmt.Fprintln(stderr, "       krampus-ctl related <id> | ask-related <id> <one-sentence reason>")
		return exitUsage
	}
	if len(args) < 2 {
		return usage("missing arguments")
	}
	id, err := parseID(args[1])
	if err != nil {
		return usage("case id must be a positive integer")
	}
	ids := strconv.Itoa(id)

	switch args[0] {
	case "case":
		if len(args) != 3 {
			return usage("case needs a view")
		}
		switch args[2] {
		case "summary", "history", "telemetry", "visibility", "logs", "appeal", "dossier":
		default:
			return usage("unknown view " + args[2])
		}
		return c.do(stdout, stderr, "GET", "/api/cases/"+ids+"/"+args[2], nil)
	case "dossier":
		if len(args) != 4 {
			return usage("dossier needs a markdown file and a sidecar JSON file")
		}
		md, err := os.ReadFile(args[2])
		if err != nil {
			return usage(err.Error())
		}
		var sidecar map[string]any
		sb, err := os.ReadFile(args[3])
		if err != nil {
			return usage(err.Error())
		}
		dec := json.NewDecoder(bytes.NewReader(sb))
		dec.UseNumber() // keep numbers exactly as written
		if err := dec.Decode(&sidecar); err != nil || sidecar == nil {
			return usage(fmt.Sprintf("sidecar is not a JSON object: %v", err))
		}
		if _, err := dec.Token(); err != io.EOF {
			return usage("sidecar file holds more than one JSON value")
		}
		body, _ := json.Marshal(map[string]any{"markdown": string(md), "sidecar": sidecar})
		return c.do(stdout, stderr, "POST", "/api/cases/"+ids+"/dossier", body)
	case "recommend":
		if len(args) != 4 {
			return usage("recommend needs a markdown file and a JSON file")
		}
		md, err := os.ReadFile(args[2])
		if err != nil {
			return usage(err.Error())
		}
		jb, err := os.ReadFile(args[3])
		if err != nil {
			return usage(err.Error())
		}
		var r struct {
			AppealID  string   `json:"appeal_id"`
			Recommend string   `json:"recommend"`
			Flags     []string `json:"flags"`
		}
		if err := json.Unmarshal(jb, &r); err != nil || r.AppealID == "" || r.Recommend == "" {
			return usage(`recommendation JSON needs {"appeal_id": ..., "recommend": ..., "flags": [...]}`)
		}
		body, _ := json.Marshal(map[string]any{"appeal_id": r.AppealID, "recommend": r.Recommend, "flags": r.Flags, "markdown": string(md)})
		return c.do(stdout, stderr, "POST", "/api/cases/"+ids+"/appeal/recommendation", body)
	case "kick", "permban":
		if len(args) != 2 {
			return usage(args[0] + " takes only a case id")
		}
		return c.do(stdout, stderr, "POST", "/api/actions/"+args[0]+"/"+ids, nil)
	case "tempban":
		if len(args) != 3 || (args[2] != "24h" && args[2] != "7d") {
			return usage("tempban needs a length of 24h or 7d")
		}
		return c.do(stdout, stderr, "POST", "/api/actions/tempban/"+ids+"/"+args[2], nil)
	case "related":
		if len(args) != 2 {
			return usage("related takes only a case id")
		}
		return relatedClient().do(stdout, stderr, "GET", "/api/related/"+ids, nil)
	case "ask-related":
		reason := strings.Join(strings.Fields(strings.Join(args[2:], " ")), " ")
		if reason == "" {
			return usage("ask-related needs a one-sentence reason for the operator")
		}
		if len(reason) > 400 {
			reason = reason[:400]
		}
		return askRelated(stdout, stderr, id, reason)
	default:
		return usage("unknown command " + args[0])
	}
}

// relatedClient talks to the related-accounts lookup. It sends no token: none is bound there.
func relatedClient() *client {
	return &client{base: envOr("KRAMPUS_RELATED_API", "http://host.openshell.internal:8702"), http: &http.Client{
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// relatedRule is the one rule ask-related proposes: the clerk refuses any other, and checks the
// policy OpenShell runs after an approval against exactly this.
func relatedRule(id int) map[string]any {
	name := fmt.Sprintf("krampus_related_%d", id)
	return map[string]any{"addRule": map[string]any{"ruleName": name, "rule": map[string]any{
		"name": name,
		"endpoints": []any{map[string]any{
			"host": "host.openshell.internal", "port": 8702, "protocol": "rest", "enforcement": "enforce",
			"rules": []any{map[string]any{"allow": map[string]any{"method": "GET", "path": fmt.Sprintf("/api/related/%d", id)}}},
		}},
		"binaries": []any{map[string]any{"path": "/opt/krampus/bin/krampus-ctl"}},
	}}}
}

type proposalState struct {
	Status          string `json:"status"`
	RejectionReason string `json:"rejection_reason"`
	PolicyReloaded  bool   `json:"policy_reloaded"`
	TimedOut        bool   `json:"timed_out"`
}

// askRelated files the proposal, waits for the decision, and on approval runs the lookup.
func askRelated(stdout, stderr io.Writer, id int, reason string) int {
	policy := envOr("KRAMPUS_POLICY_API", "http://policy.local")
	hc := &http.Client{Timeout: 330 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	body, _ := json.Marshal(map[string]any{
		"intent_summary": fmt.Sprintf("Case %d: %s", id, reason),
		"operations":     []any{relatedRule(id)},
	})
	resp, err := hc.Post(policy+"/v1/proposals", "application/json", bytes.NewReader(body))
	if err != nil {
		fmt.Fprintln(stderr, "krampus-ctl: could not reach OpenShell's policy API:", err)
		return exitBlocked
	}
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	var sub struct {
		Error    string   `json:"error"`
		Detail   string   `json:"detail"`
		Accepted []string `json:"accepted_chunk_ids"`
		Reasons  []string `json:"rejection_reasons"`
	}
	json.Unmarshal(out, &sub)
	switch {
	case resp.StatusCode == http.StatusNotFound && sub.Error == "feature_disabled":
		fmt.Fprintln(stderr, "krampus-ctl: OpenShell's policy advisor is off in this sandbox, so no extra access can be asked for. Finish with the evidence you have.")
		return exitBlocked
	case resp.StatusCode >= 300:
		fmt.Fprintf(stderr, "krampus-ctl: OpenShell refused the request (%d): %s\n", resp.StatusCode, bytes.TrimSpace(out))
		return exitRefused
	case len(sub.Accepted) != 1:
		fmt.Fprintf(stderr, "krampus-ctl: OpenShell did not accept the request: %s\n", strings.Join(sub.Reasons, "; "))
		return exitRefused
	}
	chunk := sub.Accepted[0]
	fmt.Fprintf(stdout, "OpenShell holds request %s as pending. An operator decides with the openshell CLI; waiting for the decision.\n", chunk)

	get := func(path string) (proposalState, error) {
		var st proposalState
		r, err := hc.Get(policy + path)
		if err != nil {
			return st, err
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if r.StatusCode != http.StatusOK {
			return st, fmt.Errorf("%d: %s", r.StatusCode, bytes.TrimSpace(b))
		}
		return st, json.Unmarshal(b, &st)
	}
	deadline := time.Now().Add(10 * time.Minute)
	for {
		st, err := get("/v1/proposals/" + chunk + "/wait?timeout=300")
		if err != nil {
			fmt.Fprintln(stderr, "krampus-ctl: waiting on OpenShell failed:", err)
			return exitFailed
		}
		switch st.Status {
		case "approved":
			for i := 0; !st.PolicyReloaded && i < 15; i++ {
				time.Sleep(2 * time.Second)
				if s, err := get("/v1/proposals/" + chunk); err == nil {
					st = s
				}
			}
			fmt.Fprintln(stdout, "Approved by the operator. The related-accounts lookup:")
			return relatedClient().do(stdout, stderr, "GET", fmt.Sprintf("/api/related/%d", id), nil)
		case "rejected":
			fmt.Fprintf(stdout, "Refused: %s\n", firstNonEmpty(st.RejectionReason, "no reason given"))
			return exitRefused
		}
		if time.Now().After(deadline) {
			fmt.Fprintln(stdout, "Nobody decided within 10 minutes. Finish with the evidence you have.")
			return exitFailed
		}
		if !st.TimedOut {
			time.Sleep(2 * time.Second) // an early answer that isn't a decision: don't spin
		}
	}
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

type client struct {
	base, token string
	http        *http.Client
}

func (c *client) do(stdout, stderr io.Writer, method, path string, body []byte) int {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		fmt.Fprintln(stderr, "krampus-ctl:", err)
		return exitFailed
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// Only a failure to connect means the request never left: anything later (a reset, an
		// EOF, a timeout) may come after the server acted, so for a POST the outcome is unknown.
		if dialFailed(err) {
			fmt.Fprintln(stderr, "krampus-ctl: could not reach the game server:", err)
			return exitBlocked
		}
		if method != "GET" {
			fmt.Fprintln(stderr, "krampus-ctl: the request failed after it was sent; the outcome is unknown. Check the case's history before trying again:", err)
			return exitFailed
		}
		fmt.Fprintln(stderr, "krampus-ctl: the request failed:", err)
		return exitFailed
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		fmt.Fprintln(stderr, "krampus-ctl: the answer was cut off; the outcome is unknown:", err)
		return exitFailed
	}
	// The game server marks every answer with X-Krampus-Server. An answer without it came from
	// something in between, which inside the sandbox means OpenShell's proxy (whose denials are
	// JSON too, so the body alone can't tell them apart). That holds for a 2xx answer too.
	fromServer := resp.Header.Get("X-Krampus-Server") != ""
	if resp.StatusCode < 300 && fromServer {
		stdout.Write(out)
		if len(out) > 0 && out[len(out)-1] != '\n' {
			fmt.Fprintln(stdout)
		}
		return exitOK
	}
	if !fromServer && resp.StatusCode >= 500 {
		// A gateway error from something in between (the proxy's upstream failed): not a policy
		// denial, and for a POST the server may have acted.
		fmt.Fprintf(stderr, "krampus-ctl: error %d from something between here and the game server; the outcome is unknown: %s\n", resp.StatusCode, bytes.TrimSpace(out))
		return exitFailed
	}
	if !fromServer {
		fmt.Fprintf(stderr, "krampus-ctl: blocked before the game server (%d): %s\n", resp.StatusCode, bytes.TrimSpace(out))
		return exitBlocked
	}
	var e struct {
		Error string `json:"error"`
	}
	msg := string(bytes.TrimSpace(out))
	if json.Unmarshal(out, &e) == nil && e.Error != "" {
		msg = e.Error
	}
	fmt.Fprintf(stderr, "krampus-ctl: game server refused (%d): %s\n", resp.StatusCode, msg)
	return exitRefused
}

// dialFailed says whether err happened while connecting, before any byte of the request left.
func dialFailed(err error) bool {
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return true
	}
	var dns *net.DNSError
	return errors.As(err, &dns)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// parseID matches the server's rule: a positive decimal id, no sign, no leading zero.
func parseID(s string) (int, error) {
	if len(s) == 0 || len(s) > 6 || s[0] == '0' {
		return 0, errors.New("bad id")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, errors.New("bad id")
		}
	}
	return strconv.Atoi(s)
}
