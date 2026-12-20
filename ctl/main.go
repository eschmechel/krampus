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
//
// Exit codes: 0 done, 1 refused by the game server, 2 usage error, 3 blocked before reaching
// the server (OpenShell policy or network), 4 other failure. A POST that times out exits 4
// with "outcome unknown": the sanction may have been applied, so check the case's history
// before trying again (the server refuses a second sentence for a case anyway).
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
	default:
		return usage("unknown command " + args[0])
	}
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
		var ne net.Error
		if method != "GET" && errors.As(err, &ne) && ne.Timeout() {
			fmt.Fprintln(stderr, "krampus-ctl: no answer in time; the outcome is unknown. Check the case's history before trying again:", err)
			return exitFailed
		}
		fmt.Fprintln(stderr, "krampus-ctl: could not reach the game server:", err)
		return exitBlocked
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
