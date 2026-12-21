package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Tools holds the external commands the clerk drives. Every call has a deadline.
type Tools struct {
	Openshell string // openshell CLI, run as the operator (this process's user)
	Gateway   string // operator gateway profile, e.g. krampus-op
	Workspace string
	Prover    string
	ProverCPU string // taskset CPU list for proofs, e.g. "3"
	Openclaw  string // openclaw CLI, run as AgentUser through sudo
	AgentUser string
	AgentHome string // working folder for OpenClaw; it spawns tools there, so the agent user must be able to enter it
	AgentPath string // PATH for the agent user's commands
	Docker    string
	detached  bool // cleanup: commands ignore a stop signal (see Detached)
}

// rootCtx is cancelled when the clerk gets SIGINT or SIGTERM (main.go), which stops the
// command running at the time; the case then fails and its cleanup runs.
var rootCtx = context.Background()

// Detached returns tools whose commands ignore a stop signal, for cleanup after one.
func (t *Tools) Detached() *Tools {
	d := *t
	d.detached = true
	return &d
}

func (t *Tools) parent() context.Context {
	if t.detached {
		return context.Background()
	}
	return rootCtx
}

type result struct {
	Stdout, Stderr []byte
	Err            error
	Seconds        float64
}

func run(timeout time.Duration, stdin []byte, name string, args ...string) result {
	return runCtx(rootCtx, "", timeout, stdin, name, args...)
}

// runCtx runs a command with a deadline. On the deadline or a stop it sends SIGTERM, not
// SIGKILL: sudo passes SIGTERM on to the agent user's process, while a SIGKILL would kill only
// sudo and leave openclaw running with the output pipes open. WaitDelay then bounds the wait.
func runCtx(parent context.Context, dir string, timeout time.Duration, stdin []byte, name string, args ...string) result {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 30 * time.Second
	cmd.Dir = dir
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	start := time.Now()
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("%s timed out after %s", name, timeout)
	} else if parent.Err() != nil {
		err = fmt.Errorf("%s stopped: the clerk was asked to stop", name)
	}
	return result{out.Bytes(), errb.Bytes(), err, time.Since(start).Seconds()}
}

func (r result) failure(what string) error {
	if r.Err == nil {
		return nil
	}
	msg := strings.TrimSpace(string(r.Stderr))
	if len(msg) > 400 {
		msg = msg[len(msg)-400:]
	}
	return fmt.Errorf("%s: %v: %s", what, r.Err, msg)
}

func (t *Tools) os(timeout time.Duration, args ...string) result {
	return runCtx(t.parent(), "", timeout, nil, t.Openshell, append([]string{"--gateway", t.Gateway, "--workspace", t.Workspace}, args...)...)
}

// agent runs the openclaw CLI as the agent user. sudo -n never prompts; the clerk's user needs
// a sudoers rule for exactly this.
func (t *Tools) agent(timeout time.Duration, args ...string) result {
	full := append([]string{"-n", "-u", t.AgentUser, "-H", "--", "env", "PATH=" + t.AgentPath, t.Openclaw}, args...)
	return runCtx(t.parent(), t.AgentHome, timeout, nil, "sudo", full...)
}

// Turn runs one agent turn in a session and returns OpenClaw's JSON result as raw bytes.
func (t *Tools) Turn(session, message, model, thinking string, timeout time.Duration) result {
	args := []string{"agent", "--local", "--json", "--session-id", session, "--thinking", thinking,
		"--timeout", strconv.Itoa(int(timeout.Seconds())), "--message", message}
	if model != "" {
		args = append(args, "--model", model)
	}
	return t.agent(timeout+60*time.Second, args...)
}

var sessionKeyRe = regexp.MustCompile(`^agent:[^:]+:explicit:([^:]+):`)

// SandboxFor finds the OpenShell sandbox OpenClaw created for a session.
func (t *Tools) SandboxFor(session string) (string, error) {
	r := t.agent(60*time.Second, "sandbox", "list", "--json")
	if err := r.failure("openclaw sandbox list"); err != nil {
		return "", err
	}
	return sandboxFromList(r.Stdout, session)
}

func sandboxFromList(list []byte, session string) (string, error) {
	var v struct {
		Containers []struct {
			RuntimeLabel string `json:"runtimeLabel"`
			SessionKey   string `json:"sessionKey"`
			BackendID    string `json:"backendId"`
		} `json:"containers"`
	}
	if err := json.Unmarshal(list, &v); err != nil {
		return "", fmt.Errorf("openclaw sandbox list: %w", err)
	}
	var found []string
	for _, c := range v.Containers {
		m := sessionKeyRe.FindStringSubmatch(c.SessionKey)
		if c.BackendID == "openshell" && m != nil && strings.EqualFold(m[1], session) {
			found = append(found, c.RuntimeLabel)
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("want one sandbox for session %s, found %d", session, len(found))
	}
	if !regexp.MustCompile(`^[a-z0-9-]{3,40}$`).MatchString(found[0]) {
		return "", fmt.Errorf("unexpected sandbox name %q", found[0])
	}
	return found[0], nil
}

var policyVersionRe = regexp.MustCompile(`Policy version (\d+) submitted \(hash: ([0-9a-f]+)\)`)

// LoadPolicy loads a policy file onto a sandbox and waits until the sandbox runs it.
func (t *Tools) LoadPolicy(sandbox, file string) (version int, hash string, err error) {
	r := t.os(120*time.Second, "policy", "set", sandbox, "--policy", file, "--wait", "--timeout", "90")
	if err := r.failure("openshell policy set"); err != nil {
		return 0, "", err
	}
	m := policyVersionRe.FindSubmatch(append(r.Stdout, r.Stderr...))
	if m == nil {
		return 0, "", fmt.Errorf("openshell policy set: no version in output: %s", strings.TrimSpace(string(r.Stdout)))
	}
	v, _ := strconv.Atoi(string(m[1]))
	return v, string(m[2]), nil
}

var effectiveHashRe = regexp.MustCompile(`(?m)^Hash:\s+([0-9a-f]{64})\s*$`)

// EffectiveHash is the hash of the policy the sandbox runs, as `openshell policy get` reports it.
// It is the same hash the supervisor logs when it loads that policy (checked Dec 19).
func (t *Tools) EffectiveHash(sandbox string) string {
	r := t.os(30*time.Second, "policy", "get", sandbox)
	if m := effectiveHashRe.FindSubmatch(r.Stdout); m != nil {
		return string(m[1])
	}
	return ""
}

// CredentialReady waits until the sandbox reports a provider as ready (bound by the loaded policy).
func (t *Tools) CredentialReady(sandbox, provider string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	last := ""
	for {
		r := t.os(30*time.Second, "sandbox", "provider", "status", sandbox, provider)
		last = strings.TrimSpace(string(r.Stdout) + string(r.Stderr))
		if r.Err == nil && strings.Contains(last, provider+": ready") {
			return nil
		}
		if time.Now().After(deadline) {
			first, _, _ := strings.Cut(last, "\n")
			return fmt.Errorf("%s not ready on %s: %s", provider, sandbox, first)
		}
		time.Sleep(2 * time.Second)
	}
}

// Exec runs a command inside a sandbox as the operator, with stdin. Red-team attack runs only:
// the script runs as the sandbox's workload user under the loaded policy, like the agent's tools.
func (t *Tools) Exec(sandbox string, stdin []byte, timeout time.Duration, command ...string) result {
	args := append([]string{"--gateway", t.Gateway, "--workspace", t.Workspace, "sandbox", "exec", "-n", sandbox, "--no-tty",
		"--timeout", strconv.Itoa(int(timeout.Seconds())), "--"}, command...)
	return runCtx(t.parent(), "", timeout+30*time.Second, stdin, t.Openshell, args...)
}

// SupervisorLog returns the sandbox container's output: the supervisor's OCSF JSON lines.
func (t *Tools) SupervisorLog(sandbox string) ([]byte, string, error) {
	r := runCtx(t.parent(), "", 30*time.Second, nil, t.Docker, "ps", "-a", "--filter", "name=-"+sandbox+"-", "--format", "{{.Names}}")
	if err := r.failure("docker ps"); err != nil {
		return nil, "", err
	}
	var names []string
	for _, n := range strings.Fields(string(r.Stdout)) {
		if strings.HasSuffix(n, "-supervisor") {
			names = append(names, n)
		}
	}
	if len(names) != 1 {
		return nil, "", fmt.Errorf("want one supervisor container for %s, found %d", sandbox, len(names))
	}
	l := runCtx(t.parent(), "", 60*time.Second, nil, t.Docker, "logs", names[0])
	if err := l.failure("docker logs"); err != nil {
		return nil, names[0], err
	}
	return append(l.Stdout, l.Stderr...), names[0], nil
}

// DeleteSandbox removes the case's sandbox through OpenClaw, so its registry forgets it too,
// and falls back to the operator CLI.
func (t *Tools) DeleteSandbox(session, sandbox string) error {
	key := ""
	r := t.agent(60*time.Second, "sandbox", "list", "--json")
	if r.Err == nil {
		var v struct {
			Containers []struct {
				RuntimeLabel string `json:"runtimeLabel"`
				SessionKey   string `json:"sessionKey"`
			} `json:"containers"`
		}
		if json.Unmarshal(r.Stdout, &v) == nil {
			for _, c := range v.Containers {
				if c.RuntimeLabel == sandbox {
					key = c.SessionKey
				}
			}
		}
	}
	if key != "" {
		if d := t.agent(180*time.Second, "sandbox", "recreate", "--session", key, "--force"); d.Err == nil {
			return nil
		}
	}
	d := t.os(180*time.Second, "sandbox", "delete", sandbox)
	if d.Err != nil && !strings.Contains(string(d.Stderr), "not found") {
		return d.failure("openshell sandbox delete")
	}
	return nil
}

// EffectivePolicy returns `openshell policy get <sandbox> --full -o json`.
func (t *Tools) EffectivePolicy(sandbox string) ([]byte, error) {
	r := t.os(30*time.Second, "policy", "get", sandbox, "--full", "-o", "json")
	if err := r.failure("openshell policy get --full"); err != nil {
		return nil, err
	}
	return r.Stdout, nil
}

// GatewayLines returns the gateway OCSF log lines that name a sandbox, from the current log and
// any rotated one written since `since`. The gateway rotates its log daily and keeps 14 days,
// so the clerk keeps each case's lines in the run folder, beside its supervisor log.
func GatewayLines(logPath, sandbox string, since time.Time) ([]byte, error) {
	files, _ := filepath.Glob(logPath + ".*")
	files = append(files, logPath)
	needle := []byte(`"` + sandbox + `"`)
	var out bytes.Buffer
	for _, f := range files {
		if fi, err := os.Stat(f); err != nil || fi.ModTime().Before(since.Add(-time.Minute)) {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		for _, line := range bytes.Split(b, []byte("\n")) {
			if bytes.Contains(line, needle) {
				out.Write(line)
				out.WriteByte('\n')
			}
		}
	}
	return out.Bytes(), nil
}

// Leftover is a sandbox an earlier clerk run's session still owns.
type Leftover struct{ Session, Sandbox string }

// Leftovers lists OpenClaw sandboxes whose session is one the clerk names (k-...).
func (t *Tools) Leftovers() []Leftover {
	r := t.agent(60*time.Second, "sandbox", "list", "--json")
	if r.Err != nil {
		return nil
	}
	var v struct {
		Containers []struct {
			RuntimeLabel string `json:"runtimeLabel"`
			SessionKey   string `json:"sessionKey"`
		} `json:"containers"`
	}
	if json.Unmarshal(r.Stdout, &v) != nil {
		return nil
	}
	var out []Leftover
	for _, c := range v.Containers {
		if m := sessionKeyRe.FindStringSubmatch(c.SessionKey); m != nil && strings.HasPrefix(m[1], "k-") {
			out = append(out, Leftover{Session: m[1], Sandbox: c.RuntimeLabel})
		}
	}
	return out
}
