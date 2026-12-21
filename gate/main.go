// Command krampus-gate is a fail-closed OpenShell gateway interceptor that enforces D4 and keeps
// OpenClaw's own certificate to the sandbox lifecycle. It binds every RPC OpenShell v0.1.12 lets
// an interceptor bind and decides each call from an allowlist per caller:
//
//   - the operator certificate (kind "operator", CN=krampus-operator): everything;
//   - OpenClaw's certificate (kind "user", CN=krampus-agent): create, start, stop, suspend,
//     resume and delete sandboxes and open SSH sessions. A create must use the pinned image and
//     the pinned base policy, with no providers and no unknown fields;
//   - sandbox supervisors (kind "sandbox"): UpdateConfig that widens nothing, and Policy Advisor
//     proposals;
//   - anyone else: nothing.
//
// It listens on a unix socket that only the gateway's user can reach, and appends one JSON line
// per decision to -log (synced) for the chain-of-custody verifier.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	pb "github.com/eschmechel/krampus/internal/interceptorpb"
	"google.golang.org/grpc"
)

const version = "0.2.0"

func main() {
	socket := flag.String("socket", "", "unix socket path to listen on (required)")
	name := flag.String("name", "krampus-gate", "interceptor name; must match the gateway config")
	audience := flag.String("audience", "", "audience the gateway is configured with (default urn:openshell:extension:interceptor:<name>)")
	operator := flag.String("operator", "krampus-operator", "certificate subject of the operator")
	agent := flag.String("agent", "krampus-agent", "certificate subject of OpenClaw's user")
	image := flag.String("image", "krampus-sandbox:dev", "the only image OpenClaw may start sandboxes from")
	basePolicy := flag.String("base-policy", "", "JSON file: the only starting policy OpenClaw may use, as the gateway sends it (protobuf JSON)")
	logPath := flag.String("log", "", "append decisions as JSON lines here (required)")
	debugPath := flag.String("debug", "", "optional: append redacted CreateSandbox and supervisor operations here")
	flag.Parse()

	if err := run(*socket, *name, *audience, *operator, *agent, *image, *basePolicy, *logPath, *debugPath); err != nil {
		fmt.Fprintln(os.Stderr, "krampus-gate:", err)
		os.Exit(1)
	}
}

func run(socket, name, audience, operator, agent, image, basePolicyPath, logPath, debugPath string) error {
	if socket == "" || logPath == "" {
		return errors.New("-socket and -log are required")
	}
	// Unpinned, a create would be checked only for "no network rules": OpenClaw could pick any
	// image or a starting policy with /opt/krampus writable. The gate refuses to run that way.
	if image == "" || basePolicyPath == "" {
		return errors.New("-image and -base-policy are required")
	}
	if audience == "" {
		audience = "urn:openshell:extension:interceptor:" + name
	}
	g := &Gate{name: name, audience: audience, version: version, operator: operator, agent: agent,
		image: image, now: time.Now}
	if basePolicyPath != "" {
		b, err := os.ReadFile(basePolicyPath)
		if err != nil {
			return err
		}
		var v any
		if err := json.Unmarshal(b, &v); err != nil {
			return fmt.Errorf("%s: %w", basePolicyPath, err)
		}
		canon, _ := json.Marshal(v)
		g.basePolicy = string(canon)
	}
	logf, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	defer logf.Close()
	g.log, g.sync = logf, logf.Sync
	if debugPath != "" {
		d, err := os.OpenFile(debugPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		defer d.Close()
		g.debug = io.Writer(d)
	}

	if err := os.MkdirAll(filepath.Dir(socket), 0o700); err != nil {
		return err
	}
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		return err
	}

	srv := grpc.NewServer()
	pb.RegisterGatewayInterceptorServer(srv, g)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); srv.GracefulStop() }()
	pinned := "not pinned"
	if g.basePolicy != "" {
		pinned = "pinned"
	}
	fmt.Fprintf(os.Stderr, "krampus-gate %s: %s on %s, operator %s, agent %s, image %s, base policy %s\n",
		version, name, socket, operator, agent, image, pinned)
	return srv.Serve(ln)
}
