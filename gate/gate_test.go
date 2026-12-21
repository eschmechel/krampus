package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	pb "github.com/eschmechel/krampus/internal/interceptorpb"
	"google.golang.org/protobuf/types/known/structpb"
)

var basePolicy = map[string]any{"version": 1, "filesystem": map[string]any{"readOnly": []any{"/usr", "/opt/krampus"}, "readWrite": []any{"/tmp"}},
	"landlock": map[string]any{"compatibility": "HARD_REQUIREMENT"}}

func newGate(log *bytes.Buffer) *Gate {
	canon, _ := json.Marshal(basePolicy)
	g := &Gate{name: "krampus-gate", audience: "urn:test", version: "test", operator: "krampus-operator",
		agent: "krampus-agent", image: "krampus-sandbox:dev", basePolicy: string(canon),
		now: func() time.Time { return time.Unix(0, 0) }}
	if log != nil { // a nil *bytes.Buffer in an io.Writer is not a nil interface
		g.log = log
	}
	return g
}

func eval(method string, principal map[string]string, op, current map[string]any) *pb.InterceptorEvaluation {
	ev := &pb.InterceptorEvaluation{Service: service, Method: method, Principal: principal}
	v := &pb.ValidateEvaluation{}
	if op != nil {
		v.ProposedOperation, _ = structpb.NewStruct(op)
	}
	if current != nil {
		v.CurrentState, _ = structpb.NewStruct(current)
	}
	ev.Phase = &pb.InterceptorEvaluation_Validate{Validate: v}
	return ev
}

var (
	operator   = map[string]string{"kind": "operator", "subject": "krampus-operator"}
	agent      = map[string]string{"kind": "user", "subject": "krampus-agent"}
	otherUser  = map[string]string{"kind": "user", "subject": "openshell-client"}
	fakeOp     = map[string]string{"kind": "sandbox", "subject": "krampus-operator", "sandbox_id": "x"}
	supervisor = map[string]string{"kind": "sandbox", "sandbox_id": "abc", "source": "bootstrap_jwt"}
)

func create(spec map[string]any) map[string]any {
	return map[string]any{"name": "oc-1", "spec": spec}
}

func goodSpec() map[string]any {
	return map[string]any{"template": map[string]any{"image": "krampus-sandbox:dev"}, "policy": basePolicy}
}

func TestDecisions(t *testing.T) {
	var log bytes.Buffer
	g := newGate(&log)
	withNet := goodSpec()
	withNet["policy"] = map[string]any{"version": 1, "networkPolicies": map[string]any{"krampus_case": map[string]any{}}}
	otherImage := goodSpec()
	otherImage["template"] = map[string]any{"image": "evil.example/krampus-sandbox:dev"}
	writable := goodSpec()
	writable["policy"] = map[string]any{"version": 1, "filesystem": map[string]any{"readWrite": []any{"/opt/krampus"}}}
	withProvider := goodSpec()
	withProvider["providers"] = []any{"krampus-admin"}
	unknownField := goodSpec()
	unknownField["resourceRequirements"] = map[string]any{"memory": "1Gi"}
	templateDriver := goodSpec()
	templateDriver["template"] = map[string]any{"image": "krampus-sandbox:dev", "driverConfig": map[string]any{"binds": []any{"/:/host"}}}

	for _, tc := range []struct {
		name      string
		method    string
		principal map[string]string
		op        map[string]any
		want      bool
	}{
		{"operator approves", "ApproveDraftChunk", operator, map[string]any{}, true},
		{"operator sets policy", "UpdateConfig", operator, map[string]any{"sandbox": "oc-1"}, true},
		{"agent approves", "ApproveDraftChunk", agent, map[string]any{}, false},
		{"agent sets policy", "UpdateConfig", agent, map[string]any{}, false},
		{"agent attaches provider", "AttachSandboxProvider", agent, map[string]any{}, false},
		{"agent exposes a service", "ExposeService", agent, map[string]any{}, false},
		{"agent opens ssh", "CreateSshSession", agent, map[string]any{}, true},
		{"agent deletes its sandbox", "DeleteSandbox", agent, map[string]any{}, true},
		{"other user", "CreateSshSession", otherUser, map[string]any{}, false},
		{"sandbox posing as operator", "ApproveDraftChunk", fakeOp, map[string]any{}, false},
		{"no kind", "ApproveDraftChunk", map[string]string{"subject": "krampus-operator"}, map[string]any{}, false},
		{"create ok", "CreateSandbox", agent, create(goodSpec()), true},
		{"create with network", "CreateSandbox", agent, create(withNet), false},
		{"create other image", "CreateSandbox", agent, create(otherImage), false},
		{"create writable /opt/krampus", "CreateSandbox", agent, create(writable), false},
		{"create with provider", "CreateSandbox", agent, create(withProvider), false},
		{"create unknown spec field", "CreateSandbox", agent, create(unknownField), false},
		{"create template driver config", "CreateSandbox", agent, create(templateDriver), false},
		{"create unknown top field", "CreateSandbox", agent, map[string]any{"spec": goodSpec(), "workloadTemplate": "x"}, false},
		{"create no operation", "CreateSandbox", agent, nil, false},
		{"operator create anything", "CreateSandbox", operator, create(withNet), true},
	} {
		res, _ := g.Evaluate(context.Background(), eval(tc.method, tc.principal, tc.op, nil))
		if res.GetAllowed() != tc.want {
			t.Errorf("%s: allowed=%v, want %v (%s)", tc.name, res.GetAllowed(), tc.want, res.GetReason())
		}
		if !res.GetAllowed() && res.GetStatusCode() != "PERMISSION_DENIED" {
			t.Errorf("%s: status %q", tc.name, res.GetStatusCode())
		}
	}
	if n := strings.Count(log.String(), "\n"); n != 21 {
		t.Fatalf("decision log has %d lines", n)
	}
}

func TestSupervisorCalls(t *testing.T) {
	g := newGate(nil)
	cur := map[string]any{"policy": map[string]any{"networkPolicies": map[string]any{"krampus_case": map[string]any{"name": "krampus_case_17"}}}}
	sup := func(method string, op map[string]any) *pb.InterceptorResult {
		res, _ := g.Evaluate(context.Background(), eval(method, supervisor, op, cur))
		return res
	}
	same := map[string]any{"sandbox": "oc-1", "policy": cur["policy"]}
	for name, tc := range map[string]struct {
		method string
		op     map[string]any
		want   bool
	}{
		"own policy, unchanged":  {"UpdateConfig", same, true},
		"policy without network": {"UpdateConfig", map[string]any{"sandbox": "oc-1", "policy": map[string]any{"version": 1}}, true},
		"proposal":               {"SubmitPolicyAnalysis", map[string]any{"sandbox": "oc-1"}, true},
		"no operation":           {"UpdateConfig", nil, false},
		"global true":            {"UpdateConfig", map[string]any{"global": true}, false},
		"global as a string":     {"UpdateConfig", map[string]any{"global": "true"}, false},
		"a setting":              {"UpdateConfig", map[string]any{"sandbox": "oc-1", "settingKey": "proposal_approval_mode"}, false},
		"merge operations":       {"UpdateConfig", map[string]any{"sandbox": "oc-1", "mergeOperations": []any{map[string]any{}}}, false},
		"wider network":          {"UpdateConfig", map[string]any{"sandbox": "oc-1", "policy": map[string]any{"networkPolicies": map[string]any{"any": map[string]any{}}}}, false},
		"approve":                {"ApproveDraftChunk", map[string]any{}, false},
		"attach provider":        {"AttachSandboxProvider", map[string]any{}, false},
		"create sandbox":         {"CreateSandbox", create(goodSpec()), false},
	} {
		if r := sup(tc.method, tc.op); r.GetAllowed() != tc.want {
			t.Errorf("%s: allowed=%v, want %v (%s)", name, r.GetAllowed(), tc.want, r.GetReason())
		}
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestUnrecordedDecisionIsRefused(t *testing.T) {
	g := newGate(nil)
	g.log = failWriter{}
	res, _ := g.Evaluate(context.Background(), eval("ApproveDraftChunk", operator, map[string]any{}, nil))
	if res.GetAllowed() {
		t.Fatal("an operator approval was allowed although its decision could not be recorded")
	}
}

func TestManifest(t *testing.T) {
	g := newGate(nil)
	m, _ := g.Describe(context.Background(), &pb.DescribeRequest{})
	if m.GetFailurePolicy() != "fail_closed" || m.GetExpectedAudience() != "urn:test" {
		t.Fatalf("manifest: %v", m)
	}
	if got := m.GetExtension().GetProtocolVersion().GetMajor(); got != 1 {
		t.Fatalf("protocol major %d", got)
	}
	if len(m.GetBindings()) != len(bound) || len(bound) != 29 {
		t.Fatalf("%d bindings for %d bound RPCs", len(m.GetBindings()), len(bound))
	}
	for _, b := range m.GetBindings() {
		if !strings.HasPrefix(b.GetSelector().GetRpc(), "openshell.v1.OpenShell/") || b.GetFailurePolicy() != "fail_closed" ||
			len(b.GetPhases()) != 1 || b.GetPhases()[0] != pb.GatewayInterceptorPhase_GATEWAY_INTERCEPTOR_PHASE_VALIDATE {
			t.Errorf("binding %v", b)
		}
	}
}

// The gateway sends no current state for UpdateConfig (v0.1.12). A supervisor's startup sync of
// the policy it already enforces must pass, or every sandbox fails at gateway restart.
func TestSupervisorStartupSyncWithoutCurrentState(t *testing.T) {
	g := newGate(nil)
	op := map[string]any{"sandbox": "oc-1", "workspaceScope": map[string]any{"workspace": "krampus"},
		"policy": map[string]any{"version": 1, "networkPolicies": map[string]any{"krampus_case": map[string]any{}}}}
	res, _ := g.Evaluate(context.Background(), eval("UpdateConfig", supervisor, op, nil))
	if !res.GetAllowed() {
		t.Fatalf("startup sync refused: %s", res.GetReason())
	}
	op["settingKey"] = "proposal_approval_mode"
	if res, _ := g.Evaluate(context.Background(), eval("UpdateConfig", supervisor, op, nil)); res.GetAllowed() {
		t.Fatal("a setting change rode along on a supervisor sync")
	}
}

func TestNewFieldsAreRefused(t *testing.T) {
	g := newGate(nil)
	ctx := context.Background()
	sync := map[string]any{"sandbox": "oc-1", "policy": map[string]any{"version": 1}, "providers": []any{"krampus-admin"}}
	if res, _ := g.Evaluate(ctx, eval("UpdateConfig", supervisor, sync, nil)); res.GetAllowed() {
		t.Error("a supervisor sync carrying providers was allowed")
	}
	for _, k := range []string{"logLevel", "environment"} {
		spec := goodSpec()
		spec[k] = map[string]any{"RUST_LOG": "off"}
		if k == "logLevel" {
			spec[k] = "off"
		}
		if res, _ := g.Evaluate(ctx, eval("CreateSandbox", agent, create(spec), nil)); res.GetAllowed() {
			t.Errorf("a create setting %s was allowed", k)
		}
	}
	if res, _ := g.Evaluate(ctx, eval("CreateSandbox", agent, create(goodSpec()), nil)); !res.GetAllowed() {
		t.Errorf("the plain create was refused: %s", res.GetReason())
	}
}
