package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	pb "github.com/eschmechel/krampus/internal/interceptorpb"
	"google.golang.org/protobuf/types/known/structpb"
)

// bound lists every RPC OpenShell v0.1.12 lets an interceptor bind (the gateway's interceptable
// route allowlist). The gate binds all of them and decides each call from an allowlist per
// caller, so a write RPC nobody thought about is refused rather than let through.
var bound = []string{
	"CreateSandbox", "AttachSandboxProvider", "DetachSandboxProvider", "DeleteSandbox",
	"StopSandbox", "StartSandbox", "SuspendSandbox", "ResumeSandbox", "CreateSshSession",
	"ExposeService", "DeleteService", "RevokeSshSession", "CreateProvider",
	"ImportProviderProfiles", "UpdateProviderProfiles", "UpdateProvider", "ConfigureProviderRefresh",
	"RotateProviderCredential", "DeleteProviderRefresh", "DeleteProvider", "DeleteProviderProfile",
	"UpdateConfig", "SubmitPolicyAnalysis", "ApproveDraftChunk", "RejectDraftChunk",
	"ApproveAllDraftChunks", "EditDraftChunk", "UndoDraftChunk", "ClearDraftChunks",
}

// agentAllowed is what OpenClaw's own certificate may do: run the lifecycle of its sandboxes
// and open SSH sessions into them. CreateSandbox is further checked (createSandboxProblem).
// Everything else, including policy, settings, proposals and providers, is the operator's.
var agentAllowed = map[string]bool{
	"CreateSandbox": true, "DeleteSandbox": true, "StopSandbox": true, "StartSandbox": true,
	"SuspendSandbox": true, "ResumeSandbox": true, "CreateSshSession": true, "RevokeSshSession": true,
}

// supervisorAllowed is what a sandbox supervisor (principal kind "sandbox", gateway-minted JWT)
// may do: report its own config at startup and submit Policy Advisor proposals from the agent.
var supervisorAllowed = map[string]bool{"UpdateConfig": true, "SubmitPolicyAnalysis": true}

const service = "openshell.v1.OpenShell"

// Gate implements openshell.gateway_interceptor.v1.GatewayInterceptor.
type Gate struct {
	pb.UnimplementedGatewayInterceptorServer

	name     string
	audience string
	version  string
	operator string // certificate subject of the operator (principal kind "operator")
	agent    string // certificate subject of OpenClaw's user (principal kind "user")

	// What a CreateSandbox from the agent must look like (see createSandboxProblem).
	image      string // the only image the agent may start sandboxes from
	basePolicy string // canonical JSON of the only starting policy, "" = not pinned yet

	mu    sync.Mutex
	log   io.Writer // one JSON line per decision
	sync  func() error
	debug io.Writer // optional: redacted operations, to learn request shapes
	now   func() time.Time
}

// Describe returns the manifest: one validate-phase binding per bound RPC, fail closed.
func (g *Gate) Describe(ctx context.Context, req *pb.DescribeRequest) (*pb.InterceptorManifest, error) {
	m := &pb.InterceptorManifest{
		Name:             g.name,
		FailurePolicy:    "fail_closed",
		ExpectedAudience: g.audience,
		Extension: &pb.PeerMetadata{
			ProtocolVersion:       &pb.ProtocolVersion{Major: 1, Minor: 0},
			ImplementationName:    "krampus-gate",
			ImplementationVersion: g.version,
			SupportedCapabilities: []string{"openshell.gateway-interceptor.contract"},
		},
	}
	for _, method := range bound {
		m.Bindings = append(m.Bindings, &pb.InterceptorBinding{
			Id:            "guard-" + strings.ToLower(method),
			Selector:      &pb.InterceptorSelector{Rpc: service + "/" + method},
			Phases:        []pb.GatewayInterceptorPhase{pb.GatewayInterceptorPhase_GATEWAY_INTERCEPTOR_PHASE_VALIDATE},
			FailurePolicy: "fail_closed",
		})
	}
	return m, nil
}

// SnapshotProviderProfiles: the gate supplies no provider profiles.
func (g *Gate) SnapshotProviderProfiles(ctx context.Context, req *pb.ProviderProfileSnapshotRequest) (*pb.ProviderProfileSnapshot, error) {
	return &pb.ProviderProfileSnapshot{Revision: "0"}, nil
}

// Evaluate decides one operation and records the decision. A decision that cannot be recorded
// is turned into a refusal: the record is what the verifier checks.
func (g *Gate) Evaluate(ctx context.Context, ev *pb.InterceptorEvaluation) (*pb.InterceptorResult, error) {
	res := g.decide(ev)
	if err := g.record(ev, res); err != nil {
		return &pb.InterceptorResult{Allowed: false, StatusCode: "UNAVAILABLE",
			Reason: "krampus gate: could not record the decision: " + err.Error()}, nil
	}
	return res, nil
}

func methodName(ev *pb.InterceptorEvaluation) string {
	m := ev.GetMethod()
	if i := strings.LastIndex(m, "/"); i >= 0 {
		m = m[i+1:]
	}
	return m
}

func (g *Gate) decide(ev *pb.InterceptorEvaluation) *pb.InterceptorResult {
	p := ev.GetPrincipal()
	kind, subject, method := p["kind"], p["subject"], methodName(ev)
	annotate := map[string]string{"krampus_gate_kind": kind, "krampus_gate_subject": subject}
	allow := func(why string) *pb.InterceptorResult {
		annotate["krampus_gate"] = why
		return &pb.InterceptorResult{Allowed: true, LogAnnotations: annotate}
	}
	deny := func(why string) *pb.InterceptorResult {
		annotate["krampus_gate"] = "denied"
		return &pb.InterceptorResult{Allowed: false, StatusCode: "PERMISSION_DENIED",
			Reason: "krampus gate: " + why, LogAnnotations: annotate}
	}
	if ev.GetValidate() == nil {
		return deny("only the validate phase is bound; got another phase for " + method)
	}
	op := ev.GetValidate().GetProposedOperation()

	switch kind {
	case "operator":
		if subject != "" && subject == g.operator {
			return allow("operator")
		}
		return deny(fmt.Sprintf("operator principal %q is not %s", subject, g.operator))

	case "sandbox":
		// Sandbox supervisors run outside the agent's workload, which never holds their token.
		annotate["krampus_gate_sandbox"] = p["sandbox_id"]
		if !supervisorAllowed[method] {
			return deny("a sandbox supervisor may not call " + method)
		}
		if method == "UpdateConfig" {
			if why := supervisorUpdateProblem(op, ev.GetValidate().GetCurrentState()); why != "" {
				return deny(why)
			}
		}
		return allow("supervisor:" + strings.ToLower(method))

	case "user":
		if subject == "" || subject != g.agent {
			return deny(fmt.Sprintf("user %q may not call %s; only %s (OpenClaw) and the operator are known", subject, method, g.agent))
		}
		if !agentAllowed[method] {
			return deny(fmt.Sprintf("only %s may call %s (D4); %s is OpenClaw's certificate", g.operator, method, subject))
		}
		if method == "CreateSandbox" {
			if why := g.createSandboxProblem(op); why != "" {
				return deny(why)
			}
		}
		return allow("agent:" + strings.ToLower(method))
	}
	// Fail closed: a principal the gate can't identify is never allowed a bound call.
	return deny(fmt.Sprintf("unknown principal kind %q", kind))
}

// supervisorUpdateProblem allows a supervisor's UpdateConfig only as a policy sync: not
// gateway-global, no settings, no merge operations. At startup a supervisor re-sends the policy
// it already enforces (observed on v0.1.12: policy, sandbox and workspaceScope). The gateway
// gives the gate no current state for UpdateConfig, so the gate cannot compare that policy with
// the stored one, and the principal carries a sandbox id while the operation names the sandbox,
// so it cannot match those either. It relies on OpenShell's own trust model here: the
// supervisor is the enforcing component and the agent's workload never holds its token.
func supervisorUpdateProblem(op, current *structpb.Struct) string {
	if op == nil {
		return "a supervisor UpdateConfig with no operation to check"
	}
	f := op.GetFields()
	// An allowlist of what a policy sync sends (observed: policy, sandbox, workspaceScope).
	// Settings, merge operations, providers or any field a later version adds are refused.
	for k, v := range f {
		switch k {
		case "policy", "sandbox", "workspaceScope":
		case "global":
			if !isFalse(v) {
				return "a sandbox supervisor may not change gateway-global config"
			}
		default:
			if !isEmpty(v) {
				return "a sandbox supervisor may not set " + k
			}
		}
	}
	if pol := f["policy"].GetStructValue(); pol != nil && current != nil && len(current.GetFields()) > 0 {
		// If a gateway version ever does send the current state, hold the sync to it.
		want := current.GetFields()["policy"].GetStructValue().GetFields()["networkPolicies"]
		if got := pol.GetFields()["networkPolicies"]; !isEmpty(got) && canonical(got) != canonical(want) {
			return "a sandbox supervisor may not change the sandbox's network rules"
		}
	}
	return ""
}

// createSandboxProblem returns why a CreateSandbox from OpenClaw's certificate is refused, or
// "". It is an allowlist: the image must be the pinned Krampus image, the starting policy must
// be the pinned base policy (no network), no providers, and no spec field the gate doesn't know.
// proposed_operation is the CreateSandboxRequest in protobuf JSON (lowerCamelCase).
func (g *Gate) createSandboxProblem(op *structpb.Struct) string {
	if op == nil {
		return "CreateSandbox arrived with no proposed operation to check"
	}
	for k := range op.GetFields() {
		switch k {
		case "spec", "name", "labels", "annotations", "workspaceScope", "requestId", "awaitMainProcessAttachment":
		default:
			return "CreateSandbox field " + k + " is not allowed for OpenClaw"
		}
	}
	spec := op.GetFields()["spec"].GetStructValue()
	if spec == nil {
		return "CreateSandbox has no spec"
	}
	for k, v := range spec.GetFields() {
		switch k {
		case "policy", "template", "tty", "command", "restartPolicy":
		case "logLevel", "environment":
			// OpenClaw sends neither (gate debug dump, Dec 19). A log level could quiet the
			// supervisor's audit log; environment could steer the supervisor or the workload.
			if !isEmpty(v) {
				return "a sandbox created by OpenClaw may not set " + k
			}
		case "providers":
			if !isEmpty(v) {
				return "a sandbox created by OpenClaw may not attach providers; the operator attaches credentials"
			}
		default:
			return "spec field " + k + " is not allowed for OpenClaw"
		}
	}
	tpl := spec.GetFields()["template"].GetStructValue()
	for k, v := range tpl.GetFields() {
		switch k {
		case "image", "labels", "annotations":
		default:
			if !isEmpty(v) {
				return "template field " + k + " is not allowed for OpenClaw"
			}
		}
	}
	if img := tpl.GetFields()["image"].GetStringValue(); g.image != "" && img != g.image {
		return fmt.Sprintf("OpenClaw may only start sandboxes from %s, not %q", g.image, img)
	}
	policy := spec.GetFields()["policy"].GetStructValue()
	if policy == nil {
		return "a sandbox created by OpenClaw must name its starting policy (base.yaml)"
	}
	if np := policy.GetFields()["networkPolicies"]; !isEmpty(np) {
		return "a sandbox created by OpenClaw must start with no network rules; the clerk adds each case's rules"
	}
	if g.basePolicy != "" && canonical(structpb.NewStructValue(policy)) != g.basePolicy {
		return "the starting policy is not the pinned base policy (filesystem, landlock or process differ)"
	}
	return ""
}

// canonical renders a value as JSON with sorted keys, for comparing two values.
func canonical(v *structpb.Value) string {
	if v == nil {
		return "null"
	}
	b, _ := json.Marshal(v.AsInterface()) // encoding/json sorts map keys
	return string(b)
}

func isEmpty(v *structpb.Value) bool {
	if v == nil {
		return true
	}
	switch x := v.GetKind().(type) {
	case *structpb.Value_NullValue:
		return true
	case *structpb.Value_StringValue:
		return x.StringValue == ""
	case *structpb.Value_BoolValue:
		return !x.BoolValue
	case *structpb.Value_NumberValue:
		return x.NumberValue == 0
	case *structpb.Value_ListValue:
		return len(x.ListValue.GetValues()) == 0
	case *structpb.Value_StructValue:
		return len(x.StructValue.GetFields()) == 0
	}
	return false
}

func isFalse(v *structpb.Value) bool {
	b, ok := v.GetKind().(*structpb.Value_BoolValue)
	return ok && !b.BoolValue
}

// summarize names what an operation touches without copying values (setting values could hold
// anything): its top-level fields, the setting key, the sandbox and the network policy names.
func summarize(op *structpb.Struct) map[string]any {
	if op == nil {
		return nil
	}
	f := op.GetFields()
	out := map[string]any{}
	keys := make([]string, 0, len(f))
	for k := range f {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out["fields"] = keys
	for _, k := range []string{"sandbox", "settingKey", "global", "name", "chunkId"} {
		if v, ok := f[k]; ok {
			out[k] = v.AsInterface()
		}
	}
	policy := f["policy"].GetStructValue()
	if spec := f["spec"].GetStructValue(); spec != nil {
		policy = spec.GetFields()["policy"].GetStructValue()
		if img := spec.GetFields()["template"].GetStructValue().GetFields()["image"]; img != nil {
			out["image"] = img.GetStringValue()
		}
	}
	if np := policy.GetFields()["networkPolicies"].GetStructValue(); np != nil {
		names := make([]string, 0, len(np.GetFields()))
		for k := range np.GetFields() {
			names = append(names, k)
		}
		sort.Strings(names)
		out["network_policies"] = names
	}
	if mo := f["mergeOperations"].GetListValue(); mo != nil {
		out["merge_operations"] = len(mo.GetValues())
	}
	return out
}

// redact copies a value with every string inside an "environment" map replaced, for the debug
// dump. Everything else in these operations is policy, names and images.
func redact(v any, underEnv bool) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = redact(val, underEnv || k == "environment")
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = redact(val, underEnv)
		}
		return out
	case string:
		if underEnv {
			return "<redacted>"
		}
	}
	return v
}

func (g *Gate) record(ev *pb.InterceptorEvaluation, res *pb.InterceptorResult) error {
	if g.log == nil {
		return nil
	}
	line := map[string]any{
		"time":      g.now().UTC().Format(time.RFC3339Nano),
		"method":    ev.GetMethod(),
		"binding":   ev.GetBindingId(),
		"principal": ev.GetPrincipal(), // the gateway documents these values as non-secret
		"allowed":   res.GetAllowed(),
		"reason":    res.GetReason(),
		"operation": summarize(ev.GetValidate().GetProposedOperation()),
	}
	b, err := json.Marshal(line)
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, err := g.log.Write(append(b, '\n')); err != nil {
		return err
	}
	if g.sync != nil {
		if err := g.sync(); err != nil {
			return err
		}
	}
	if g.debug != nil {
		m := methodName(ev)
		if m == "CreateSandbox" || ev.GetPrincipal()["kind"] == "sandbox" {
			d, _ := json.Marshal(map[string]any{"time": line["time"], "method": m, "principal": ev.GetPrincipal(),
				"allowed":       res.GetAllowed(),
				"operation":     redact(ev.GetValidate().GetProposedOperation().AsMap(), false),
				"current_state": redact(ev.GetValidate().GetCurrentState().AsMap(), false)})
			g.debug.Write(append(d, '\n'))
		}
	}
	return nil
}
