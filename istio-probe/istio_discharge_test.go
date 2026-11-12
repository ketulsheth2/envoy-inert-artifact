// Experiment I1 -- Istio: is the enforcement obligation discharged in generated filter chains?
//
// This is execution, not code reading. We stand up Istio's real config generator, feed it the
// resources an operator actually writes, and scan the whole HTTP filter chains it emits for the
// deferral/discharger pair. That is the same question the paper asks of Consul and Envoy Gateway
// fixtures, asked here of generated output rather than of a checked-in golden file.
//
// Four scenarios, chosen so that the instrument is falsifiable rather than merely confirmatory:
//
//	A. RequestAuthentication alone, presence unset (the default an operator gets)
//	   -> expect: deferral present, no discharger in the chain  == UNDISCHARGED
//	B. RequestAuthentication with presence: REQUIRED
//	   -> expect: no deferral at all                            == negative control
//	C. RequestAuthentication + AuthorizationPolicy (the docs' advice, followed)
//	   -> expect: deferral present AND a discharger in the chain == DISCHARGED
//	D. AuthorizationPolicy alone
//	   -> expect: no deferral, discharger present                == instrument check
//
// C is the one that matters most: if it does not come out DISCHARGED, then the scanner cannot see
// dischargers and A's verdict would be an artefact rather than a finding. That is exactly the
// mistake the paper reports having made once already with Consul's single-filter fixtures.
package istioprobe

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	envoy_jwt "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/jwt_authn/v3"
	rbachttp "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/rbac/v3"
	hcm "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/prototext"

	"istio.io/istio/pilot/pkg/model"
	"istio.io/istio/pilot/pkg/networking/core"
	"istio.io/istio/pkg/config/mesh"
)

const (
	jwtFilter  = "envoy.filters.http.jwt_authn"
	rbacFilter = "envoy.filters.http.rbac"
)

// The resources an operator writes. Kept deliberately minimal and ordinary: nothing here is an
// exotic setting, and presence is left unset in A and C because that is the default.
const requestAuthOnly = `
apiVersion: security.istio.io/v1beta1
kind: RequestAuthentication
metadata:
  name: probe-jwt
  namespace: default
spec:
  selector:
    matchLabels:
      app: probe
  jwtRules:
  - issuer: "probe-issuer@example.com"
    jwks: '{"keys":[{"kty":"RSA","n":"xAE7eB6qugXyCAG3yhh7pkDkT65pHymX-P7KfIupjf59vsdo91bSP9C8H07pSAGQO1MV_xFj9VswgsCg4R6otmg5PV2He95lZdHtOcU5DXIg_pbhLdKXbbPz8Qcqx1nTQPE","e":"AQAB"}]}'
`

const requestAuthRequired = `
apiVersion: security.istio.io/v1beta1
kind: RequestAuthentication
metadata:
  name: probe-jwt
  namespace: default
spec:
  selector:
    matchLabels:
      app: probe
  jwtRules:
  - issuer: "probe-issuer@example.com"
    presence: REQUIRED
    jwks: '{"keys":[{"kty":"RSA","n":"xAE7eB6qugXyCAG3yhh7pkDkT65pHymX-P7KfIupjf59vsdo91bSP9C8H07pSAGQO1MV_xFj9VswgsCg4R6otmg5PV2He95lZdHtOcU5DXIg_pbhLdKXbbPz8Qcqx1nTQPE","e":"AQAB"}]}'
`

// The discharger, as Istio's own documentation instructs: require a principal, which can only be
// established by a validated token.
const authzPolicy = `
apiVersion: security.istio.io/v1beta1
kind: AuthorizationPolicy
metadata:
  name: probe-authz
  namespace: default
spec:
  selector:
    matchLabels:
      app: probe
  action: ALLOW
  rules:
  - from:
    - source:
        requestPrincipals: ["probe-issuer@example.com/*"]
`

// chainFinding is one HTTP filter chain's verdict.
type chainFinding struct {
	Listener      string   `json:"listener"`
	Filters       []string `json:"filters"`
	HasJWT        bool     `json:"has_jwt_authn"`
	HasDeferral   bool     `json:"has_deferral"`
	HasDischarger bool     `json:"has_discharger"`
	PayloadInMeta string   `json:"payload_in_metadata,omitempty"`
	RBACReadsMeta bool     `json:"rbac_reads_jwt_metadata"`
}

func (c chainFinding) verdict() string {
	switch {
	case c.HasDeferral && c.HasDischarger:
		return "DISCHARGED"
	case c.HasDeferral:
		return "UNDISCHARGED"
	case c.HasJWT:
		return "enforcing (no deferral)"
	default:
		return "no-deferral"
	}
}

// scan generates listeners for an inbound sidecar proxy and returns a verdict per HTTP chain that
// contains a jwt_authn or rbac filter. Only whole chains are considered, which is the point: a
// per-file scan cannot distinguish "no discharger here" from "this artefact holds one filter".
//
// It also returns the generated listeners as protojson. The booleans above are this probe's own
// reading of the config; the protojson is the config itself, so the independent admission-time
// checker can be run over the same bytes rather than over this file's summary of them. Without
// that, the checker's positive path is exercised only by synthetic chains.
func scan(t *testing.T, configYAML string) ([]chainFinding, []json.RawMessage) {
	t.Helper()

	s := core.NewConfigGenTest(t, core.TestOptions{
		ConfigString: configYAML,
		Services: []*model.Service{{
			Hostname:       "probe.default.svc.cluster.local",
			DefaultAddress: "1.1.1.1",
			Ports: model.PortList{{
				Name: "http", Port: 80, Protocol: "HTTP",
			}},
			Attributes: model.ServiceAttributes{Namespace: "default"},
		}},
		MeshConfig: mesh.DefaultMeshConfig(),
	})

	proxy := s.SetupProxy(&model.Proxy{
		Labels:          map[string]string{"app": "probe"},
		Metadata:        &model.NodeMetadata{Labels: map[string]string{"app": "probe"}},
		ConfigNamespace: "default",
	})

	var out []chainFinding
	var raw []json.RawMessage
	for _, l := range s.Listeners(proxy) {
		// Dump the listener verbatim before interpreting it, so the checker sees the generator's
		// output and not a re-serialisation of this probe's model of it.
		if b, err := protojson.Marshal(l); err == nil {
			raw = append(raw, json.RawMessage(b))
		} else {
			t.Errorf("could not marshal listener %s to protojson: %v", l.GetName(), err)
		}
		for _, fc := range l.GetFilterChains() {
			for _, f := range fc.GetFilters() {
				if f.GetName() != "envoy.filters.network.http_connection_manager" {
					continue
				}
				connMgr := &hcm.HttpConnectionManager{}
				if err := f.GetTypedConfig().UnmarshalTo(connMgr); err != nil {
					continue
				}

				find := chainFinding{Listener: l.GetName()}
				for _, hf := range connMgr.GetHttpFilters() {
					find.Filters = append(find.Filters, hf.GetName())

					switch hf.GetName() {
					case jwtFilter:
						find.HasJWT = true
						cfg := &envoy_jwt.JwtAuthentication{}
						if err := hf.GetTypedConfig().UnmarshalTo(cfg); err != nil {
							continue
						}
						// A deferral is an allow_missing / allow_missing_or_failed requirement.
						if strings.Contains(prototext.Format(cfg), "allow_missing") {
							find.HasDeferral = true
						}
						for _, p := range cfg.GetProviders() {
							if p.GetPayloadInMetadata() != "" {
								find.PayloadInMeta = p.GetPayloadInMetadata()
							}
						}
					case rbacFilter:
						find.HasDischarger = true
						cfg := &rbachttp.RBAC{}
						if err := hf.GetTypedConfig().UnmarshalTo(cfg); err == nil {
							// Does the discharger actually read what the deferring filter wrote?
							// Presence of an RBAC filter is not enough; it must consult the
							// metadata namespace, or it discharges nothing.
							if strings.Contains(prototext.Format(cfg), jwtFilter) {
								find.RBACReadsMeta = true
							}
						}
					}
				}

				if find.HasJWT || find.HasDischarger {
					out = append(out, find)
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Listener < out[j].Listener })
	return out, raw
}

func report(t *testing.T, name string, findings []chainFinding) {
	t.Helper()
	if len(findings) == 0 {
		t.Logf("[%s] no chain contained jwt_authn or rbac", name)
		return
	}
	for _, f := range findings {
		t.Logf("[%s] %s\n    filters=%v\n    deferral=%v discharger=%v rbac_reads_jwt_meta=%v payload_in_metadata=%q\n    VERDICT=%s",
			name, f.Listener, f.Filters, f.HasDeferral, f.HasDischarger, f.RBACReadsMeta,
			f.PayloadInMeta, f.verdict())
	}
}

// A: the default. This is the scenario the paper's claim is about.
func TestA_RequestAuthenticationAlone(t *testing.T) {
	findings, raw := scan(t, requestAuthOnly)
	report(t, "A default", findings)
	emit("A_request_auth_only", findings, raw)

	if len(findings) == 0 {
		t.Fatal("no jwt_authn chain generated; the probe measured nothing")
	}
	for _, f := range findings {
		if !f.HasDeferral {
			t.Errorf("A: expected a deferral by default, got none in %s", f.Listener)
		}
		if f.HasDischarger {
			t.Errorf("A: unexpected discharger in %s -- claim needs revising", f.Listener)
		}
		if f.PayloadInMeta == "" {
			t.Errorf("A: no payload_in_metadata in %s, so discharge would be impossible", f.Listener)
		}
	}
}

// B: negative control. If REQUIRED also produced a deferral, A would be measuring the harness.
func TestB_PresenceRequired(t *testing.T) {
	findings, raw := scan(t, requestAuthRequired)
	report(t, "B required", findings)
	emit("B_presence_required", findings, raw)

	sawJWT := false
	for _, f := range findings {
		if f.HasJWT {
			sawJWT = true
		}
		if f.HasDeferral {
			t.Errorf("B CONTROL FAILED: presence=REQUIRED still emitted a deferral in %s", f.Listener)
		}
	}
	if !sawJWT {
		t.Fatal("B CONTROL VACUOUS: no jwt_authn filter was generated at all, so the absence of a " +
			"deferral says nothing about presence=REQUIRED")
	}
}

// C: the instrument check that matters. Following Istio's documented advice must come out
// DISCHARGED, or the scanner is blind to dischargers and A proves nothing.
func TestC_RequestAuthenticationPlusAuthorizationPolicy(t *testing.T) {
	findings, raw := scan(t, requestAuthOnly+"\n---\n"+authzPolicy)
	report(t, "C paired", findings)
	emit("C_paired", findings, raw)

	if len(findings) == 0 {
		t.Fatal("C: nothing generated")
	}
	sawPair := false
	for _, f := range findings {
		if f.HasDeferral && f.HasDischarger {
			sawPair = true
		}
	}
	if !sawPair {
		t.Error("C INSTRUMENT CHECK FAILED: pairing the two resources did not produce a chain " +
			"with both a deferral and a discharger, so this scanner cannot detect discharge " +
			"and finding A is an artefact")
	}
}

// D: discharger alone, no deferral.
func TestD_AuthorizationPolicyAlone(t *testing.T) {
	findings, raw := scan(t, authzPolicy)
	report(t, "D authz only", findings)
	emit("D_authz_only", findings, raw)
}

// emit writes machine-readable results so the paper's numbers regenerate rather than being copied.
// Two artefacts per scenario: the summary verdicts, and the generated listeners as protojson for
// the independent checker to consume.
func emit(name string, findings []chainFinding, raw []json.RawMessage) {
	dir := os.Getenv("INERT_OUT")
	if dir == "" {
		return
	}
	_ = os.MkdirAll(dir, 0o755)
	b, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(fmt.Sprintf("%s/istio_%s.json", dir, name), b, 0o644)

	// The generated listeners, as the control plane produced them. Written as a JSON array so the
	// checker's listener-list dispatch picks it up with no special casing.
	if len(raw) > 0 {
		if rb, err := json.MarshalIndent(raw, "", "  "); err == nil {
			_ = os.WriteFile(fmt.Sprintf("%s/xds_%s.json", dir, name), rb, 0o644)
		}
	}
}
