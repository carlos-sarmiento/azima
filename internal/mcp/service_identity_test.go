package mcp

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/carlos-sarmiento/nebartva/go/nebartvaresource"

	"github.com/carlos-sarmiento/azima/internal/nebartva"
)

// Wire versions of Nebartva's service API answers.
const (
	authorizationVersion  = "nebartva.request-authorization.v1"
	authenticationVersion = "nebartva.request-authentication.v1"
)

// serviceAuthority is a fake Nebartva authority standing behind the real
// resource package and the real adapter, so a test asserts the response the
// caller actually receives rather than a decision a stub hands back. It
// verifies every attestation as principal and allows exactly the capability
// types named in allows.
type serviceAuthority struct {
	server       *httptest.Server
	auth         *nebartva.Authorizer
	principal    string
	allows       map[string]bool
	authorize    int
	authenticate int
	capabilities []string
}

func newServiceAuthority(t *testing.T, principal string, allows map[string]bool) *serviceAuthority {
	t.Helper()
	a := &serviceAuthority{principal: principal, allows: allows}
	principalObject := map[string]any{"agent_id": principal, "runtime_id": "azima", "session_fingerprint": "fp"}
	a.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/request-authenticate":
			a.authenticate++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version": authenticationVersion, "authenticated": true, "agent_id": principal,
				"expires_at": 4102444800, "retry": false, "principal": principalObject,
			})
		case "/v1/request-authorize":
			a.authorize++
			var asked map[string]any
			if json.NewDecoder(r.Body).Decode(&asked) != nil {
				t.Errorf("the authorization request is not JSON")
			}
			capability, _ := capabilityOf(asked)
			a.capabilities = append(a.capabilities, capability)
			if !a.allows[capability] {
				// The ordinary denial. Nebartva answers it without a
				// principal, so nothing downstream can tell a service
				// identity from an agent on this path.
				_ = json.NewEncoder(w).Encode(map[string]any{
					"version": authorizationVersion, "allowed": false, "reason": "grant_required",
					"expires_at": nil, "retry": false,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version": authorizationVersion, "allowed": true, "grant_id": "grant-1",
				"scope": "agent", "expires_at": nil, "retry": false, "principal": principalObject,
			})
		default:
			t.Errorf("unexpected authority path %s", r.URL.Path)
		}
	}))
	t.Cleanup(a.server.Close)
	config, err := nebartvaresource.LoadConfig(map[string]any{
		"authority_url": a.server.URL, "service_id": nebartva.ServiceID,
		"service_token": strings.Repeat("s", 32), "validation_token": strings.Repeat("v", 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	a.auth = nebartva.New(config, nebartvaresource.WithTransport(a.server.Client().Transport))
	return a
}

// capabilityOf reads the capability type the authority was asked about.
func capabilityOf(asked map[string]any) (string, bool) {
	capability, _ := asked["capability"].(map[string]any)
	typeName, _ := capability["type"].(string)
	return typeName, typeName != ""
}

// callAs sends one JSON-RPC message to the MCP server as an attested caller.
func callAs(t *testing.T, s *Server, body string) (int, string) {
	t.Helper()
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader(body))
	r.Header.Set("Nebartva-Request", "attested-by-caller")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func toolCallBody(tool string, args map[string]any) string {
	encoded, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
	return string(encoded)
}

// TestServiceIdentityThroughTheRealAdapter is the regression test for the
// resource package's refusal of a Nebartva service identity (an agent ID
// beginning "service.") on an MCP path. It runs the real adapter over a fake
// authority, so what it checks is the response the caller actually receives.
//
// Where the caller's grant would be honoured, the package refuses the allow
// with 403 service_identity_http_only and Azima names the HTTP API instead of
// a grant that could never make MCP right.
//
// Where no grant matches, 1.4.0 denies the capability before it identifies the
// caller, so Azima has no verified service principal to refuse and answers the
// ordinary grant hint. That is the agreed 1.4.0 semantics, and
// this pins it: the denial must stay the SDK's, not become an invented one.
func TestServiceIdentityThroughTheRealAdapter(t *testing.T) {
	t.Run("a granted service identity is refused on MCP", func(t *testing.T) {
		for _, tool := range []string{"list_ports", "attach_port"} {
			args := map[string]any{}
			if tool == "attach_port" {
				args["port"] = "upper-blue"
			}
			a := newServiceAuthority(t, "service.scheduler", map[string]bool{"usb.list": true, "usb.port": true})
			s := server(t)
			s.Auth = a.auth
			code, body := callAs(t, s, toolCallBody(tool, args))
			if code != http.StatusForbidden {
				t.Fatalf("%s: %d %s", tool, code, body)
			}
			if !strings.Contains(body, "not MCP") {
				t.Fatalf("%s: %s", tool, body)
			}
			if strings.Contains(body, "grant required") || strings.Contains(body, "usb.") {
				t.Fatalf("%s names a grant a service identity cannot use: %s", tool, body)
			}
			if a.authorize != 1 {
				t.Fatalf("%s: authorize=%d", tool, a.authorize)
			}
		}
	})
	t.Run("listing is refused on identity alone", func(t *testing.T) {
		a := newServiceAuthority(t, "service.scheduler", map[string]bool{})
		s := server(t)
		s.Auth = a.auth
		code, body := callAs(t, s, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}")
		if code != http.StatusForbidden || !strings.Contains(body, "not MCP") {
			t.Fatalf("tools/list: %d %s", code, body)
		}
		if a.authenticate != 1 || a.authorize != 0 {
			t.Fatalf("authenticate=%d authorize=%d, want the refusal on identity alone", a.authenticate, a.authorize)
		}
	})
	t.Run("an ungranted service identity keeps the ordinary denial", func(t *testing.T) {
		for _, tc := range []struct{ tool, capability, payload, extra string }{
			{"list_ports", "usb.list", "{\"resource\":\"azima\"}", ""},
			{"attach_port", "usb.port", "{\"port\":\"upper-blue\"}", ", standing false"},
		} {
			a := newServiceAuthority(t, "service.scheduler", map[string]bool{})
			s := server(t)
			s.Auth = a.auth
			args := map[string]any{}
			if tc.tool == "attach_port" {
				args["port"] = "upper-blue"
			}
			code, body := callAs(t, s, toolCallBody(tc.tool, args))
			want := fmt.Sprintf("Nebartva grant required: type %s, payload %s, service azima, scope %s%s", tc.capability, tc.payload, nebartva.ScopeFor(tc.capability), tc.extra)
			if code != http.StatusForbidden || !strings.Contains(body, want) {
				t.Fatalf("%s: %d %s, want the ordinary denial naming %s", tc.tool, code, body, want)
			}
			if strings.Contains(body, "not MCP") {
				t.Fatalf("%s invented a refusal the SDK never gave: %s", tc.tool, body)
			}
			if a.authorize != 1 || len(a.capabilities) != 1 || a.capabilities[0] != tc.capability {
				t.Fatalf("%s: authorize=%d capabilities=%v", tc.tool, a.authorize, a.capabilities)
			}
		}
	})
	// The control: the same authority and server admit an ordinary agent
	// whose grant matches, so the refusal above is about the caller's kind.
	t.Run("an ordinary agent with the grant is served", func(t *testing.T) {
		a := newServiceAuthority(t, "alice", map[string]bool{"usb.list": true})
		s := server(t)
		s.Auth = a.auth
		code, body := callAs(t, s, toolCallBody("list_ports", map[string]any{}))
		if code != 200 || !strings.Contains(body, "upper-blue") {
			t.Fatalf("agent: %d %s", code, body)
		}
	})
}
