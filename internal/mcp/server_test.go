package mcp

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/go/nebartvaresource"

	"github.com/carlos-sarmiento/azima/internal/claims"
	"github.com/carlos-sarmiento/azima/internal/hostusb"
	"github.com/carlos-sarmiento/azima/internal/nebartva"
)

// fakeAuth identifies the agent from a test header and grants what the
// grants map allows, as standing grants when standing is set.
type fakeAuth struct {
	grants   map[string]bool
	standing bool
}

func (f fakeAuth) AuthenticateIdentity(_ context.Context, r *http.Request, _ []byte) (nebartva.Decision, int) {
	return nebartva.Decision{AgentID: r.Header.Get("X-Agent")}, 0
}

func (f fakeAuth) Authorize(_ context.Context, r *http.Request, _ []byte, cap, device string) (nebartva.Decision, int) {
	agent := r.Header.Get("X-Agent")
	if !f.grants[agent+" "+cap+" "+device] {
		return nebartva.Decision{}, http.StatusForbidden
	}
	if f.standing {
		return nebartva.Decision{AgentID: agent, GrantID: agent + "-grant"}, 0
	}
	exp := time.Now().Add(time.Hour)
	return nebartva.Decision{AgentID: agent, GrantID: agent + "-grant", ExpiresAt: &exp}, 0
}

type inv map[string]hostusb.Device

func (i inv) Devices() map[string]hostusb.Device { return i }

type kernel struct{}

func (kernel) Status(string) int              { return 0 }
func (kernel) Disconnect(string) error        { return nil }
func (kernel) MatchBusIDs() ([]string, error) { return nil, nil }
func (kernel) Free(string) error              { return nil }
func (kernel) Stranded([]string) []string     { return nil }

type grants struct{}

func (grants) GrantActive(context.Context, string) (bool, error) { return true, nil }

func server(t *testing.T) *Server {
	devices := inv{"303a-1001-X": {ID: "303a-1001-X", Port: "upper-blue", BusID: "1-1.1", VendorID: "303a", ProductID: "1001", Speed: "12"}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ports := []string{"lower-blue", "upper-blue"}
	m, err := claims.New(filepath.Join(t.TempDir(), "claims.json"), ports, kernel{}, grants{}, devices, log)
	if err != nil {
		t.Fatal(err)
	}
	return &Server{
		Auth:      fakeAuth{grants: map[string]bool{"alice usb.list ": true, "carol usb.list ": true, "alice usb.port upper-blue": true, "carol usb.port upper-blue": true}},
		Inventory: devices, Claims: m, Ports: ports, Version: "test", Log: log,
	}
}

func call(t *testing.T, s *Server, agent, tool string, args map[string]any) (int, map[string]any, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader(string(body)))
	r.Header.Set("X-Agent", agent)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out, w.Body.String()
}

func TestToolsFlow(t *testing.T) {
	s := server(t)
	dev := map[string]any{"port": "upper-blue"}

	if code, _, body := call(t, s, "bob", "list_ports", map[string]any{}); code != 403 || !strings.Contains(body, `type usb.list, payload {"resource":"azima"}, service azima, scope agent`) || strings.Contains(body, "standing false") {
		t.Fatalf("ungranted list: %d %s", code, body)
	}
	if code, _, body := call(t, s, "bob", "attach_port", dev); code != 403 || !strings.Contains(body, `type usb.port, payload {"port":"upper-blue"}, service azima, scope session, standing false`) {
		t.Fatalf("ungranted attach: %d %s", code, body)
	}
	if _, out, _ := call(t, s, "alice", "attach_port", dev); out["result"].(map[string]any)["isError"] == true {
		t.Fatalf("attach: %v", out)
	}
	_, out, _ := call(t, s, "carol", "list_ports", map[string]any{})
	ports := out["result"].(map[string]any)["structuredContent"].(map[string]any)["ports"].([]any)
	if len(ports) != 2 || ports[0].(map[string]any)["port"] != "lower-blue" || len(ports[0].(map[string]any)["devices"].([]any)) != 0 || ports[0].(map[string]any)["held_by"] != nil {
		t.Fatalf("every configured port is listed, empty ones too: %v", ports)
	}
	upper := ports[1].(map[string]any)
	if d := upper["devices"].([]any); len(d) != 1 || d[0].(map[string]any)["device_id"] != "303a-1001-X" || d[0].(map[string]any)["port"] != "upper-blue" {
		t.Fatalf("upper-blue devices: %v", upper)
	}
	held := upper["held_by"].(map[string]any)
	if held["agent_id"] != "alice" || held["grant_expires_at"] != nil {
		t.Fatalf("carol should see alice holding it without alice's grant details: %v", held)
	}
	_, out, _ = call(t, s, "carol", "attach_port", dev)
	res := out["result"].(map[string]any)
	if res["isError"] != true || !strings.Contains(res["content"].([]any)[0].(map[string]any)["text"].(string), "held by agent alice") {
		t.Fatalf("carol attach should name the holder: %v", res)
	}
	_, out, _ = call(t, s, "carol", "release_port", dev)
	if out["result"].(map[string]any)["isError"] != true {
		t.Fatal("carol released alice's port")
	}
	_, out, _ = call(t, s, "alice", "release_port", dev)
	if out["result"].(map[string]any)["isError"] == true {
		t.Fatalf("release: %v", out)
	}
	if _, out, _ = call(t, s, "carol", "attach_port", dev); out["result"].(map[string]any)["isError"] == true {
		t.Fatalf("carol attach after release: %v", out)
	}
}

// Nebartva decides which grant applies; a standing port grant it reports
// (an operator override) is honored.
func TestStandingPortGrantIsHonored(t *testing.T) {
	s := server(t)
	auth := s.Auth.(fakeAuth)
	auth.standing = true
	s.Auth = auth
	_, out, _ := call(t, s, "alice", "attach_port", map[string]any{"port": "upper-blue"})
	res := out["result"].(map[string]any)
	if res["isError"] == true {
		t.Fatalf("standing attach: %v", res)
	}
	if sc := res["structuredContent"].(map[string]any); sc["port"] != "upper-blue" || sc["grant_expires_at"] != nil {
		t.Fatalf("standing attach result: %v", sc)
	}
}

func TestProtocolEdges(t *testing.T) {
	s := server(t)
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"unknown_tool", map[string]any{}},
		{"attach_port", map[string]any{"port": "../etc"}},
		{"attach_port", map[string]any{"port": "side-panel"}},
		{"attach_port", map[string]any{"device_id": "303a-1001-X"}},
		{"attach_port", map[string]any{"port": "upper-blue", "extra": 1}},
		{"list_ports", map[string]any{"x": 1}},
	} {
		if _, out, _ := call(t, s, "alice", tc.tool, tc.args); out["error"].(map[string]any)["code"] != float64(-32602) {
			t.Errorf("%s %v: %v", tc.tool, tc.args, out)
		}
	}
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}`))
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), "-32600") {
		t.Fatalf("duplicate keys accepted: %s", w.Body)
	}
	r = httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), "release_port") {
		t.Fatalf("tools/list: %s", w.Body)
	}
}

// identityOnly authenticates an X-Agent caller and fails every grant check,
// so a request it admits went through the identity-only path.
type identityOnly struct{ fakeAuth }

func (identityOnly) AuthenticateIdentity(_ context.Context, r *http.Request, _ []byte) (nebartva.Decision, int) {
	if r.Header.Get("X-Agent") == "" {
		return nebartva.Decision{}, http.StatusUnauthorized
	}
	return nebartva.Decision{AgentID: r.Header.Get("X-Agent")}, 0
}

func TestServerDiscoverNeedsIdentityOnly(t *testing.T) {
	s := server(t)
	s.Auth = identityOnly{}
	post := func(agent, method string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":{}}`))
		if agent != "" {
			r.Header.Set("X-Agent", agent)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	if w := post("bob", "initialize"); w.Code != 200 || !strings.Contains(w.Body.String(), `"result"`) {
		t.Fatalf("initialize: %d %s", w.Code, w.Body)
	}
	// Not implemented, so a JSON-RPC method-not-found with HTTP 200: the
	// client falls back to initialize instead of failing the connection.
	if w := post("bob", "server/discover"); w.Code != 200 || !strings.Contains(w.Body.String(), `"code":-32601`) {
		t.Fatalf("server/discover: %d %s", w.Code, w.Body)
	}
	if w := post("", "server/discover"); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous server/discover: %d %s", w.Code, w.Body)
	}
	if code, _, body := call(t, s, "bob", "list_ports", map[string]any{}); code != 403 {
		t.Fatalf("ungranted tools/call: %d %s", code, body)
	}
}

// A gateway lists Azima under its own dotted issuer identity with no
// grant. Every listing answers on authentication alone through the real
// Nebartva authorizer, and a tool call is still refused without the grant.
func TestGatewayListsWithoutGrant(t *testing.T) {
	grantCalls := 0
	authority := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/request-authenticate":
			w.Write([]byte(`{"version":"nebartva.request-authentication.v1","authenticated":true,"agent_id":"mcpgw.gateway","expires_at":4102444800,"retry":false,"principal":{"agent_id":"mcpgw.gateway","runtime_id":"mcpgw","session_fingerprint":"fp-gateway"}}`))
		case "/v1/request-authorize":
			grantCalls++
			w.Write([]byte(`{"version":"nebartva.request-authorization.v1","allowed":false,"reason":"no_matching_grant","expires_at":null,"retry":false}`))
		}
	}))
	defer authority.Close()
	config, err := nebartvaresource.LoadConfig(map[string]any{"authority_url": authority.URL, "service_id": "azima", "service_token": strings.Repeat("s", 32), "validation_token": strings.Repeat("v", 32)})
	if err != nil {
		t.Fatal(err)
	}
	auth := nebartva.New(config, nebartvaresource.WithTransport(authority.Client().Transport))
	s := server(t)
	s.Auth = auth
	post := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/mcp", strings.NewReader(body))
		r.Header.Set("Nebartva-Request", "relayed-attestation")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	for _, method := range []string{"initialize", "ping", "tools/list", "prompts/list", "resources/list", "resources/templates/list"} {
		w := post(`{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":{}}`)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"result"`) {
			t.Fatalf("%s: %d %s", method, w.Code, w.Body)
		}
		if method == "tools/list" && !strings.Contains(w.Body.String(), `"list_ports"`) {
			t.Fatalf("tools/list returned no tools: %s", w.Body)
		}
	}
	if grantCalls != 0 {
		t.Fatalf("listing consulted grants %d times", grantCalls)
	}
	if w := post(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_ports","arguments":{}}}`); w.Code != http.StatusForbidden || grantCalls != 1 {
		t.Fatalf("call without a grant: %d %s", w.Code, w.Body)
	}
}
