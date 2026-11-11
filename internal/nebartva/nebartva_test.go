package nebartva

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/go/nebartvaresource"
)

const (
	version  = "nebartva.request-authorization.v1"
	authnVer = "nebartva.request-authentication.v1"
)

var (
	serviceToken    = strings.Repeat("s", 32)
	validationToken = strings.Repeat("v", 32)
)

func Assertion(agent string) string {
	encode := func(v any) string {
		b, _ := json.Marshal(v)
		return "header." + base64.RawURLEncoding.EncodeToString(b) + ".signature"
	}
	return encode(map[string]any{"version": "nebartva.request-attestation.v1", "aud": ServiceID, "assertion": encode(map[string]string{"version": "nebartva.local-session.v1", "aud": "nebartva-local-signer", "agent_id": agent})})
}

func authorizer(t *testing.T, handler http.HandlerFunc) *Authorizer {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	return New(testConfig(t, server.URL), nebartvaresource.WithTransport(server.Client().Transport))
}

func testConfig(t *testing.T, authority string) *nebartvaresource.Config {
	t.Helper()
	config, err := nebartvaresource.LoadConfig(map[string]any{
		"authority_url": authority, "service_id": ServiceID,
		"service_token": serviceToken, "validation_token": validationToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func mcpRequest(agent string, body []byte) *http.Request {
	r := httptest.NewRequest("POST", "/mcp", bytes.NewReader(body))
	r.Header.Set("Nebartva-Request", Assertion(agent))
	r.Header.Set("Content-Type", "application/json")
	return r
}

// requestedCapability decodes the capability Azima sent to the authority.
func requestedCapability(t *testing.T, r *http.Request) (capability map[string]json.RawMessage, digest string) {
	t.Helper()
	var v struct {
		Observed struct {
			Digest string `json:"body_sha256"`
		} `json:"observed_request"`
		Capability map[string]json.RawMessage `json:"capability"`
	}
	if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
		t.Errorf("decode: %v", err)
	}
	return v.Capability, v.Observed.Digest
}

func TestAuthorizeDeviceKeepsGrant(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
	expires := time.Now().Add(time.Hour).Unix()
	a := authorizer(t, func(w http.ResponseWriter, r *http.Request) {
		capability, got := requestedCapability(t, r)
		digest := sha256.Sum256(body)
		if r.URL.Path != "/v1/request-authorize" || r.Header.Get("Authorization") != "Bearer "+serviceToken || got != base64.RawURLEncoding.EncodeToString(digest[:]) {
			t.Errorf("request contract mismatch: %s %v", r.URL.Path, capability)
		}
		fmt.Fprintf(w, `{"version":%q,"allowed":true,"grant_id":"g1","scope":"session","expires_at":%d,"retry":false,"principal":{"agent_id":"alice","runtime_id":"runtime-1","session_fingerprint":"fp-1"}}`, version, expires)
	})
	d, status := a.Authorize(t.Context(), mcpRequest("alice", body), body, CapPort, "upper-blue")
	if status != 0 || d.AgentID != "alice" || d.GrantID != "g1" || d.ExpiresAt == nil || d.ExpiresAt.Unix() != expires {
		t.Fatalf("%+v %d", d, status)
	}
}

// Every check asks about the calling session (agent grants also cover it)
// without the retired allow_agent_fallback flag, so Nebartva alone decides
// which grant applies.
func TestAuthorizeAsksForSession(t *testing.T) {
	body := []byte(`{}`)
	for capability, payload := range map[string]string{CapPort: `{"port":"upper-blue"}`, CapList: `{"resource":"azima"}`} {
		a := authorizer(t, func(w http.ResponseWriter, r *http.Request) {
			c, _ := requestedCapability(t, r)
			if len(c) != 3 || string(c["type"]) != `"`+capability+`"` || string(c["payload"]) != payload || string(c["scope"]) != `"session"` {
				t.Errorf("%s: capability sent: %v", capability, c)
			}
			fmt.Fprintf(w, `{"version":%q,"allowed":true,"grant_id":"g","scope":"session","expires_at":%d,"retry":false,"principal":{"agent_id":"alice","runtime_id":"runtime-1","session_fingerprint":"fp-1"}}`, version, time.Now().Add(time.Hour).Unix())
		})
		if _, status := a.Authorize(t.Context(), mcpRequest("alice", body), body, capability, "upper-blue"); status != 0 {
			t.Fatalf("%s: %d", capability, status)
		}
	}
}

// Whatever grant Nebartva matched is honored: agent or session scope,
// standing or finite, however long. Operator overrides must take effect.
func TestAuthorizeHonorsTheAuthoritysDecision(t *testing.T) {
	body := []byte(`{}`)
	hour := time.Now().Add(time.Hour).Unix()
	beyondMax := time.Now().Unix() + MaxTTL + 3600
	cases := []struct {
		name, capability, scope string
		expires                 *int64
	}{
		{"port session", CapPort, "session", &hour},
		{"port agent fallback", CapPort, "agent", &hour},
		{"port standing agent", CapPort, "agent", nil},
		{"port beyond max", CapPort, "session", &beyondMax},
		{"list standing agent", CapList, "agent", nil},
		{"list session", CapList, "session", &hour},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			expires := "null"
			if c.expires != nil {
				expires = fmt.Sprint(*c.expires)
			}
			a := authorizer(t, func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, `{"version":%q,"allowed":true,"grant_id":"g","scope":%q,"expires_at":%s,"retry":false,"principal":{"agent_id":"alice","runtime_id":"runtime-1","session_fingerprint":"fp-1"}}`, version, c.scope, expires)
			})
			d, status := a.Authorize(t.Context(), mcpRequest("alice", body), body, c.capability, "upper-blue")
			if status != 0 || d.GrantID != "g" || (d.ExpiresAt == nil) != (c.expires == nil) || (c.expires != nil && d.ExpiresAt.Unix() != *c.expires) {
				t.Fatalf("%+v %d", d, status)
			}
		})
	}
}

// TestAuthenticateRefusesReplay checks that a replayed attestation on a
// listing request is refused with 401, not reported as an outage.
func TestAuthenticateRefusesReplay(t *testing.T) {
	body := []byte(`{}`)
	a := authorizer(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"version":%q,"authenticated":false,"reason":"replay_detected","retry":false}`, authnVer)
	})
	if _, status := a.AuthenticateIdentity(t.Context(), mcpRequest("alice", body), body); status != http.StatusUnauthorized {
		t.Fatalf("status %d want 401", status)
	}
}

func TestAuthorizeFailClosed(t *testing.T) {
	body := []byte(`{}`)
	cases := map[string]struct {
		reply  string
		code   int
		status int
	}{
		"denied":          {`{"version":"` + version + `","allowed":false,"reason":"no_grant","expires_at":null,"retry":false}`, 200, 403},
		"authority error": {`oops`, 500, 503},
		"unknown field":   {`{"version":"` + version + `","allowed":true,"grant_id":"g","scope":"agent","expires_at":null,"retry":false,"x":1,"principal":{"agent_id":"alice","runtime_id":"runtime-1","session_fingerprint":"fp-1"}}`, 200, 0},
		"duplicate field": {`{"version":"` + version + `","allowed":true,"allowed":false,"grant_id":"g","scope":"agent","expires_at":null,"retry":false,"principal":{"agent_id":"alice","runtime_id":"runtime-1","session_fingerprint":"fp-1"}}`, 200, 503},
		"redirect":        {``, 302, 503},
		"no grant id":     {`{"version":"` + version + `","allowed":true,"scope":"session","expires_at":null,"retry":false,"principal":{"agent_id":"alice","runtime_id":"runtime-1","session_fingerprint":"fp-1"}}`, 200, 503},
		"no scope":        {`{"version":"` + version + `","allowed":true,"grant_id":"g","expires_at":null,"retry":false,"principal":{"agent_id":"alice","runtime_id":"runtime-1","session_fingerprint":"fp-1"}}`, 200, 503},
		"unknown scope":   {`{"version":"` + version + `","allowed":true,"grant_id":"g","scope":"world","expires_at":null,"retry":false,"principal":{"agent_id":"alice","runtime_id":"runtime-1","session_fingerprint":"fp-1"}}`, 200, 503},
		"expired":         {fmt.Sprintf(`{"version":"%s","allowed":true,"grant_id":"g","scope":"session","expires_at":%d,"retry":false,"principal":{"agent_id":"alice","runtime_id":"runtime-1","session_fingerprint":"fp-1"}}`, version, time.Now().Unix()-1), 200, 503},
		// The authority repeats its recorded allow for an attestation
		// already used; the caller must sign a fresh request.
		"replayed allow": {`{"version":"` + version + `","allowed":true,"grant_id":"g","scope":"session","expires_at":null,"retry":true,"principal":{"agent_id":"alice","runtime_id":"runtime-1","session_fingerprint":"fp-1"}}`, 200, 401},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			a := authorizer(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(c.code)
				fmt.Fprint(w, c.reply)
			})
			if _, status := a.Authorize(t.Context(), mcpRequest("alice", body), body, CapPort, "upper-blue"); status != c.status {
				t.Fatalf("status %d want %d", status, c.status)
			}
		})
	}
	a := authorizer(t, func(w http.ResponseWriter, r *http.Request) { t.Error("authority called") })
	r := mcpRequest("alice", body)
	r.Header.Set("Authorization", "Bearer x")
	if _, status := a.Authorize(t.Context(), r, body, CapPort, "d"); status != 401 {
		t.Fatalf("ambiguous credentials accepted: %d", status)
	}
	if _, status := a.Authorize(t.Context(), mcpRequest("alice", body), body, "usb.admin", "d"); status != 403 {
		t.Fatalf("unknown capability: %d", status)
	}
}

func TestGrantActive(t *testing.T) {
	future := time.Now().Add(time.Hour).Unix()
	replies := map[string]struct {
		code int
		body string
	}{
		"live":     {200, fmt.Sprintf(`{"grant_id":"live","active":true,"expires_at":%d,"revoked_at":null}`, future)},
		"revoked":  {200, fmt.Sprintf(`{"grant_id":"revoked","active":false,"expires_at":%d,"revoked_at":1}`, future)},
		"gone":     {404, `{"error":"grant_not_found"}`},
		"broken":   {503, ``},
		"mismatch": {200, `{"grant_id":"other","active":true,"expires_at":null,"revoked_at":null}`},
	}
	a := authorizer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+serviceToken {
			t.Error("grant status contract mismatch")
		}
		reply := replies[strings.TrimPrefix(r.URL.Path, "/v1/grants/")]
		w.WriteHeader(reply.code)
		fmt.Fprint(w, reply.body)
	})
	for id, want := range map[string]struct {
		active, unreachable bool
	}{"live": {true, false}, "revoked": {false, false}, "gone": {false, false}, "broken": {false, true}, "mismatch": {false, true}} {
		active, err := a.GrantActive(t.Context(), id)
		if active != want.active || (err != nil) != want.unreachable {
			t.Errorf("%s: active=%v err=%v", id, active, err)
		}
	}
}

func validationHandler(t *testing.T, lookup PortLookup) http.Handler {
	t.Helper()
	policy, err := ValidationPolicy(lookup)
	if err != nil {
		t.Fatal(err)
	}
	return nebartvaresource.ValidationHandler(testConfig(t, "https://nebartva.test"), policy)
}

func validate(t *testing.T, body string) map[string]any {
	t.Helper()
	r := httptest.NewRequest("POST", "/.well-known/nebartva/validate", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+validationToken)
	w := httptest.NewRecorder()
	validationHandler(t, func(id string) (string, bool) { return "Adafruit Metro ESP32-S3 (239a:8145)", id == "upper-blue" }).ServeHTTP(w, r)
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	return out
}

func TestValidation(t *testing.T) {
	base := `{"agent_id":"alice","session_fingerprint":"fp","type":%q,"payload":%s,"requested":%s}`
	cases := []struct {
		name, typ, payload, requested string
		valid                         bool
		code                          string
	}{
		{"port 2h", CapPort, `{"port":"upper-blue"}`, `{"scope":"session","standing":false,"ttl_seconds":7200}`, true, ""},
		{"port min", CapPort, `{"port":"upper-blue"}`, `{"scope":"session","standing":false,"ttl_seconds":300}`, true, ""},
		{"port max", CapPort, `{"port":"upper-blue"}`, `{"scope":"session","standing":false,"ttl_seconds":259200}`, true, ""},
		{"port too short", CapPort, `{"port":"upper-blue"}`, `{"scope":"session","standing":false,"ttl_seconds":299}`, false, "ttl_out_of_range"},
		{"port too long", CapPort, `{"port":"upper-blue"}`, `{"scope":"session","standing":false,"ttl_seconds":259201}`, false, "ttl_out_of_range"},
		{"port standing at session", CapPort, `{"port":"upper-blue"}`, `{"scope":"session","standing":true}`, false, "request_invalid"},
		{"port agent standing", CapPort, `{"port":"upper-blue"}`, `{"scope":"agent","standing":true}`, false, "scope_unsupported"},
		{"port fractional ttl", CapPort, `{"port":"upper-blue"}`, `{"scope":"session","standing":false,"ttl_seconds":600.5}`, false, "request_invalid"},
		{"unknown port", CapPort, `{"port":"side-panel"}`, `{"scope":"session","standing":false,"ttl_seconds":600}`, false, "capability_invalid"},
		{"extra payload", CapPort, `{"port":"upper-blue","x":"y"}`, `{"scope":"session","standing":false,"ttl_seconds":600}`, false, "capability_invalid"},
		{"port agent scope", CapPort, `{"port":"upper-blue"}`, `{"scope":"agent","standing":false,"ttl_seconds":600}`, false, "scope_unsupported"},
		{"list standing", CapList, `{"resource":"azima"}`, `{"scope":"agent","standing":true}`, true, ""},
		{"list finite", CapList, `{"resource":"azima"}`, `{"scope":"agent","standing":false,"ttl_seconds":600}`, true, ""},
		{"list one year", CapList, `{"resource":"azima"}`, `{"scope":"agent","standing":false,"ttl_seconds":31536000}`, true, ""},
		{"list wrong resource", CapList, `{"resource":"x"}`, `{"scope":"agent","standing":true}`, false, "capability_invalid"},
		{"list session scope", CapList, `{"resource":"azima"}`, `{"scope":"session","standing":false,"ttl_seconds":600}`, false, "scope_unsupported"},
		{"unknown type", "usb.admin", `{}`, `{"scope":"agent","standing":true}`, false, "capability_invalid"},
	}
	for _, c := range cases {
		out := validate(t, fmt.Sprintf(base, c.typ, c.payload, c.requested))
		if out["valid"] != c.valid {
			t.Errorf("%s: %v", c.name, out)
		}
		if code, _ := out["rejection_code"].(string); code != c.code {
			t.Errorf("%s: rejection code %q, want %q", c.name, code, c.code)
		}
		if c.code == "ttl_out_of_range" && out["max_ttl_seconds"] != float64(MaxTTL) {
			t.Errorf("%s: max_ttl_seconds %v", c.name, out["max_ttl_seconds"])
		}
	}
	out := validate(t, fmt.Sprintf(base, CapPort, `{"port":"upper-blue"}`, `{"scope":"session","standing":false,"ttl_seconds":7200}`))
	if req := out["requested_option"].(map[string]any); req["scope"] != "session" || req["standing"] != false || req["ttl_seconds"] != float64(7200) {
		t.Fatalf("requested option must echo the session request: %v", req)
	}
	opts := out["approval_options"].([]any)
	if len(opts) != 4 {
		t.Fatalf("alternatives must exclude the requested option: %v", opts)
	}
	for _, o := range opts {
		if o.(map[string]any)["standing"] != false || o.(map[string]any)["scope"] != "session" {
			t.Fatalf("port alternatives must be finite and session-scoped: %v", o)
		}
	}
	list := validate(t, fmt.Sprintf(base, CapList, `{"resource":"azima"}`, `{"scope":"agent","standing":false,"ttl_seconds":600}`))
	listOpts := list["approval_options"].([]any)
	if len(listOpts) != 1 || listOpts[0].(map[string]any)["scope"] != "agent" || listOpts[0].(map[string]any)["standing"] != true {
		t.Fatalf("timed list request must still offer standing agent access: %v", listOpts)
	}
	display := out["display"].(map[string]any)
	if display["title"] != "Use the upper-blue USB port" || !strings.Contains(display["summary"].(string), "anything plugged into it") || !strings.Contains(display["summary"].(string), "Plugged in now: Adafruit Metro ESP32-S3 (239a:8145)") {
		t.Fatalf("approval text must describe the port: %v", display)
	}
	r := httptest.NewRequest("POST", "/.well-known/nebartva/validate", strings.NewReader(`{}`))
	r.Header.Set("Authorization", "Bearer wrong")
	w := httptest.NewRecorder()
	validationHandler(t, nil).ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("bad token: %d", w.Code)
	}
	long := strings.Repeat("Device with a long name (1234:5678); ", 60)
	crowded := validationHandler(t, func(string) (string, bool) { return long, true })
	r = httptest.NewRequest("POST", "/.well-known/nebartva/validate", strings.NewReader(fmt.Sprintf(base, CapPort, `{"port":"upper-blue"}`, `{"scope":"session","standing":false,"ttl_seconds":7200}`)))
	r.Header.Set("Authorization", "Bearer "+validationToken)
	w = httptest.NewRecorder()
	crowded.ServeHTTP(w, r)
	var crowdedOut map[string]any
	json.Unmarshal(w.Body.Bytes(), &crowdedOut)
	if w.Code != 200 || crowdedOut["valid"] != true || len(crowdedOut["display"].(map[string]any)["summary"].(string)) > 1000 {
		t.Fatalf("a crowded port must still validate with a summary within 1000 bytes: %d %v", w.Code, crowdedOut)
	}
}

func TestRevocationHandler(t *testing.T) {
	var got string
	h := nebartvaresource.RevocationHandler(testConfig(t, "https://nebartva.test"), RevocationHook(func(id string) { got = id }))
	r := httptest.NewRequest("POST", "/.well-known/nebartva/revocations", strings.NewReader(`{"grant_id":"g1","revoked_at":1,"reason":"released_by_agent"}`))
	r.Header.Set("Authorization", "Bearer "+validationToken)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 204 || got != "g1" {
		t.Fatalf("%d %q", w.Code, got)
	}
	r = httptest.NewRequest("POST", "/.well-known/nebartva/revocations", strings.NewReader(`{"grant_id":"g2","revoked_at":1}`))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 || got != "g1" {
		t.Fatal("unauthenticated revocation accepted")
	}
}
