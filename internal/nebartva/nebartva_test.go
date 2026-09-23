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
	a, err := New(Config{AuthorityURL: server.URL, ServiceToken: serviceToken, ValidationToken: validationToken})
	if err != nil {
		t.Fatal(err)
	}
	a.SetHTTPClient(server.Client())
	return a
}

func mcpRequest(agent string, body []byte) *http.Request {
	r := httptest.NewRequest("POST", "/mcp", bytes.NewReader(body))
	r.Header.Set("Nebartva-Request", Assertion(agent))
	r.Header.Set("Content-Type", "application/json")
	return r
}

func TestAuthorizeDeviceKeepsGrant(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
	expires := time.Now().Add(time.Hour).Unix()
	a := authorizer(t, func(w http.ResponseWriter, r *http.Request) {
		var v struct {
			Observed struct {
				Digest string `json:"body_sha256"`
			} `json:"observed_request"`
			Capability struct {
				Type, Scope string
				Payload     map[string]string
			} `json:"capability"`
		}
		json.NewDecoder(r.Body).Decode(&v)
		digest := sha256.Sum256(body)
		if r.URL.Path != "/v1/request-authorize" || r.Header.Get("Authorization") != "Bearer "+serviceToken || v.Capability.Type != CapPort || v.Capability.Scope != "agent" || v.Capability.Payload["port"] != "upper-blue" || len(v.Capability.Payload) != 1 || v.Observed.Digest != base64.RawURLEncoding.EncodeToString(digest[:]) {
			t.Errorf("request contract mismatch: %+v", v)
		}
		fmt.Fprintf(w, `{"version":%q,"allowed":true,"grant_id":"g1","scope":"agent","expires_at":%d,"retry":false}`, version, expires)
	})
	d, status := a.Authorize(t.Context(), mcpRequest("alice", body), body, CapPort, "upper-blue")
	if status != 0 || d.AgentID != "alice" || d.GrantID != "g1" || d.ExpiresAt == nil || d.ExpiresAt.Unix() != expires {
		t.Fatalf("%+v %d", d, status)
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
		"unknown field":   {`{"version":"` + version + `","allowed":true,"grant_id":"g","scope":"agent","expires_at":null,"retry":false,"x":1}`, 200, 503},
		"standing device": {`{"version":"` + version + `","allowed":true,"grant_id":"g","scope":"agent","expires_at":null,"retry":false}`, 200, 503},
		"session scope":   {`{"version":"` + version + `","allowed":true,"grant_id":"g","scope":"session","expires_at":9999999999,"retry":false}`, 200, 503},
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
		"live":     {200, fmt.Sprintf(`{"grant_id":"live","active":true,"expires_at":%d}`, future)},
		"revoked":  {200, fmt.Sprintf(`{"grant_id":"revoked","active":false,"expires_at":%d,"revoked_at":1}`, future)},
		"gone":     {404, `{"error":"grant_not_found"}`},
		"broken":   {503, ``},
		"mismatch": {200, `{"grant_id":"other","active":true,"expires_at":null}`},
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

func validate(t *testing.T, a *Authorizer, body string) map[string]any {
	t.Helper()
	r := httptest.NewRequest("POST", "/nebartva/validate", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+validationToken)
	w := httptest.NewRecorder()
	a.ValidateHandler(func(id string) (string, bool) { return "Adafruit Metro ESP32-S3 (239a:8145)", id == "upper-blue" })(w, r)
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	return out
}

func TestValidation(t *testing.T) {
	a, _ := New(Config{AuthorityURL: "https://nebartva.test", ServiceToken: serviceToken, ValidationToken: validationToken})
	base := `{"agent_id":"alice","session_fingerprint":"fp","type":%q,"payload":%s,"requested":%s}`
	cases := []struct {
		name, typ, payload, requested string
		valid                         bool
	}{
		{"port 2h", CapPort, `{"port":"upper-blue"}`, `{"scope":"agent","standing":false,"ttl_seconds":7200}`, true},
		{"port min", CapPort, `{"port":"upper-blue"}`, `{"scope":"agent","standing":false,"ttl_seconds":300}`, true},
		{"port too short", CapPort, `{"port":"upper-blue"}`, `{"scope":"agent","standing":false,"ttl_seconds":299}`, false},
		{"port too long", CapPort, `{"port":"upper-blue"}`, `{"scope":"agent","standing":false,"ttl_seconds":259201}`, false},
		{"port standing", CapPort, `{"port":"upper-blue"}`, `{"scope":"agent","standing":true}`, false},
		{"unknown port", CapPort, `{"port":"side-panel"}`, `{"scope":"agent","standing":false,"ttl_seconds":600}`, false},
		{"extra payload", CapPort, `{"port":"upper-blue","x":"y"}`, `{"scope":"agent","standing":false,"ttl_seconds":600}`, false},
		{"session scope", CapPort, `{"port":"upper-blue"}`, `{"scope":"session","standing":false,"ttl_seconds":600}`, false},
		{"list standing", CapList, `{"resource":"azima"}`, `{"scope":"agent","standing":true}`, true},
		{"list finite", CapList, `{"resource":"azima"}`, `{"scope":"agent","standing":false,"ttl_seconds":600}`, true},
		{"list wrong resource", CapList, `{"resource":"x"}`, `{"scope":"agent","standing":true}`, false},
		{"unknown type", "usb.admin", `{}`, `{"scope":"agent","standing":true}`, false},
	}
	for _, c := range cases {
		out := validate(t, a, fmt.Sprintf(base, c.typ, c.payload, c.requested))
		if out["valid"] != c.valid {
			t.Errorf("%s: %v", c.name, out)
		}
	}
	out := validate(t, a, fmt.Sprintf(base, CapPort, `{"port":"upper-blue"}`, `{"scope":"agent","standing":false,"ttl_seconds":7200}`))
	opts := out["approval_options"].([]any)
	if len(opts) != 4 {
		t.Fatalf("alternatives must exclude the requested option: %v", opts)
	}
	for _, o := range opts {
		if o.(map[string]any)["standing"] != false {
			t.Fatalf("port alternatives must be finite: %v", o)
		}
	}
	display := out["display"].(map[string]any)
	if display["title"] != "Use the upper-blue USB port" || !strings.Contains(display["summary"].(string), "anything plugged into it") || !strings.Contains(display["summary"].(string), "Plugged in now: Adafruit Metro ESP32-S3 (239a:8145)") {
		t.Fatalf("approval text must describe the port: %v", display)
	}
	r := httptest.NewRequest("POST", "/nebartva/validate", strings.NewReader(`{}`))
	r.Header.Set("Authorization", "Bearer wrong")
	w := httptest.NewRecorder()
	a.ValidateHandler(nil)(w, r)
	if w.Code != 401 {
		t.Fatalf("bad token: %d", w.Code)
	}
}

func TestRevocationHandler(t *testing.T) {
	a, _ := New(Config{AuthorityURL: "https://nebartva.test", ServiceToken: serviceToken, ValidationToken: validationToken})
	var got string
	h := a.RevocationHandler(func(id string) { got = id })
	r := httptest.NewRequest("POST", "/nebartva/revocations", strings.NewReader(`{"grant_id":"g1","revoked_at":1,"reason":"released_by_agent"}`))
	r.Header.Set("Authorization", "Bearer "+validationToken)
	w := httptest.NewRecorder()
	h(w, r)
	if w.Code != 204 || got != "g1" {
		t.Fatalf("%d %q", w.Code, got)
	}
	r = httptest.NewRequest("POST", "/nebartva/revocations", strings.NewReader(`{"grant_id":"g2","revoked_at":1}`))
	w = httptest.NewRecorder()
	h(w, r)
	if w.Code != 401 || got != "g1" {
		t.Fatal("unauthenticated revocation accepted")
	}
}
