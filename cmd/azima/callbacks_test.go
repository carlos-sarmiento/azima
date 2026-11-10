package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/carlos-sarmiento/nebartva/go/nebartvaresource"

	"github.com/carlos-sarmiento/azima/internal/nebartva"
)

// Nebartva's validation and revocation callbacks answer only at the
// well-known paths; the retired /nebartva/ paths no longer reach them.
func TestNebartvaCallbackRoutes(t *testing.T) {
	validationToken := strings.Repeat("v", 32)
	config, err := nebartvaresource.LoadConfig(map[string]any{"authority_url": "https://nebartva.test", "service_id": "azima", "service_token": strings.Repeat("s", 32), "validation_token": validationToken})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := nebartva.ValidationPolicy(func(port string) (string, bool) { return "nothing", port == "upper-blue" })
	if err != nil {
		t.Fatal(err)
	}
	var revoked []string
	mux := newHostMux(hostHandlers{
		Validate:    nebartvaresource.ValidationHandler(config, policy),
		Revocations: nebartvaresource.RevocationHandler(config, nebartva.RevocationHook(func(id string) { revoked = append(revoked, id) })),
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	call := func(method, path, token, body string) *http.Response {
		t.Helper()
		request, _ := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { response.Body.Close() })
		return response
	}
	validation := `{"agent_id":"mcpgw.laptop","session_fingerprint":"fp-1","type":"usb.port","payload":{"port":"upper-blue"},"requested":{"scope":"session","standing":false,"ttl_seconds":1800}}`
	revocation := `{"grant_id":"g1","revoked_at":"2026-11-05T12:00:00Z","reason":"released_by_agent"}`

	prefix := "/.well-known/nebartva"
	response := call("POST", prefix+"/validate", validationToken, validation)
	var out struct {
		Valid         bool   `json:"valid"`
		CanonicalType string `json:"canonical_type"`
	}
	if response.StatusCode != 200 || json.NewDecoder(response.Body).Decode(&out) != nil || !out.Valid || out.CanonicalType != "usb.port" {
		t.Fatalf("%s/validate: status %d, %+v", prefix, response.StatusCode, out)
	}

	revoked = nil
	if response := call("POST", prefix+"/revocations", validationToken, revocation); response.StatusCode != http.StatusNoContent || len(revoked) != 1 || revoked[0] != "g1" {
		t.Fatalf("%s/revocations: status %d, revoked %v", prefix, response.StatusCode, revoked)
	}
	if response := call("POST", prefix+"/revocations", validationToken, `{"grant_id":"g2","revoked_at":1762344000,"reason":"expired"}`); response.StatusCode != http.StatusNoContent || len(revoked) != 2 || revoked[1] != "g2" {
		t.Fatalf("%s/revocations with unix seconds: status %d, revoked %v", prefix, response.StatusCode, revoked)
	}
	for _, bad := range []string{`{"grant_id":`, `{"grant_id":"g3","revoked_at":"yesterday"}`} {
		if response := call("POST", prefix+"/revocations", validationToken, bad); response.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s/revocations malformed %s: status %d", prefix, bad, response.StatusCode)
		}
	}

	for _, path := range []string{prefix + "/validate", prefix + "/revocations"} {
		body := validation
		if strings.HasSuffix(path, "/revocations") {
			body = revocation
		}
		for _, token := range []string{"", strings.Repeat("w", 32), strings.Repeat("s", 32)} {
			if response := call("POST", path, token, body); response.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%s with token %q: status %d", path, token, response.StatusCode)
			}
		}
		for _, method := range []string{"GET", "PUT", "DELETE"} {
			if response := call(method, path, validationToken, body); response.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("%s %s: status %d", method, path, response.StatusCode)
			}
		}
	}
	if len(revoked) != 2 {
		t.Fatalf("%s: rejected revocations reached the claims manager: %v", prefix, revoked)
	}

	for _, path := range []string{"/.well-known/nebartva/validate/", "/.well-known/nebartva/", "/.well-known/nebartva/other", "/.well-known/"} {
		if response := call("POST", path, validationToken, validation); response.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: status %d, want 404", path, response.StatusCode)
		}
	}

	revoked = nil
	for _, path := range []string{"/nebartva/validate", "/nebartva/revocations"} {
		body := validation
		if strings.HasSuffix(path, "/revocations") {
			body = revocation
		}
		if response := call("POST", path, validationToken, body); response.StatusCode != http.StatusNotFound {
			t.Fatalf("retired %s: status %d, want 404", path, response.StatusCode)
		}
	}
	if len(revoked) != 0 {
		t.Fatalf("a retired path reached the claims manager: %v", revoked)
	}
}
