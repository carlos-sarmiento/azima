package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/carlos-sarmiento/nebartva/go/nebartvaresource"

	"github.com/carlos-sarmiento/azima/internal/nebartva"
)

// The running HTTP server accepts a 32 KiB relayed attestation in a 64 KiB
// request head and Nebartva receives it unchanged.
func TestHTTPServerPassesLargeAttestationToNebartva(t *testing.T) {
	header := strings.Repeat("r", 32768)
	authority := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Attestation string `json:"request_attestation"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.Attestation != header {
			t.Error("attestation changed on its way to Nebartva")
		}
		fmt.Fprint(w, `{"version":"nebartva.request-authentication.v1","authenticated":true,"agent_id":"mcpgw.laptop","expires_at":4102444800,"retry":false,"principal":{"agent_id":"mcpgw.laptop","runtime_id":"mcpgw","session_fingerprint":"fp-1","relay_id":"mcpgw"}}`)
	}))
	defer authority.Close()
	config, err := nebartvaresource.LoadConfig(map[string]any{"authority_url": authority.URL, "service_id": "azima", "service_token": strings.Repeat("s", 32), "validation_token": strings.Repeat("v", 32)})
	if err != nil {
		t.Fatal(err)
	}
	auth := nebartva.New(config, nebartvaresource.WithTransport(authority.Client().Transport))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := newHTTPServer(listener.Addr().String(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		d, status := auth.AuthenticateIdentity(r.Context(), r, body)
		if status != 0 {
			http.Error(w, http.StatusText(status), status)
			return
		}
		io.WriteString(w, d.AgentID)
	}))
	go server.Serve(listener)
	defer server.Close()
	request, _ := http.NewRequest(http.MethodPost, "http://"+listener.Addr().String()+"/mcp", strings.NewReader(`{}`))
	request.Header.Set("Nebartva-Request", header)
	request.Header.Set("X-Padding", strings.Repeat("p", 32768))
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	agent, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK || string(agent) != "mcpgw.laptop" {
		t.Fatalf("status %d body %q", response.StatusCode, agent)
	}
}
