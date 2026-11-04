package nebartva

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
)

const (
	relayAgent     = "mcpgw.laptop"
	relayPrincipal = `{"agent_id":"mcpgw.laptop","runtime_id":"mcpgw","session_fingerprint":"fp-1","relay_id":"mcpgw"}`
)

// relayedAttestation is the relayed-attestation vector from Nebartva's
// pkg/nebartvamint/testdata/vectors.json: its outer claims carry no
// assertion, so only Nebartva's answer can name the principal.
func relayedAttestation(t *testing.T) string {
	t.Helper()
	token, err := os.ReadFile("testdata/relayed-attestation.jws")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(token))
}

func allowWith(principal string) string {
	return `{"version":"` + version + `","allowed":true,"grant_id":"g","scope":"session","expires_at":null,"retry":false,"principal":` + principal + `}`
}

func authenticatedWith(agent, principal string) string {
	return fmt.Sprintf(`{"version":%q,"authenticated":true,"agent_id":%q,"expires_at":4102444800,"retry":false,"principal":%s}`, authnVer, agent, principal)
}

// The attestation is opaque: it reaches Nebartva byte for byte, whatever its
// shape, and the identity comes only from the principal in the answer.
func TestAttestationPassesThroughAndIdentityComesFromPrincipal(t *testing.T) {
	body := []byte(`{}`)
	for _, header := range []string{relayedAttestation(t), "not-a-jws", strings.Repeat("r", 32768)} {
		for _, identityOnly := range []bool{false, true} {
			a := authorizer(t, func(w http.ResponseWriter, r *http.Request) {
				var in struct {
					Attestation      string `json:"request_attestation"`
					IncludePrincipal *bool  `json:"include_principal"`
				}
				if json.NewDecoder(r.Body).Decode(&in) != nil || in.Attestation != header || in.IncludePrincipal == nil || !*in.IncludePrincipal {
					t.Error("attestation not passed through with include_principal")
				}
				if identityOnly {
					fmt.Fprint(w, authenticatedWith(relayAgent, relayPrincipal))
					return
				}
				fmt.Fprint(w, allowWith(relayPrincipal))
			})
			r := mcpRequest("alice", body)
			r.Header.Set("Nebartva-Request", header)
			var d Decision
			var status int
			if identityOnly {
				d, status = a.AuthenticateIdentity(t.Context(), r, body)
			} else {
				d, status = a.Authorize(t.Context(), r, body, CapPort, "upper-blue")
			}
			if status != 0 || d.AgentID != relayAgent {
				t.Fatalf("len %d identity=%v: %+v %d", len(header), identityOnly, d, status)
			}
		}
	}
}

func TestMissingOrMalformedPrincipalFailsClosed(t *testing.T) {
	body := []byte(`{}`)
	good := `{"agent_id":"alice","runtime_id":"runtime-1","session_fingerprint":"fp-1"}`
	malformed := map[string]string{
		"null":                  `null`,
		"not an object":         `"alice"`,
		"empty agent":           strings.Replace(good, `"alice"`, `""`, 1),
		"oversized agent":       strings.Replace(good, `"alice"`, `"`+strings.Repeat("a", 129)+`"`, 1),
		"numeric agent":         strings.Replace(good, `"alice"`, `7`, 1),
		"missing runtime":       strings.Replace(good, `"runtime_id":"runtime-1",`, "", 1),
		"invalid runtime":       strings.Replace(good, `"runtime-1"`, `"RUNTIME"`, 1),
		"empty fingerprint":     strings.Replace(good, `"fp-1"`, `""`, 1),
		"oversized fingerprint": strings.Replace(good, `"fp-1"`, `"`+strings.Repeat("f", 129)+`"`, 1),
		"invalid relay":         strings.Replace(good, `"fp-1"`, `"fp-1","relay_id":"Bad Relay"`, 1),
		"unknown field":         strings.Replace(good, `"fp-1"`, `"fp-1","session_id":"raw"`, 1),
	}
	replies := map[string]string{
		"allow without principal":          `{"version":"` + version + `","allowed":true,"grant_id":"g","scope":"session","expires_at":null,"retry":false}`,
		"deny with principal":              `{"version":"` + version + `","allowed":false,"reason":"no_grant","expires_at":null,"retry":false,"principal":` + good + `}`,
		"authentication without principal": fmt.Sprintf(`{"version":%q,"authenticated":true,"agent_id":"alice","expires_at":4102444800,"retry":false}`, authnVer),
		"authentication principal differs": authenticatedWith("alice", strings.Replace(good, `"alice"`, `"other"`, 1)),
	}
	for name, principal := range malformed {
		replies["allow "+name] = allowWith(principal)
		replies["authentication "+name] = authenticatedWith("alice", principal)
	}
	for name, reply := range replies {
		t.Run(name, func(t *testing.T) {
			a := authorizer(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, reply) })
			var d Decision
			var status int
			if strings.HasPrefix(name, "authentication") {
				d, status = a.AuthenticateIdentity(t.Context(), mcpRequest("alice", body), body)
			} else {
				d, status = a.Authorize(t.Context(), mcpRequest("alice", body), body, CapPort, "upper-blue")
			}
			if status != http.StatusServiceUnavailable || d.AgentID != "" {
				t.Fatalf("%+v %d", d, status)
			}
		})
	}
}

func TestAttestationLimitDefaultsTo32KiB(t *testing.T) {
	a := authorizer(t, func(w http.ResponseWriter, r *http.Request) { t.Error("authority called") })
	r := mcpRequest("alice", nil)
	r.Header.Set("Nebartva-Request", strings.Repeat("r", 32769))
	if _, status := a.Authorize(t.Context(), r, nil, CapList, ""); status != http.StatusUnauthorized {
		t.Fatalf("oversized attestation: %d", status)
	}
}

func TestValidationAcceptsIssuerAgentIDs(t *testing.T) {
	a, _ := New(Config{AuthorityURL: "https://nebartva.test", ServiceToken: serviceToken, ValidationToken: validationToken})
	for _, agent := range []string{relayAgent, strings.Repeat("a", 63) + "." + strings.Repeat("b", 64)} {
		out := validate(t, a, fmt.Sprintf(`{"agent_id":%q,"session_fingerprint":"fp","type":%q,"payload":{"port":"upper-blue"},"requested":{"scope":"session","standing":false,"ttl_seconds":7200}}`, agent, CapPort))
		if out["valid"] != true {
			t.Fatalf("%s: %v", agent, out)
		}
	}
}
