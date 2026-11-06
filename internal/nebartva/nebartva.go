// Package nebartva implements Azima's resource side of Nebartva request
// authorization, grant validation, grant status checks, and revocation
// notifications. Adapted from an earlier Nebartva authorizer; Azima keeps the grant ID
// and expiry because claims outlive the authorizing request.
package nebartva

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	ServiceID  = "azima"
	CapList    = "usb.list"
	CapPort    = "usb.port"
	MinTTL     = 5 * 60
	MaxTTL     = 72 * 60 * 60
	version    = "nebartva.request-authorization.v1"
	authnVer   = "nebartva.request-authentication.v1"
	listTarget = "azima"

	ScopeAgent   = "agent"
	ScopeSession = "session"
)

// capabilityScope is the grant scope agents must request for each
// capability; the validation callback refuses any other. A usb.port grant
// lends hardware to the one verified session that asked for it; usb.list is
// read-only and may follow the agent. Authorization does not use it: every
// check asks Nebartva about the calling session with agent fallback, and
// Nebartva decides which grant, if any, applies.
var capabilityScope = map[string]string{CapList: ScopeAgent, CapPort: ScopeSession}

// ScopeFor returns the scope agents must request for capability, or "" if it
// is unknown.
func ScopeFor(capability string) string { return capabilityScope[capability] }

type Config struct {
	AuthorityURL, ServiceToken, ValidationToken string
	Timeout                                     time.Duration
	MaxAttestationBytes                         int64
}

type Authorizer struct {
	config Config
	client *http.Client
	now    func() time.Time
}

func validToken(token string) bool {
	return len(token) >= 32 && len(token) <= 4096 && !strings.ContainsAny(token, " \t\r\n")
}

func New(c Config) (*Authorizer, error) {
	u, err := url.Parse(c.AuthorityURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || !validToken(c.ServiceToken) || !validToken(c.ValidationToken) || c.ServiceToken == c.ValidationToken {
		return nil, errors.New("invalid Nebartva configuration")
	}
	if c.Timeout == 0 {
		c.Timeout = 4 * time.Second
	}
	if c.Timeout <= 0 || c.Timeout > 30*time.Second {
		return nil, errors.New("invalid Nebartva timeout")
	}
	if c.MaxAttestationBytes == 0 {
		c.MaxAttestationBytes = 32768
	}
	if c.MaxAttestationBytes < 1 || c.MaxAttestationBytes > 65536 {
		return nil, errors.New("invalid Nebartva attestation limit")
	}
	return &Authorizer{config: c, now: time.Now, client: &http.Client{
		Timeout:       c.Timeout,
		Transport:     http.DefaultTransport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// SetHTTPClient replaces the transport; tests use httptest TLS clients.
func (a *Authorizer) SetHTTPClient(c *http.Client) {
	c.CheckRedirect = a.client.CheckRedirect
	if c.Timeout == 0 {
		c.Timeout = a.config.Timeout
	}
	a.client = c
}

// Payload returns the canonical capability payload.
func Payload(capability, port string) map[string]string {
	if capability == CapPort {
		return map[string]string{"port": port}
	}
	return map[string]string{"resource": listTarget}
}

// Decision is a verified authorization. Azima honors whichever grant
// Nebartva found, whatever its scope or duration, so operator decisions in
// Nebartva always take effect.
type Decision struct {
	AgentID   string
	GrantID   string
	ExpiresAt *time.Time // nil for standing grants
}

func unique(h http.Header, name string, required bool) (string, error) {
	values := h.Values(name)
	if len(values) == 0 && !required {
		return "", nil
	}
	if len(values) != 1 || values[0] == "" || strings.TrimSpace(values[0]) != values[0] {
		return "", errors.New("invalid header")
	}
	return values[0], nil
}

func decode(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("invalid JSON")
	}
	return nil
}

func ValidAgentID(id string) bool {
	return id != "" && len(id) <= 128 && strings.TrimSpace(id) == id && !strings.ContainsAny(id, "\r\n")
}

var runtimeID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// principal is the identity Nebartva verified, returned because every check
// sets include_principal. Azima never decodes the attestation for identity:
// a relayed attestation from a relay such as an MCP gateway carries the principal
// only inside the inbound attestation it nests.
type principal struct {
	AgentID            string `json:"agent_id"`
	RuntimeID          string `json:"runtime_id"`
	SessionFingerprint string `json:"session_fingerprint"`
	RelayID            string `json:"relay_id,omitempty"`
}

func (p *principal) valid() bool {
	return p != nil && ValidAgentID(p.AgentID) && runtimeID.MatchString(p.RuntimeID) && p.SessionFingerprint != "" && len(p.SessionFingerprint) <= 128 && (p.RelayID == "" || runtimeID.MatchString(p.RelayID))
}

// Authorize forwards the exact observed request plus the capability to the
// authority and takes the caller's identity from the principal in its answer.
func (a *Authorizer) Authorize(ctx context.Context, r *http.Request, body []byte, capability, port string) (Decision, int) {
	if capability != CapList && capability != CapPort {
		return Decision{}, http.StatusForbidden
	}
	return a.check(ctx, r, body, capability, Payload(capability, port), false)
}

// AuthenticateIdentity verifies request identity without asking for a grant.
func (a *Authorizer) AuthenticateIdentity(ctx context.Context, r *http.Request, body []byte) (Decision, int) {
	return a.check(ctx, r, body, "", nil, true)
}

func (a *Authorizer) post(ctx context.Context, endpoint string, input any) ([]byte, int) {
	encoded, _ := json.Marshal(input)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(a.config.AuthorityURL, "/")+endpoint, bytes.NewReader(encoded))
	if err != nil {
		return nil, http.StatusServiceUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+a.config.ServiceToken)
	req.Header.Set("Content-Type", "application/json")
	response, err := a.client.Do(req)
	if err != nil {
		return nil, http.StatusServiceUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, http.StatusServiceUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 65537))
	if err != nil || len(raw) > 65536 {
		return nil, http.StatusServiceUnavailable
	}
	return raw, 0
}

func (a *Authorizer) check(ctx context.Context, r *http.Request, body []byte, capability string, payload map[string]string, identityOnly bool) (Decision, int) {
	attestation, err := unique(r.Header, "Nebartva-Request", true)
	if err != nil || int64(len(attestation)) > a.config.MaxAttestationBytes || len(r.Header.Values("Authorization")) != 0 {
		return Decision{}, http.StatusUnauthorized
	}
	headers := map[string]string{}
	for _, name := range []string{"Content-Type", "Idempotency-Key"} {
		value, err := unique(r.Header, name, false)
		if err != nil {
			return Decision{}, http.StatusUnauthorized
		}
		if value != "" {
			headers[strings.ToLower(name)] = value
		}
	}
	digest := sha256.Sum256(body)
	binding := map[string]any{"method": r.Method, "path_query": r.URL.RequestURI(), "headers": headers, "body_sha256": base64.RawURLEncoding.EncodeToString(digest[:])}
	operation := map[string]string{}
	if key := headers["idempotency-key"]; key != "" {
		binding["idempotency_key"] = key
		operation["operation_id"] = key
	}
	now := a.now().Unix()
	if identityOnly {
		raw, status := a.post(ctx, "/v1/request-authenticate", map[string]any{"version": authnVer, "request_attestation": attestation, "include_principal": true, "observed_request": binding})
		if status != 0 {
			return Decision{}, status
		}
		var d struct {
			Version       string     `json:"version"`
			Authenticated *bool      `json:"authenticated"`
			AgentID       string     `json:"agent_id"`
			ExpiresAt     *int64     `json:"expires_at"`
			Reason        string     `json:"reason"`
			Retry         *bool      `json:"retry"`
			Principal     *principal `json:"principal"`
		}
		if decode(raw, &d) != nil || d.Version != authnVer || d.Authenticated == nil || d.Retry == nil || *d.Retry {
			return Decision{}, http.StatusServiceUnavailable
		}
		if !*d.Authenticated {
			if d.AgentID != "" || d.ExpiresAt != nil || d.Reason == "" || len(d.Reason) > 128 || d.Principal != nil {
				return Decision{}, http.StatusServiceUnavailable
			}
			return Decision{}, http.StatusUnauthorized
		}
		if !ValidAgentID(d.AgentID) || d.ExpiresAt == nil || *d.ExpiresAt <= now || d.Reason != "" || !d.Principal.valid() || d.Principal.AgentID != d.AgentID {
			return Decision{}, http.StatusServiceUnavailable
		}
		return Decision{AgentID: d.Principal.AgentID}, 0
	}
	raw, status := a.post(ctx, "/v1/request-authorize", map[string]any{"version": version, "request_attestation": attestation, "include_principal": true, "observed_request": binding, "capability": map[string]any{"type": capability, "payload": payload, "scope": ScopeSession, "allow_agent_fallback": true}, "operation": operation})
	if status != 0 {
		return Decision{}, status
	}
	var d struct {
		Version       string          `json:"version"`
		Allowed       *bool           `json:"allowed"`
		GrantID       string          `json:"grant_id"`
		Scope         string          `json:"scope"`
		ExpiresAt     json.RawMessage `json:"expires_at"`
		Reason        string          `json:"reason"`
		CorrelationID string          `json:"correlation_id"`
		Retry         *bool           `json:"retry"`
		Principal     *principal      `json:"principal"`
	}
	if decode(raw, &d) != nil || d.Version != version || d.Allowed == nil || d.Retry == nil || len(d.ExpiresAt) == 0 || len(d.CorrelationID) > 128 || len(d.GrantID) > 128 || len(d.Reason) > 128 {
		return Decision{}, http.StatusServiceUnavailable
	}
	if d.Scope != "" && d.Scope != ScopeAgent && d.Scope != ScopeSession {
		return Decision{}, http.StatusServiceUnavailable
	}
	var expires *int64
	if json.Unmarshal(d.ExpiresAt, &expires) != nil {
		return Decision{}, http.StatusServiceUnavailable
	}
	if !*d.Allowed {
		if d.GrantID != "" || d.Reason == "" || d.Principal != nil {
			return Decision{}, http.StatusServiceUnavailable
		}
		return Decision{}, http.StatusForbidden
	}
	if d.GrantID == "" || d.Scope == "" || d.Reason != "" || *d.Retry || (expires != nil && *expires <= now) || !d.Principal.valid() {
		return Decision{}, http.StatusServiceUnavailable
	}
	decision := Decision{AgentID: d.Principal.AgentID, GrantID: d.GrantID}
	if expires != nil {
		t := time.Unix(*expires, 0)
		decision.ExpiresAt = &t
	}
	return decision, 0
}

// ErrUnreachable means the grant's state could not be confirmed either way.
var ErrUnreachable = errors.New("nebartva: grant status unavailable")

// GrantActive asks the authority whether grantID is still active. A 404 is
// a confirmed "no": the grant does not exist or is not this service's.
func (a *Authorizer) GrantActive(ctx context.Context, grantID string) (bool, error) {
	if grantID == "" || len(grantID) > 128 || strings.ContainsAny(grantID, "/?#% ") {
		return false, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(a.config.AuthorityURL, "/")+"/v1/grants/"+url.PathEscape(grantID), nil)
	if err != nil {
		return false, ErrUnreachable
	}
	req.Header.Set("Authorization", "Bearer "+a.config.ServiceToken)
	response, err := a.client.Do(req)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusNotFound:
		return false, nil
	case http.StatusOK:
	default:
		return false, fmt.Errorf("%w: status %d", ErrUnreachable, response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 8193))
	if err != nil || len(raw) > 8192 {
		return false, ErrUnreachable
	}
	var status struct {
		GrantID   string `json:"grant_id"`
		Active    *bool  `json:"active"`
		ExpiresAt *int64 `json:"expires_at"`
		RevokedAt *int64 `json:"revoked_at"`
	}
	if decode(raw, &status) != nil || status.GrantID != grantID || status.Active == nil {
		return false, ErrUnreachable
	}
	if status.ExpiresAt != nil && *status.ExpiresAt <= a.now().Unix() {
		return false, nil
	}
	return *status.Active && status.RevokedAt == nil, nil
}

func (a *Authorizer) callbackAuthorized(r *http.Request) bool {
	supplied, err := unique(r.Header, "Authorization", true)
	want := sha256.Sum256([]byte("Bearer " + a.config.ValidationToken))
	got := sha256.Sum256([]byte(supplied))
	return err == nil && subtle.ConstantTimeCompare(want[:], got[:]) == 1
}

// PortLookup describes what is plugged into a configured port right now; ok
// is false for unknown ports.
type PortLookup func(port string) (plugged string, ok bool)

// ValidateHandler is Nebartva's grant validation callback.
func (a *Authorizer) ValidateHandler(lookup PortLookup) http.HandlerFunc {
	type option struct {
		Label      string `json:"label,omitempty"`
		Scope      string `json:"scope"`
		Standing   bool   `json:"standing"`
		TTLSeconds *int64 `json:"ttl_seconds,omitempty"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.callbackAuthorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
		if err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		var input struct {
			AgentID            string            `json:"agent_id"`
			SessionFingerprint string            `json:"session_fingerprint"`
			Type               string            `json:"type"`
			Payload            map[string]string `json:"payload"`
			Requested          option            `json:"requested"`
		}
		w.Header().Set("Content-Type", "application/json")
		invalid := func() { _ = json.NewEncoder(w).Encode(map[string]bool{"valid": false}) }
		if decode(raw, &input) != nil || !ValidAgentID(input.AgentID) || input.SessionFingerprint == "" || len(input.SessionFingerprint) > 512 || input.Requested.Scope != ScopeFor(input.Type) {
			invalid()
			return
		}
		ttl := input.Requested.TTLSeconds
		if input.Requested.Standing != (ttl == nil) || (ttl != nil && (*ttl <= 0 || *ttl > 365*24*60*60)) {
			invalid()
			return
		}
		var title, summary string
		var payload map[string]string
		var alternatives []option
		switch input.Type {
		case CapList:
			if len(input.Payload) != 1 || input.Payload["resource"] != listTarget {
				invalid()
				return
			}
			payload = Payload(CapList, "")
			title, summary = "List Azima USB ports", "See the Azima host's USB ports, what is plugged into each, and who holds them. Does not grant access to any port."
			if !input.Requested.Standing {
				alternatives = append(alternatives, option{Label: "Standing", Scope: ScopeFor(CapList), Standing: true})
			}
		case CapPort:
			port := input.Payload["port"]
			plugged, known := lookup(port)
			if len(input.Payload) != 1 || !known || input.Requested.Standing || *ttl < MinTTL || *ttl > MaxTTL {
				invalid()
				return
			}
			payload = Payload(CapPort, port)
			title = "Use the " + port + " USB port"
			summary = fmt.Sprintf("Lend the %s USB port, and anything plugged into it while the grant lasts, to %s's Azima workbench. Plugged in now: %s. The agent may attach and release the port until the grant ends; everything on it is disconnected when the grant is revoked or expires.", port, input.AgentID, plugged)
			for _, alt := range []struct {
				label string
				ttl   int64
			}{{"30 minutes", 1800}, {"2 hours", 7200}, {"8 hours", 28800}, {"24 hours", 86400}, {"72 hours", MaxTTL}} {
				if alt.ttl != *ttl {
					v := alt.ttl
					alternatives = append(alternatives, option{Label: alt.label, Scope: ScopeFor(CapPort), TTLSeconds: &v})
				}
			}
		default:
			invalid()
			return
		}
		if alternatives == nil {
			alternatives = []option{}
		}
		requested := input.Requested
		requested.Label = ""
		_ = json.NewEncoder(w).Encode(map[string]any{"valid": true, "canonical_type": input.Type, "canonical_payload": payload, "requested_option": requested, "approval_options": alternatives, "display": map[string]string{"title": title, "summary": summary}})
	}
}

// RevocationHandler receives Nebartva's push when a grant owned by this
// service is revoked. The push only speeds up what grant checks guarantee.
// revoked_at may be unix seconds or an RFC 3339 timestamp; it is checked but
// not used.
func (a *Authorizer) RevocationHandler(revoked func(grantID string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.callbackAuthorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
		var input struct {
			GrantID   string          `json:"grant_id"`
			RevokedAt json.RawMessage `json:"revoked_at"`
			Reason    string          `json:"reason"`
		}
		if err != nil || decode(raw, &input) != nil || input.GrantID == "" || len(input.GrantID) > 128 || !validRevokedAt(input.RevokedAt) {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		revoked(input.GrantID)
		w.WriteHeader(http.StatusNoContent)
	}
}

// validRevokedAt accepts an absent or null revoked_at, unix seconds, or an RFC
// 3339 timestamp.
func validRevokedAt(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return true
	}
	var seconds *int64
	if json.Unmarshal(raw, &seconds) == nil {
		return true
	}
	var stamp string
	if json.Unmarshal(raw, &stamp) != nil {
		return false
	}
	_, err := time.Parse(time.RFC3339, stamp)
	return err == nil
}
