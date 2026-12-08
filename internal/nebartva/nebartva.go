// Package nebartva holds Azima's Nebartva policy on top of the shared
// resource package (github.com/carlos-sarmiento/nebartva/go/nebartvaresource):
// the usb.list and usb.port capabilities, the grant validation policy that
// consults the live port inventory, and the adapter the MCP server and the
// claims manager use. Azima keeps each grant's ID and expiry because port
// claims outlive the authorizing request.
package nebartva

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/carlos-sarmiento/nebartva/go/nebartvaresource"
)

const (
	ServiceID = "azima"
	CapList   = "usb.list"
	CapPort   = "usb.port"
	MinTTL    = 5 * 60
	MaxTTL    = 72 * 60 * 60
	// ListMaxTTL caps finite usb.list grants at the authority maximum (one
	// year), the limit an absent maximum meant before nebartvaresource 1.1.0.
	ListMaxTTL = 365 * 24 * 60 * 60
	listTarget = "azima"

	ScopeAgent   = nebartvaresource.ScopeAgent
	ScopeSession = nebartvaresource.ScopeSession
)

// capabilityScope is the grant scope agents must request for each
// capability; the validation callback refuses any other. A usb.port grant
// lends hardware to the one verified session that asked for it; usb.list is
// read-only and may follow the agent. Authorization does not use it: every
// check asks Nebartva about the calling session (agent grants also cover a
// session ask), and Nebartva decides which grant, if any, applies.
var capabilityScope = map[string]string{CapList: ScopeAgent, CapPort: ScopeSession}

// ScopeFor returns the scope agents must request for capability, or "" if it
// is unknown.
func ScopeFor(capability string) string { return capabilityScope[capability] }

// Payload returns the canonical capability payload.
func Payload(capability, port string) map[string]string {
	if capability == CapPort {
		return map[string]string{"port": port}
	}
	return map[string]string{"resource": listTarget}
}

// ValidAgentID reports whether id is a Nebartva agent ID (registered or a
// principal issuer's dotted ID).
func ValidAgentID(id string) bool { return nebartvaresource.ValidAgentID(id) }

// Decision is a verified authorization. Azima honors whichever grant
// Nebartva found, whatever its scope or duration, so operator decisions in
// Nebartva always take effect.
type Decision struct {
	AgentID   string
	GrantID   string
	ExpiresAt *time.Time // nil for standing grants
	// ServiceIdentity marks the refusal of a Nebartva service identity on an
	// MCP path (403 service_identity_http_only): MCP is for agents, and a
	// service identity calls the service's HTTP API instead. The MCP server
	// answers it plainly rather than naming a grant that would never make MCP
	// right.
	ServiceIdentity bool
}

// Authorizer adapts the shared resource package to Azima's MCP server and
// claims manager.
type Authorizer struct {
	resource *nebartvaresource.Authorizer
}

// New builds the authorizer for a loaded nebartva block.
func New(config *nebartvaresource.Config, options ...nebartvaresource.AuthorizerOption) *Authorizer {
	return &Authorizer{resource: nebartvaresource.NewAuthorizer(config, options...)}
}

// isServiceIdentity reports whether err is the package's refusal of a
// Nebartva service identity on an MCP path.
func isServiceIdentity(err error) bool {
	resourceErr, ok := nebartvaresource.AsError(err)
	return ok && resourceErr.Category == nebartvaresource.CategoryServiceIdentityHTTPOnly
}

// status maps a package failure to the HTTP status Azima answers with.
func status(err error) int {
	if resourceErr, ok := nebartvaresource.AsError(err); ok && resourceErr.Status != 0 {
		return resourceErr.Status
	}
	return http.StatusInternalServerError
}

// facts builds the observed request. An Authorization header alongside the
// attestation is refused (401 headers_invalid), as the MCP endpoint takes no
// other credential.
func facts(r *http.Request, body []byte) (nebartvaresource.RequestFacts, int) {
	if len(r.Header.Values("Authorization")) != 0 {
		return nebartvaresource.RequestFacts{}, http.StatusUnauthorized
	}
	return nebartvaresource.FactsFromRequest(r, body), 0
}

// Authorize asks the authority, with a fresh online decision, whether the
// caller's session may use capability on port, and takes the caller's
// identity from the principal in its answer.
func (a *Authorizer) Authorize(ctx context.Context, r *http.Request, body []byte, capability, port string) (Decision, int) {
	if capability != CapList && capability != CapPort {
		return Decision{}, http.StatusForbidden
	}
	f, code := facts(r, body)
	if code != 0 {
		return Decision{}, code
	}
	authorization, err := a.resource.Authorize(ctx, f, nebartvaresource.WithCapability(nebartvaresource.Capability{
		Type: capability, Payload: Payload(capability, port),
	}))
	if err != nil {
		return Decision{ServiceIdentity: isServiceIdentity(err)}, status(err)
	}
	return Decision{AgentID: authorization.Principal.AgentID, GrantID: authorization.GrantID, ExpiresAt: authorization.ExpiresAt}, 0
}

// AuthenticateIdentity verifies request identity without asking for a grant.
func (a *Authorizer) AuthenticateIdentity(ctx context.Context, r *http.Request, body []byte) (Decision, int) {
	f, code := facts(r, body)
	if code != 0 {
		return Decision{}, code
	}
	authentication, err := a.resource.Authenticate(ctx, f)
	if err != nil {
		return Decision{ServiceIdentity: isServiceIdentity(err)}, status(err)
	}
	return Decision{AgentID: authentication.Principal.AgentID}, 0
}

// ErrUnreachable means the grant's state could not be confirmed either way.
var ErrUnreachable = errors.New("nebartva: grant status unavailable")

// GrantActive asks the authority whether grantID is still active. A
// grant_not_found answer is a confirmed "no": the grant does not exist or is
// not this service's.
func (a *Authorizer) GrantActive(ctx context.Context, grantID string) (bool, error) {
	grant, err := a.resource.GrantStatus(ctx, grantID)
	if errors.Is(err, nebartvaresource.ErrGrantNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	if grant.ExpiresAt != nil && !grant.ExpiresAt.After(time.Now()) {
		return false, nil
	}
	return grant.Active && grant.RevokedAt == nil, nil
}

// PortLookup describes what is plugged into a configured port right now; ok
// is false for unknown ports.
type PortLookup func(port string) (plugged string, ok bool)

// portPresets are the durations offered to the approver of a usb.port grant.
var portPresets = []struct {
	label string
	ttl   int64
}{{"30 minutes", 1800}, {"2 hours", 7200}, {"8 hours", 28800}, {"24 hours", 86400}, {"72 hours", MaxTTL}}

// ValidationPolicy validates grant requests. usb.list is {resource: azima}
// at agent scope, standing or finite; a finite request also offers standing.
// usb.port names a port the host has configured (looked up live, with what
// is plugged into it now for the approval card) and is a finite session
// grant of 5 minutes to 72 hours, with the duration presets as alternatives.
// Refusals carry the standard rejection codes. An invalid table is an error,
// which the host treats as fatal at startup.
func ValidationPolicy(lookup PortLookup) (nebartvaresource.ValidationPolicy, error) {
	var portOptions []nebartvaresource.ApprovalOption
	for _, preset := range portPresets {
		portOptions = append(portOptions, nebartvaresource.ApprovalOption{
			Label: preset.label, GrantOption: nebartvaresource.FiniteOption(ScopeSession, preset.ttl),
		})
	}
	return nebartvaresource.GrantTablePolicy(map[string]nebartvaresource.GrantPolicy{
		CapList: {
			Payload:  Payload(CapList, ""),
			Title:    "List Azima USB ports",
			Summary:  "See the Azima host's USB ports, what is plugged into each, and who holds them. Does not grant access to any port.",
			Scopes:   []string{ScopeAgent},
			Standing: nebartvaresource.StandingAllowed,
			// Finite grants up to the authority maximum, as before 1.1.0,
			// where an absent maximum meant one year.
			MaxTTLSeconds: ListMaxTTL,
			ApprovalOptions: []nebartvaresource.ApprovalOption{
				{Label: "Standing", GrantOption: nebartvaresource.StandingOption()},
			},
		},
		CapPort: {
			Canonicalize: func(_ context.Context, request nebartvaresource.ValidationRequest) (any, *nebartvaresource.Rejection, error) {
				var payload map[string]any
				if json.Unmarshal(request.Payload, &payload) != nil || len(payload) != 1 {
					return nil, &nebartvaresource.Rejection{Code: nebartvaresource.RejectCapabilityInvalid}, nil
				}
				port, _ := payload["port"].(string)
				if _, known := lookup(port); !known {
					return nil, &nebartvaresource.Rejection{Code: nebartvaresource.RejectCapabilityInvalid}, nil
				}
				if ttl := request.Requested.TTLSeconds; ttl != nil && *ttl < MinTTL {
					return nil, &nebartvaresource.Rejection{Code: nebartvaresource.RejectTTLOutOfRange, MaxTTLSeconds: MaxTTL}, nil
				}
				return Payload(CapPort, port), nil, nil
			},
			Describe: func(request nebartvaresource.ValidationRequest, canonical any) nebartvaresource.Display {
				port := canonical.(map[string]string)["port"]
				plugged, _ := lookup(port)
				return nebartvaresource.Display{Title: "Use the " + port + " USB port", Summary: portSummary(port, request.AgentID, plugged)}
			},
			Scopes:          []string{ScopeSession},
			Standing:        nebartvaresource.StandingForbidden,
			MaxTTLSeconds:   MaxTTL,
			ApprovalOptions: portOptions,
		},
	})
}

// maxSummaryBytes is the authority's limit on display.summary.
const maxSummaryBytes = 1000

// portSummary describes a usb.port grant, shortening the list of plugged-in
// devices so the summary stays within the authority's limit.
func portSummary(port, agent, plugged string) string {
	const format = "Lend the %s USB port, and anything plugged into it while the grant lasts, to %s's Azima workbench. Plugged in now: %s. The agent may attach and release the port until the grant ends; everything on it is disconnected when the grant is revoked or expires."
	summary := fmt.Sprintf(format, port, agent, plugged)
	if over := len(summary) - maxSummaryBytes; over > 0 {
		keep := max(len(plugged)-over-len("..."), 0)
		for keep > 0 && !utf8.RuneStart(plugged[keep]) {
			keep--
		}
		summary = fmt.Sprintf(format, port, agent, plugged[:keep]+"...")
	}
	return summary
}

// RevocationHook passes each revoked grant ID to revoked (the claims
// manager), which disconnects what the grant lent. The push only speeds up
// what grant status checks guarantee.
func RevocationHook(revoked func(grantID string)) nebartvaresource.RevocationHook {
	return func(_ context.Context, notice nebartvaresource.RevocationNotice) error {
		revoked(notice.GrantID)
		return nil
	}
}
