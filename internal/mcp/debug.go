package mcp

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/carlos-sarmiento/azima/internal/nebartva"
)

// DebugGrantPrefix marks grant IDs DebugAuth invents; the grant checker
// treats them as active.
const DebugGrantPrefix = "debug-"

// DebugTTL bounds a debug port claim, like a short Nebartva grant.
const DebugTTL = time.Hour

// DebugAuth authorizes every request as the agent named in the X-Azima-Agent
// header, without Nebartva. It serves only the host's debug listener
// (AZIMA_DEBUG_LISTEN), which must be a loopback address inside the host's
// container, so only someone who can already exec into it reaches it.
type DebugAuth struct {
	Log *slog.Logger
	Now func() time.Time
}

func (a DebugAuth) agent(r *http.Request) (string, int) {
	agent := r.Header.Get("X-Azima-Agent")
	if !nebartva.ValidAgentID(agent) {
		return "", http.StatusUnauthorized
	}
	return agent, 0
}

func (a DebugAuth) Authorize(_ context.Context, r *http.Request, _ []byte, capability, port string) (nebartva.Decision, int) {
	agent, status := a.agent(r)
	if status != 0 {
		return nebartva.Decision{}, status
	}
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	d := nebartva.Decision{AgentID: agent, GrantID: DebugGrantPrefix + strings.Join([]string{agent, capability, port}, "-")}
	if capability == nebartva.CapPort {
		expires := now().Add(DebugTTL)
		d.ExpiresAt = &expires
	}
	a.Log.Warn("debug MCP call without Nebartva", "agent", agent, "capability", capability, "port", port)
	return d, 0
}

func (a DebugAuth) AuthenticateIdentity(_ context.Context, r *http.Request, _ []byte) (nebartva.Decision, int) {
	agent, status := a.agent(r)
	return nebartva.Decision{AgentID: agent}, status
}
