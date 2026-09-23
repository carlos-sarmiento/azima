package mcp

import (
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/azima/internal/nebartva"
)

func TestDebugAuthNamesTheAgentAndFinitePortGrants(t *testing.T) {
	now := time.Date(2026, 9, 23, 12, 0, 0, 0, time.UTC)
	a := DebugAuth{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
	r := httptest.NewRequest("POST", "/mcp", nil)
	if _, status := a.Authorize(t.Context(), r, nil, nebartva.CapPort, "upper-blue"); status != 401 {
		t.Fatalf("no agent header: %d", status)
	}
	r.Header.Set("X-Azima-Agent", "azima-test")
	d, status := a.Authorize(t.Context(), r, nil, nebartva.CapPort, "upper-blue")
	if status != 0 || d.AgentID != "azima-test" || !strings.HasPrefix(d.GrantID, DebugGrantPrefix) || d.ExpiresAt == nil || !d.ExpiresAt.Equal(now.Add(DebugTTL)) {
		t.Fatalf("port decision: %+v %d", d, status)
	}
	if d, _ := a.Authorize(t.Context(), r, nil, nebartva.CapList, ""); d.ExpiresAt != nil {
		t.Fatalf("list decision must be standing: %+v", d)
	}
	if d, status := a.AuthenticateIdentity(t.Context(), r, nil); status != 0 || d.AgentID != "azima-test" {
		t.Fatalf("identity: %+v %d", d, status)
	}
}
