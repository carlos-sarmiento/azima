package main

import (
	"context"
	"testing"
)

type realGrants map[string]bool

func (g realGrants) GrantActive(_ context.Context, id string) (bool, error) { return g[id], nil }

func TestDebugGrantsOnlyVouchForDebugGrants(t *testing.T) {
	g := debugGrants{realGrants{"nebartva-1": true}}
	for id, want := range map[string]bool{"debug-azima-test-usb.port-upper-blue": true, "nebartva-1": true, "nebartva-2": false} {
		if got, err := g.GrantActive(t.Context(), id); err != nil || got != want {
			t.Errorf("%s: got %v %v, want %v", id, got, err, want)
		}
	}
}
