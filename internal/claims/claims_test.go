package claims

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/carlos-sarmiento/azima/internal/hostusb"
)

type fakeKernel struct {
	mu           sync.Mutex
	used         map[string]bool
	disconnected []string
	entries      []string
	gone         map[string]bool
	freed        []string
}

func (k *fakeKernel) MatchBusIDs() ([]string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]string{}, k.entries...), nil
}

func (k *fakeKernel) Free(busID string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.freed = append(k.freed, busID)
	for i, e := range k.entries {
		if e == busID {
			k.entries = append(k.entries[:i], k.entries[i+1:]...)
			break
		}
	}
	return nil
}

func (k *fakeKernel) Stranded(entries []string) []string {
	var out []string
	for _, e := range entries {
		if k.gone[e] {
			out = append(out, e)
		}
	}
	return out
}

func (k *fakeKernel) Status(busID string) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.used[busID] {
		return hostusb.StatusUsed
	}
	return 0
}

func (k *fakeKernel) Disconnect(busID string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.used, busID)
	k.disconnected = append(k.disconnected, busID)
	return nil
}

type fakeGrants struct {
	active map[string]bool
	down   bool
	calls  int
}

func (g *fakeGrants) GrantActive(_ context.Context, id string) (bool, error) {
	g.calls++
	if g.down {
		return false, errors.New("unreachable")
	}
	return g.active[id], nil
}

type fakeInventory map[string]hostusb.Device

func (f fakeInventory) Devices() map[string]hostusb.Device { return f }

var rigPorts = []string{"upper-blue", "lower-blue", "upper-black"}

type rig struct {
	m      *Manager
	now    time.Time
	kernel *fakeKernel
	grants *fakeGrants
	inv    fakeInventory
	path   string
}

func newRig(t *testing.T) *rig {
	r := &rig{
		now:    time.Date(2026, 9, 22, 12, 0, 0, 0, time.UTC),
		kernel: &fakeKernel{used: map[string]bool{}},
		grants: &fakeGrants{active: map[string]bool{"g1": true, "g2": true}},
		inv:    fakeInventory{"esp": {ID: "esp", Port: "upper-blue", BusID: "1-1.1", Speed: "12"}, "ftdi": {ID: "ftdi", Port: "lower-blue", BusID: "1-1.2", Speed: "12"}},
		path:   filepath.Join(t.TempDir(), "state.json"),
	}
	r.load(t)
	return r
}

func (r *rig) load(t *testing.T) {
	m, err := New(r.path, rigPorts, r.kernel, r.grants, r.inv, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	m.now = func() time.Time { return r.now }
	m.syncChecks = true
	r.m = m
}

func (r *rig) advance(d time.Duration) {
	// Step one second at a time, as Run does.
	for end := r.now.Add(d); r.now.Before(end); {
		r.now = r.now.Add(time.Second)
		r.m.Tick(context.Background())
	}
}

func TestClaimIsExclusiveAndVisible(t *testing.T) {
	r := newRig(t)
	if _, err := r.m.Claim("alice", "upper-blue", "g1", r.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, err := r.m.Claim("carol", "upper-blue", "g2", r.now.Add(time.Hour))
	var held *HeldError
	if !errors.As(err, &held) || held.AgentID != "alice" {
		t.Fatalf("second agent: %v", err)
	}
	h := r.m.Holders("carol")["upper-blue"]
	if h.AgentID != "alice" || h.State != StateWaiting || h.GrantExpiresAt != nil {
		t.Fatalf("carol's view: %+v", h)
	}
	if r.m.Holders("alice")["upper-blue"].GrantExpiresAt == nil {
		t.Fatal("holder should see its own grant expiry")
	}
	if _, err := r.m.Claim("alice", "side-panel", "g1", r.now.Add(time.Hour)); !errors.Is(err, ErrUnknownPort) {
		t.Fatalf("unknown port: %v", err)
	}
	if _, err := r.m.Claim("alice", "lower-blue", "g1", r.now); !errors.Is(err, ErrGrantExpired) {
		t.Fatalf("expired grant: %v", err)
	}
}

func TestReleaseKeepsGrantAndAllowsReattach(t *testing.T) {
	r := newRig(t)
	r.m.Claim("alice", "upper-blue", "g1", r.now.Add(time.Hour))
	r.kernel.used["1-1.1"] = true
	if err := r.m.Release("carol", "upper-blue"); !errors.Is(err, ErrNotHeld) {
		t.Fatalf("foreign release: %v", err)
	}
	if err := r.m.Release("alice", "upper-blue"); err != nil {
		t.Fatal(err)
	}
	if len(r.kernel.disconnected) != 1 || r.kernel.used["1-1.1"] {
		t.Fatal("release must drop the connection")
	}
	if _, ok := r.m.Holders("carol")["upper-blue"]; ok {
		t.Fatal("released device still held")
	}
	if _, err := r.m.Claim("alice", "upper-blue", "g1", r.now.Add(time.Hour)); err != nil {
		t.Fatalf("re-attach under the same grant: %v", err)
	}
}

func TestGrantCheckCadenceAndRevocation(t *testing.T) {
	r := newRig(t)
	r.m.Claim("alice", "upper-blue", "g1", r.now.Add(time.Hour))
	r.kernel.used["1-1.1"] = true
	r.advance(4 * time.Second)
	if r.grants.calls != 0 {
		t.Fatalf("checked before the interval: %d", r.grants.calls)
	}
	r.advance(time.Second)
	if r.grants.calls != 1 {
		t.Fatalf("expected first check at 5s, got %d", r.grants.calls)
	}
	r.advance(10 * time.Second)
	if r.grants.calls != 3 {
		t.Fatalf("expected a check every 5s, got %d", r.grants.calls)
	}
	r.grants.active["g1"] = false
	r.advance(5 * time.Second)
	if _, ok := r.m.Holders("x")["upper-blue"]; ok || len(r.kernel.disconnected) != 1 {
		t.Fatal("revoked grant must end the claim within one check")
	}
}

func TestRevocationPushIsImmediate(t *testing.T) {
	r := newRig(t)
	r.m.Claim("alice", "upper-blue", "g1", r.now.Add(time.Hour))
	r.m.Claim("alice", "lower-blue", "g2", r.now.Add(time.Hour))
	r.m.Revoked("g1")
	h := r.m.Holders("alice")
	if _, ok := h["upper-blue"]; ok || len(r.kernel.disconnected) != 1 {
		t.Fatal("push must end the claim")
	}
	if _, ok := h["lower-blue"]; !ok {
		t.Fatal("other grant's claim must survive")
	}
}

func TestExpiryDeadline(t *testing.T) {
	r := newRig(t)
	r.m.Claim("alice", "upper-blue", "g1", r.now.Add(90*time.Second))
	r.advance(89 * time.Second)
	if _, ok := r.m.Holders("x")["upper-blue"]; !ok {
		t.Fatal("ended early")
	}
	r.advance(time.Second)
	if _, ok := r.m.Holders("x")["upper-blue"]; ok {
		t.Fatal("expired claim survived")
	}
}

// A standing grant, which only an operator decision in Nebartva can produce
// for a port, never expires here but still ends on revocation.
func TestStandingGrantClaimEndsOnlyOnRevocation(t *testing.T) {
	r := newRig(t)
	if _, err := r.m.Claim("alice", "upper-blue", "g1", time.Time{}); err != nil {
		t.Fatal(err)
	}
	r.advance(3 * time.Hour)
	if _, _, ok := r.m.AuthorizeImport("alice", "1-1.1"); !ok {
		t.Fatal("standing claim refused an import")
	}
	if h := r.m.Holders("alice")["upper-blue"]; h.AgentID != "alice" || h.GrantExpiresAt != nil {
		t.Fatalf("standing holder: %+v", h)
	}
	r.load(t)
	if _, _, ok := r.m.AuthorizeImport("alice", "1-1.1"); !ok {
		t.Fatal("standing claim not restored")
	}
	r.grants.active["g1"] = false
	r.advance(5 * time.Second)
	if _, ok := r.m.Holders("x")["upper-blue"]; ok {
		t.Fatal("revoked standing grant must end the claim")
	}
}

func TestOutageToleranceSuspendAndResume(t *testing.T) {
	r := newRig(t)
	r.m.Claim("alice", "upper-blue", "g1", r.now.Add(time.Hour))
	r.kernel.used["1-1.1"] = true
	r.grants.down = true
	r.advance(Tolerance - time.Second)
	if _, a := r.m.Workbench("alice"); a[0].State != StateConnected {
		t.Fatalf("must keep working inside the tolerance: %+v", a)
	}
	if _, _, ok := r.m.AuthorizeImport("alice", "1-1.1"); !ok {
		t.Fatal("import refused inside tolerance")
	}
	r.advance(5 * time.Second)
	_, a := r.m.Workbench("alice")
	if a[0].State != StateSuspended || a[0].BusID != "" || len(r.kernel.disconnected) != 1 {
		t.Fatalf("expected suspension after tolerance: %+v %v", a, r.kernel.disconnected)
	}
	if _, _, ok := r.m.AuthorizeImport("alice", "1-1.1"); ok {
		t.Fatal("suspended claim accepted an import")
	}
	r.grants.down = false
	r.advance(5 * time.Second)
	if _, a := r.m.Workbench("alice"); a[0].State != StateWaiting || a[0].BusID != "1-1.1" {
		t.Fatalf("expected resume: %+v", a)
	}
}

func TestPersistenceAndVersionWait(t *testing.T) {
	r := newRig(t)
	v0, _ := r.m.Workbench("alice")
	done := make(chan struct{})
	go func() {
		r.m.Wait(context.Background(), v0)
		close(done)
	}()
	r.m.Claim("alice", "upper-blue", "g1", r.now.Add(time.Hour))
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Wait did not return on change")
	}
	r.load(t)
	if h := r.m.Holders("alice")["upper-blue"]; h.AgentID != "alice" {
		t.Fatalf("claim not restored: %+v", h)
	}
	// A connection change observed by Tick is published to waiters.
	v1, _ := r.m.Workbench("alice")
	r.kernel.used["1-1.1"] = true
	r.advance(time.Second)
	if v2, a := r.m.Workbench("alice"); v2 == v1 || a[0].State != StateConnected {
		t.Fatalf("connection change not published: %d %d %+v", v1, v2, a)
	}
}

// A claim refreshed onto a new grant while a check of the old grant is in
// flight must keep being checked.
type slowGrants struct {
	fakeGrants
	during func()
}

func (g *slowGrants) GrantActive(ctx context.Context, id string) (bool, error) {
	if g.during != nil {
		f := g.during
		g.during = nil
		f()
	}
	return g.fakeGrants.GrantActive(ctx, id)
}

func TestRefreshDuringCheckKeepsChecking(t *testing.T) {
	r := newRig(t)
	slow := &slowGrants{fakeGrants: fakeGrants{active: map[string]bool{"g1": true, "g2": true}}}
	r.grants = &slow.fakeGrants
	r.load(t)
	r.m.grants = slow
	r.m.Claim("alice", "upper-blue", "g1", r.now.Add(time.Hour))
	slow.during = func() { r.m.Claim("alice", "upper-blue", "g2", r.now.Add(time.Hour)) }
	r.advance(5 * time.Second) // check of g1 runs; claim refreshed to g2 meanwhile
	slow.active["g2"] = false
	r.advance(10 * time.Second)
	if _, ok := r.m.Holders("x")["upper-blue"]; ok {
		t.Fatal("checks stopped after a refresh during an in-flight check")
	}
}

// A port claim lends whatever is on the port: nothing, a board that
// re-enumerates under another identity, or several devices behind a hub.
func TestPortClaimLendsWhateverIsPluggedIn(t *testing.T) {
	r := newRig(t)
	if _, err := r.m.Claim("alice", "upper-blue", "g1", r.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	delete(r.inv, "esp")
	if _, a := r.m.Workbench("alice"); len(a) != 1 || a[0].State != StateEmpty || a[0].BusID != "" {
		t.Fatalf("unplugged port: %+v", a)
	}
	if h := r.m.Holders("carol")["upper-blue"]; h.AgentID != "alice" || h.State != StateEmpty {
		t.Fatalf("empty port still held: %+v", h)
	}

	// The board comes back as its bootloader.
	r.inv["boot"] = hostusb.Device{ID: "boot", Port: "upper-blue", BusID: "1-1.1", Speed: "12"}
	if _, a := r.m.Workbench("alice"); len(a) != 1 || a[0].DeviceID != "boot" || a[0].State != StateWaiting || a[0].BusID != "1-1.1" {
		t.Fatalf("new identity not lent: %+v", a)
	}
	if port, id, ok := r.m.AuthorizeImport("alice", "1-1.1"); !ok || port != "upper-blue" || id != "boot" {
		t.Fatalf("import refused: %q %q %v", port, id, ok)
	}
	if _, _, ok := r.m.AuthorizeImport("carol", "1-1.1"); ok {
		t.Fatal("another agent imported from a held port")
	}
	if _, _, ok := r.m.AuthorizeImport("alice", "1-1.2"); ok {
		t.Fatal("imported a device on a port it does not hold")
	}

	// A hub on the port: every device behind it is lent.
	delete(r.inv, "boot")
	r.inv["a"] = hostusb.Device{ID: "a", Port: "upper-blue", BusID: "1-1.1.1"}
	r.inv["b"] = hostusb.Device{ID: "b", Port: "upper-blue", BusID: "1-1.1.3"}
	r.kernel.used["1-1.1.3"] = true
	_, a := r.m.Workbench("alice")
	if len(a) != 2 || a[0].BusID != "1-1.1.1" || a[0].State != StateWaiting || a[1].BusID != "1-1.1.3" || a[1].State != StateConnected {
		t.Fatalf("devices behind a hub: %+v", a)
	}
	if h := r.m.Holders("alice")["upper-blue"]; h.State != StateConnected {
		t.Fatalf("port with a connected device: %+v", h)
	}
	if err := r.m.Release("alice", "upper-blue"); err != nil {
		t.Fatal(err)
	}
	if got := r.kernel.disconnected; len(got) != 2 || got[0] != "1-1.1.1" || got[1] != "1-1.1.3" {
		t.Fatalf("release must drop every device on the port: %v", got)
	}
}

func TestUnhealthyDevicesAreNotLent(t *testing.T) {
	r := newRig(t)
	if _, err := r.m.Claim("alice", "lower-blue", "g1", r.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	stuck := r.inv["ftdi"]
	stuck.Health = hostusb.HealthUnhealthy
	r.inv["ftdi"] = stuck
	if _, a := r.m.Workbench("alice"); len(a) != 1 || a[0].State != StateUnhealthy || a[0].BusID != "1-1.2" {
		t.Fatalf("stuck device: %+v", a)
	}
	if h := r.m.Holders("carol")["lower-blue"]; h.State != StateUnhealthy {
		t.Fatalf("holder view of a stuck device: %+v", h)
	}
	if _, _, ok := r.m.AuthorizeImport("alice", "1-1.2"); ok {
		t.Fatal("imported an unhealthy device")
	}

	// A device the host did not configure is still lent.
	stuck.Health, stuck.HealthNote = hostusb.HealthOK, hostusb.NoteUnconfigured
	r.inv["ftdi"] = stuck
	if _, a := r.m.Workbench("alice"); len(a) != 1 || a[0].State != StateWaiting {
		t.Fatalf("unconfigured device: %+v", a)
	}
	if _, _, ok := r.m.AuthorizeImport("alice", "1-1.2"); !ok {
		t.Fatal("refused an unconfigured but healthy device")
	}

	// A live connection is reported as connected even if health flips; the
	// workbench sees the transfer errors itself.
	stuck.Health = hostusb.HealthUnhealthy
	r.inv["ftdi"] = stuck
	r.kernel.used["1-1.2"] = true
	if _, a := r.m.Workbench("alice"); a[0].State != StateConnected {
		t.Fatalf("connected device: %+v", a)
	}
}

// A hub port with one stuck and one lendable device reports unhealthy
// whichever socket each is in, and connected wins over both.
func TestMixedHealthPortStateIgnoresSocketOrder(t *testing.T) {
	for _, stuckBus := range []string{"1-1.1.1", "1-1.1.3"} {
		r := newRig(t)
		r.m.Claim("alice", "upper-blue", "g1", r.now.Add(time.Hour))
		delete(r.inv, "esp")
		okBus := "1-1.1.1"
		if stuckBus == okBus {
			okBus = "1-1.1.3"
		}
		r.inv["ok"] = hostusb.Device{ID: "ok", Port: "upper-blue", BusID: okBus, Health: hostusb.HealthOK}
		r.inv["stuck"] = hostusb.Device{ID: "stuck", Port: "upper-blue", BusID: stuckBus, Health: hostusb.HealthUnhealthy}
		if h := r.m.Holders("carol")["upper-blue"]; h.State != StateUnhealthy {
			t.Fatalf("stuck at %s: holder state %q", stuckBus, h.State)
		}
		if _, _, ok := r.m.AuthorizeImport("alice", okBus); !ok {
			t.Fatalf("stuck at %s: healthy neighbour refused", stuckBus)
		}
		r.kernel.used[okBus] = true
		if h := r.m.Holders("carol")["upper-blue"]; h.State != StateConnected {
			t.Fatalf("stuck at %s: connected port shows %q", stuckBus, h.State)
		}
	}
}

func TestClaimsOnUnconfiguredPortsAreDropped(t *testing.T) {
	r := newRig(t)
	r.m.Claim("alice", "upper-black", "g1", r.now.Add(time.Hour))
	rigPorts = []string{"upper-blue", "lower-blue"}
	defer func() { rigPorts = []string{"upper-blue", "lower-blue", "upper-black"} }()
	r.load(t)
	if _, a := r.m.Workbench("alice"); len(a) != 0 {
		t.Fatalf("claim on a removed port survived: %+v", a)
	}
}

func TestReleaseUnclaimedFreesOnlyFreePresentEntries(t *testing.T) {
	r := newRig(t)
	r.inv["held"] = hostusb.Device{ID: "held", Port: "upper-black", BusID: "1-1.3", Speed: "12"}
	r.kernel.entries = []string{"1-1.1", "1-1.2", "1-1.3", "1-1.9", "1-1.4"}
	r.kernel.gone = map[string]bool{"1-1.4": true}
	if _, err := r.m.Claim("alice", "upper-black", "g1", r.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	r.m.ReleaseUnclaimed()
	// 1-1.1 and 1-1.2 sit on unclaimed ports; 1-1.3 is on a held port, 1-1.9
	// is not on a lendable port and 1-1.4's device is gone.
	if got := strings.Join(r.kernel.freed, " "); got != "1-1.1 1-1.2" {
		t.Fatalf("freed %q", got)
	}
	r.m.ReleaseUnclaimed()
	if len(r.kernel.freed) != 2 {
		t.Fatalf("second pass freed again: %v", r.kernel.freed)
	}
}
