package claims

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/carlos-sarmiento/azima/internal/hostusb"
)

type fakeKernel struct {
	mu           sync.Mutex
	used         map[string]bool
	disconnected []string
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
		inv:    fakeInventory{"esp": {ID: "esp", BusID: "1-1.1", Speed: "12"}, "ftdi": {ID: "ftdi", BusID: "1-1.2", Speed: "12"}},
		path:   filepath.Join(t.TempDir(), "state.json"),
	}
	r.load(t)
	return r
}

func (r *rig) load(t *testing.T) {
	m, err := New(r.path, r.kernel, r.grants, r.inv, slog.New(slog.NewTextHandler(io.Discard, nil)))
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
	if _, err := r.m.Claim("alice", "esp", "g1", r.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, err := r.m.Claim("carol", "esp", "g2", r.now.Add(time.Hour))
	var held *HeldError
	if !errors.As(err, &held) || held.AgentID != "alice" {
		t.Fatalf("second agent: %v", err)
	}
	h := r.m.Holders("carol")["esp"]
	if h.AgentID != "alice" || h.State != StateWaiting || h.GrantExpiresAt != nil {
		t.Fatalf("carol's view: %+v", h)
	}
	if r.m.Holders("alice")["esp"].GrantExpiresAt == nil {
		t.Fatal("holder should see its own grant expiry")
	}
	if _, err := r.m.Claim("alice", "gone", "g1", r.now.Add(time.Hour)); !errors.Is(err, ErrNotPresent) {
		t.Fatalf("absent device: %v", err)
	}
	if _, err := r.m.Claim("alice", "ftdi", "g1", r.now); !errors.Is(err, ErrGrantExpired) {
		t.Fatalf("expired grant: %v", err)
	}
}

func TestReleaseKeepsGrantAndAllowsReattach(t *testing.T) {
	r := newRig(t)
	r.m.Claim("alice", "esp", "g1", r.now.Add(time.Hour))
	r.kernel.used["1-1.1"] = true
	if err := r.m.Release("carol", "esp"); !errors.Is(err, ErrNotHeld) {
		t.Fatalf("foreign release: %v", err)
	}
	if err := r.m.Release("alice", "esp"); err != nil {
		t.Fatal(err)
	}
	if len(r.kernel.disconnected) != 1 || r.kernel.used["1-1.1"] {
		t.Fatal("release must drop the connection")
	}
	if _, ok := r.m.Holders("carol")["esp"]; ok {
		t.Fatal("released device still held")
	}
	if _, err := r.m.Claim("alice", "esp", "g1", r.now.Add(time.Hour)); err != nil {
		t.Fatalf("re-attach under the same grant: %v", err)
	}
}

func TestGrantCheckCadenceAndRevocation(t *testing.T) {
	r := newRig(t)
	r.m.Claim("alice", "esp", "g1", r.now.Add(time.Hour))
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
	if _, ok := r.m.Holders("x")["esp"]; ok || len(r.kernel.disconnected) != 1 {
		t.Fatal("revoked grant must end the claim within one check")
	}
}

func TestRevocationPushIsImmediate(t *testing.T) {
	r := newRig(t)
	r.m.Claim("alice", "esp", "g1", r.now.Add(time.Hour))
	r.m.Claim("alice", "ftdi", "g2", r.now.Add(time.Hour))
	r.m.Revoked("g1")
	h := r.m.Holders("alice")
	if _, ok := h["esp"]; ok || len(r.kernel.disconnected) != 1 {
		t.Fatal("push must end the claim")
	}
	if _, ok := h["ftdi"]; !ok {
		t.Fatal("other grant's claim must survive")
	}
}

func TestExpiryDeadline(t *testing.T) {
	r := newRig(t)
	r.m.Claim("alice", "esp", "g1", r.now.Add(90*time.Second))
	r.advance(89 * time.Second)
	if _, ok := r.m.Holders("x")["esp"]; !ok {
		t.Fatal("ended early")
	}
	r.advance(time.Second)
	if _, ok := r.m.Holders("x")["esp"]; ok {
		t.Fatal("expired claim survived")
	}
}

func TestOutageToleranceSuspendAndResume(t *testing.T) {
	r := newRig(t)
	r.m.Claim("alice", "esp", "g1", r.now.Add(time.Hour))
	r.kernel.used["1-1.1"] = true
	r.grants.down = true
	r.advance(Tolerance - time.Second)
	if _, a := r.m.Workbench("alice"); a[0].State != StateConnected {
		t.Fatalf("must keep working inside the tolerance: %+v", a)
	}
	if _, ok := r.m.AuthorizeImport("alice", "1-1.1"); !ok {
		t.Fatal("import refused inside tolerance")
	}
	r.advance(5 * time.Second)
	_, a := r.m.Workbench("alice")
	if a[0].State != StateSuspended || a[0].BusID != "" || len(r.kernel.disconnected) != 1 {
		t.Fatalf("expected suspension after tolerance: %+v %v", a, r.kernel.disconnected)
	}
	if _, ok := r.m.AuthorizeImport("alice", "1-1.1"); ok {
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
	r.m.Claim("alice", "esp", "g1", r.now.Add(time.Hour))
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Wait did not return on change")
	}
	r.load(t)
	if h := r.m.Holders("alice")["esp"]; h.AgentID != "alice" {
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

func TestAbsentDeviceKeepsClaim(t *testing.T) {
	r := newRig(t)
	r.m.Claim("alice", "esp", "g1", r.now.Add(time.Hour))
	dev := r.inv["esp"]
	delete(r.inv, "esp")
	if _, a := r.m.Workbench("alice"); a[0].State != StateAbsent {
		t.Fatalf("%+v", a)
	}
	if _, err := r.m.Claim("alice", "esp", "g1", r.now.Add(2*time.Hour)); err != nil {
		t.Fatalf("holder refreshing an absent claim: %v", err)
	}
	dev.BusID = "1-1.4" // re-enumerated on another port
	r.inv["esp"] = dev
	if _, a := r.m.Workbench("alice"); a[0].State != StateWaiting || a[0].BusID != "1-1.4" {
		t.Fatalf("%+v", a)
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
	r.m.Claim("alice", "esp", "g1", r.now.Add(time.Hour))
	slow.during = func() { r.m.Claim("alice", "esp", "g2", r.now.Add(time.Hour)) }
	r.advance(5 * time.Second) // check of g1 runs; claim refreshed to g2 meanwhile
	slow.active["g2"] = false
	r.advance(10 * time.Second)
	if _, ok := r.m.Holders("x")["esp"]; ok {
		t.Fatal("checks stopped after a refresh during an in-flight check")
	}
}

// A board entering its bootloader re-enumerates on the same port under
// another identity; the claim follows the port.
func TestClaimFollowsItsPortThroughReenumeration(t *testing.T) {
	r := newRig(t)
	if _, err := r.m.Claim("alice", "esp", "g1", r.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	delete(r.inv, "esp")
	r.inv["boot"] = hostusb.Device{ID: "boot", BusID: "1-1.1", Speed: "12"}

	if _, a := r.m.Workbench("alice"); len(a) != 1 || a[0].DeviceID != "esp" || a[0].State != StateWaiting || a[0].BusID != "1-1.1" {
		t.Fatalf("claim did not follow its port: %+v", a)
	}
	if id, ok := r.m.AuthorizeImport("alice", "1-1.1"); !ok || id != "esp" {
		t.Fatalf("import of the stand-in refused: %q %v", id, ok)
	}
	if h := r.m.Holders("bob")["boot"]; h.AgentID != "alice" || h.LentAs != "esp" {
		t.Fatalf("stand-in not shown as held: %+v", h)
	}
	var held *HeldError
	if _, err := r.m.Claim("bob", "boot", "g2", r.now.Add(time.Hour)); !errors.As(err, &held) || held.AgentID != "alice" {
		t.Fatalf("another agent claimed the stand-in: %v", err)
	}

	// Persisted: a restart keeps following the same port.
	r.load(t)
	if id, ok := r.m.AuthorizeImport("alice", "1-1.1"); !ok || id != "esp" {
		t.Fatalf("port not persisted: %q %v", id, ok)
	}

	// Releasing either identity ends the claim and drops the connection.
	if err := r.m.Release("alice", "boot"); err != nil {
		t.Fatal(err)
	}
	if _, a := r.m.Workbench("alice"); len(a) != 0 {
		t.Fatalf("claim survived release: %+v", a)
	}
	if got := r.kernel.disconnected; len(got) != 1 || got[0] != "1-1.1" {
		t.Fatalf("disconnected %v", got)
	}
}

func TestClaimFollowsOnlyItsLastPortAndNeverAnotherClaim(t *testing.T) {
	r := newRig(t)
	r.m.Claim("alice", "esp", "g1", r.now.Add(time.Hour))
	dev := r.inv["esp"]
	dev.BusID = "1-1.4" // replugged elsewhere: the claim moves with it
	r.inv["esp"] = dev
	r.advance(time.Second)
	delete(r.inv, "esp")
	r.inv["boot"] = hostusb.Device{ID: "boot", BusID: "1-1.4"}
	r.inv["other"] = hostusb.Device{ID: "other", BusID: "1-1.1"}
	if id, ok := r.m.AuthorizeImport("alice", "1-1.4"); !ok || id != "esp" {
		t.Fatalf("did not follow the new port: %q %v", id, ok)
	}
	if _, ok := r.m.AuthorizeImport("alice", "1-1.1"); ok {
		t.Fatal("followed the old port")
	}

	// An explicit claim on the stand-in wins over following it.
	if _, err := r.m.Claim("alice", "boot", "g2", r.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if id, ok := r.m.AuthorizeImport("alice", "1-1.4"); !ok || id != "boot" {
		t.Fatalf("explicit claim did not win: %q %v", id, ok)
	}
	if _, a := r.m.Workbench("alice"); a[0].DeviceID != "boot" || a[1].DeviceID != "esp" || a[1].State != StateAbsent {
		t.Fatalf("%+v", a)
	}
}
