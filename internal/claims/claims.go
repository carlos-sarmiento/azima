// Package claims owns who holds which device. The Nebartva grant is checked
// when a claim is made and then every CheckInterval; a confirmed inactive
// grant ends the claim at once, and an unconfirmable grant is tolerated for
// Tolerance before the connection is suspended.
package claims

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/carlos-sarmiento/azima/internal/hostusb"
)

const (
	CheckInterval = 5 * time.Second
	Tolerance     = 5 * time.Minute
	CheckTimeout  = 4 * time.Second
)

// Attachment states reported to workbenches and agents.
const (
	StateWaiting   = "waiting"   // claimed; workbench not connected yet
	StateConnected = "connected" // USB/IP connection live
	StateAbsent    = "absent"    // unplugged or re-enumerating
	StateSuspended = "suspended" // grant unconfirmed past Tolerance
)

type Kernel interface {
	Status(busID string) int
	Disconnect(busID string) error
}

type Grants interface {
	GrantActive(ctx context.Context, grantID string) (bool, error)
}

type Inventory interface {
	// Devices returns present shareable devices keyed by device ID.
	Devices() map[string]hostusb.Device
}

type Claim struct {
	DeviceID        string    `json:"device_id"`
	AgentID         string    `json:"agent_id"`
	GrantID         string    `json:"grant_id"`
	GrantExpiresAt  time.Time `json:"grant_expires_at"`
	ClaimedAt       time.Time `json:"claimed_at"`
	LastConfirmedAt time.Time `json:"last_confirmed_at"`
	Suspended       bool      `json:"suspended,omitempty"`
	// BusID is the port the device was last seen on. While the device is
	// absent, whatever enumerates on that port stands in for it: boards
	// re-enumerate under another identity when they enter a bootloader.
	BusID string `json:"busid,omitempty"`

	nextCheck time.Time
	// checking holds the grant ID of the in-flight check, if any.
	checking  string
	lastState string
}

// Attachment is one claim as a workbench sees it.
type Attachment struct {
	DeviceID string `json:"device_id"`
	BusID    string `json:"busid,omitempty"`
	Speed    string `json:"speed,omitempty"`
	State    string `json:"state"`
}

// Holder describes a claim for device listings.
type Holder struct {
	AgentID        string     `json:"agent_id"`
	Since          time.Time  `json:"since"`
	State          string     `json:"state"`
	GrantExpiresAt *time.Time `json:"grant_expires_at,omitempty"`
	// LentAs names the claimed device this one stands in for on its port.
	LentAs string `json:"lent_as,omitempty"`
}

type HeldError struct {
	DeviceID, AgentID string
	Since             time.Time
}

func (e *HeldError) Error() string {
	return fmt.Sprintf("device %s is held by agent %s since %s; it must release it first", e.DeviceID, e.AgentID, e.Since.UTC().Format(time.RFC3339))
}

var (
	ErrNotHeld      = errors.New("you do not hold this device")
	ErrNotPresent   = errors.New("device is not connected to the Azima host")
	ErrGrantExpired = errors.New("grant has already expired")
)

type Manager struct {
	mu      sync.Mutex
	claims  map[string]*Claim
	version uint64
	changed chan struct{}

	path      string
	kernel    Kernel
	grants    Grants
	inventory Inventory
	log       *slog.Logger
	now       func() time.Time
	// syncChecks runs grant checks inline (tests).
	syncChecks bool
}

func New(statePath string, k Kernel, g Grants, inv Inventory, log *slog.Logger) (*Manager, error) {
	m := &Manager{claims: map[string]*Claim{}, changed: make(chan struct{}), path: statePath, kernel: k, grants: g, inventory: inv, log: log, now: time.Now}
	b, err := os.ReadFile(statePath)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		var state struct {
			Claims []*Claim `json:"claims"`
		}
		if err := json.Unmarshal(b, &state); err != nil {
			return nil, fmt.Errorf("claims state %s: %w", statePath, err)
		}
		for _, c := range state.Claims {
			m.claims[c.DeviceID] = c
		}
	}
	return m, nil
}

// save must be called with mu held.
func (m *Manager) save() {
	list := make([]*Claim, 0, len(m.claims))
	for _, c := range m.claims {
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].DeviceID < list[j].DeviceID })
	b, _ := json.MarshalIndent(map[string]any{"claims": list}, "", "  ")
	tmp := m.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err == nil {
		_, err = f.Write(b)
		err = errors.Join(err, f.Sync(), f.Close())
	}
	if err == nil {
		err = os.Rename(tmp, m.path)
	}
	if err == nil {
		if d, derr := os.Open(filepath.Dir(m.path)); derr == nil {
			d.Sync()
			d.Close()
		}
	}
	if err != nil {
		m.log.Error("persist claims", "error", err)
	}
}

// bump must be called with mu held.
func (m *Manager) bump() {
	m.version++
	close(m.changed)
	m.changed = make(chan struct{})
}

// Changed signals that something outside the manager (inventory or kernel
// connection state) changed what workbenches should see.
func (m *Manager) Changed() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bump()
}

// Claim creates or refreshes agentID's claim on deviceID under grantID.
func (m *Manager) Claim(agentID, deviceID, grantID string, expiresAt time.Time) (Claim, error) {
	now := m.now()
	if !expiresAt.After(now) {
		return Claim{}, ErrGrantExpired
	}
	devices := m.inventory.Devices()
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.claims[deviceID]
	d, present := devices[deviceID]
	if !present && !ok {
		return Claim{}, ErrNotPresent
	}
	if ok && c.AgentID != agentID {
		return Claim{}, &HeldError{DeviceID: deviceID, AgentID: c.AgentID, Since: c.ClaimedAt}
	}
	if !ok {
		// The device may be standing in for another agent's claim on its port.
		if other := m.followerOf(deviceID, devices); other != nil && other.AgentID != agentID {
			return Claim{}, &HeldError{DeviceID: deviceID, AgentID: other.AgentID, Since: other.ClaimedAt}
		}
		c = &Claim{DeviceID: deviceID, AgentID: agentID, ClaimedAt: now}
		m.claims[deviceID] = c
	}
	if present {
		c.BusID = d.BusID
	}
	c.GrantID, c.GrantExpiresAt, c.LastConfirmedAt, c.Suspended = grantID, expiresAt, now, false
	c.nextCheck = now.Add(CheckInterval)
	m.save()
	m.bump()
	return *c, nil
}

// Release ends agentID's claim. The Nebartva grant is untouched.
func (m *Manager) Release(agentID, deviceID string) error {
	devices := m.inventory.Devices()
	m.mu.Lock()
	c, ok := m.claims[deviceID]
	if !ok {
		c = m.followerOf(deviceID, devices)
	}
	if c == nil || c.AgentID != agentID {
		m.mu.Unlock()
		return ErrNotHeld
	}
	m.mu.Unlock()
	m.end(c.DeviceID, c.GrantID, "released by agent")
	return nil
}

// Revoked ends every claim held under grantID (Nebartva revocation push).
func (m *Manager) Revoked(grantID string) {
	m.mu.Lock()
	var devices []string
	for id, c := range m.claims {
		if c.GrantID == grantID {
			devices = append(devices, id)
		}
	}
	m.mu.Unlock()
	for _, id := range devices {
		m.end(id, grantID, "grant revoked (push)")
	}
}

// end removes the claim if it is still held under grantID and drops the
// connection.
func (m *Manager) end(deviceID, grantID, reason string) {
	devices := m.inventory.Devices()
	m.mu.Lock()
	c, ok := m.claims[deviceID]
	if !ok || c.GrantID != grantID {
		m.mu.Unlock()
		return
	}
	d, present := m.resolve(c, devices)
	delete(m.claims, deviceID)
	m.save()
	m.bump()
	m.mu.Unlock()
	m.log.Info("claim ended", "device", deviceID, "agent", c.AgentID, "grant", grantID, "reason", reason)
	if present {
		m.disconnect(deviceID, d.BusID)
	}
}

func (m *Manager) disconnect(deviceID, busID string) {
	if err := m.kernel.Disconnect(busID); err != nil {
		m.log.Error("disconnect", "device", deviceID, "busid", busID, "error", err)
	}
}

// resolve finds the device c holds: the claimed device itself, or while it is
// absent, the unclaimed device now on its last port. Call with mu held.
func (m *Manager) resolve(c *Claim, devices map[string]hostusb.Device) (hostusb.Device, bool) {
	if d, ok := devices[c.DeviceID]; ok {
		return d, true
	}
	if c.BusID == "" {
		return hostusb.Device{}, false
	}
	for id, d := range devices {
		if d.BusID != c.BusID {
			continue
		}
		if _, claimed := m.claims[id]; claimed {
			return hostusb.Device{}, false
		}
		return d, true
	}
	return hostusb.Device{}, false
}

// followerOf returns the claim a present device currently stands in for.
// Call with mu held.
func (m *Manager) followerOf(deviceID string, devices map[string]hostusb.Device) *Claim {
	for _, c := range m.claims {
		if c.DeviceID == deviceID {
			continue
		}
		if d, ok := m.resolve(c, devices); ok && d.ID == deviceID {
			return c
		}
	}
	return nil
}

func (m *Manager) state(c *Claim, devices map[string]hostusb.Device) (string, hostusb.Device) {
	d, present := m.resolve(c, devices)
	switch {
	case c.Suspended:
		return StateSuspended, d
	case !present:
		return StateAbsent, d
	case m.kernel.Status(d.BusID) == hostusb.StatusUsed:
		return StateConnected, d
	}
	return StateWaiting, d
}

// Workbench returns agentID's attachments and the state version.
func (m *Manager) Workbench(agentID string) (uint64, []Attachment) {
	devices := m.inventory.Devices()
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Attachment{}
	for _, c := range m.claims {
		if c.AgentID != agentID {
			continue
		}
		state, d := m.state(c, devices)
		a := Attachment{DeviceID: c.DeviceID, State: state}
		if state == StateWaiting || state == StateConnected {
			a.BusID, a.Speed = d.BusID, d.Speed
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DeviceID < out[j].DeviceID })
	return m.version, out
}

// Wait blocks until the version exceeds since or ctx ends.
func (m *Manager) Wait(ctx context.Context, since uint64) {
	m.mu.Lock()
	if m.version != since {
		m.mu.Unlock()
		return
	}
	ch := m.changed
	m.mu.Unlock()
	select {
	case <-ch:
	case <-ctx.Done():
	}
}

// Holders reports every claim for listings; grant expiry is shown only to
// the holder.
func (m *Manager) Holders(viewer string) map[string]Holder {
	devices := m.inventory.Devices()
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]Holder{}
	for id, c := range m.claims {
		state, d := m.state(c, devices)
		h := Holder{AgentID: c.AgentID, Since: c.ClaimedAt, State: state}
		if c.AgentID == viewer {
			t := c.GrantExpiresAt
			h.GrantExpiresAt = &t
		}
		out[id] = h
		if d.ID != "" && d.ID != id {
			h.LentAs = id
			out[d.ID] = h
		}
	}
	return out
}

// AuthorizeImport reports which claimed device a workbench may import at
// busID. Suspended or expired claims are refused.
func (m *Manager) AuthorizeImport(agentID, busID string) (string, bool) {
	devices := m.inventory.Devices()
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, c := range m.claims {
		d, ok := m.resolve(c, devices)
		if ok && c.AgentID == agentID && d.BusID == busID && !c.Suspended && now.Before(c.GrantExpiresAt) {
			return id, true
		}
	}
	return "", false
}

// Run drives expiry deadlines, grant checks, and connection-state changes.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		m.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick runs one pass: end expired claims, start due grant checks, and
// publish connection-state changes.
func (m *Manager) Tick(ctx context.Context) {
	now := m.now()
	devices := m.inventory.Devices()
	type due struct{ device, grant string }
	var expired, checks []due
	m.mu.Lock()
	changed, moved := false, false
	for id, c := range m.claims {
		if !now.Before(c.GrantExpiresAt) {
			expired = append(expired, due{id, c.GrantID})
			continue
		}
		if c.checking == "" && !now.Before(c.nextCheck) {
			c.checking = c.GrantID
			checks = append(checks, due{id, c.GrantID})
		}
		if d, ok := devices[id]; ok && d.BusID != c.BusID {
			c.BusID = d.BusID
			moved = true
		}
		if state, _ := m.state(c, devices); state != c.lastState {
			c.lastState = state
			changed = true
		}
	}
	if moved {
		m.save()
	}
	if changed {
		m.bump()
	}
	m.mu.Unlock()
	for _, e := range expired {
		m.end(e.device, e.grant, "grant expired")
	}
	for _, c := range checks {
		if m.syncChecks {
			m.check(ctx, c.device, c.grant)
		} else {
			go m.check(ctx, c.device, c.grant)
		}
	}
}

func (m *Manager) check(ctx context.Context, deviceID, grantID string) {
	cctx, cancel := context.WithTimeout(ctx, CheckTimeout)
	active, err := m.grants.GrantActive(cctx, grantID)
	cancel()
	now := m.now()
	devices := m.inventory.Devices()
	m.mu.Lock()
	c, ok := m.claims[deviceID]
	if ok && c.checking == grantID {
		c.checking = ""
	}
	if !ok || c.GrantID != grantID {
		// The claim moved to a newer grant while this check ran; that grant
		// was confirmed by the authorization that refreshed the claim.
		m.mu.Unlock()
		return
	}
	c.nextCheck = now.Add(CheckInterval)
	switch {
	case err == nil && active:
		c.LastConfirmedAt = now
		if c.Suspended {
			c.Suspended = false
			m.save()
			m.bump()
			m.log.Info("claim resumed", "device", deviceID, "agent", c.AgentID)
		}
		m.mu.Unlock()
	case err == nil:
		m.mu.Unlock()
		m.end(deviceID, grantID, "grant no longer active")
	default:
		suspend := !c.Suspended && now.Sub(c.LastConfirmedAt) >= Tolerance
		var d hostusb.Device
		present := false
		if suspend {
			d, present = m.resolve(c, devices)
			c.Suspended = true
			m.save()
			m.bump()
		}
		m.mu.Unlock()
		m.log.Warn("grant check failed", "device", deviceID, "grant", grantID, "error", err, "suspended", suspend)
		if present {
			m.disconnect(deviceID, d.BusID)
		}
	}
}
