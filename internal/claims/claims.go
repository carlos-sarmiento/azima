// Package claims owns who holds which USB port. A claim lends the port and
// every device on or behind it. The Nebartva grant is checked when a claim is
// made and then every CheckInterval; a confirmed inactive grant ends the
// claim at once, and an unconfirmable grant is tolerated for Tolerance before
// the connections are suspended.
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
	"strings"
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
	StateEmpty     = "empty"     // nothing plugged into the port (or re-enumerating)
	StateSuspended = "suspended" // grant unconfirmed past Tolerance
	StateUnhealthy = "unhealthy" // device stuck after failed resets; not lent
)

type Kernel interface {
	Status(busID string) int
	Disconnect(busID string) error
	// MatchBusIDs lists usbip-host's match_busid entries.
	MatchBusIDs() ([]string, error)
	// Free releases busID's match_busid entry, binding the device first if
	// needed so the kernel can free it.
	Free(busID string) error
	// Stranded lists entries whose device is gone or is now a hub.
	Stranded(entries []string) []string
}

type Grants interface {
	GrantActive(ctx context.Context, grantID string) (bool, error)
}

type Inventory interface {
	// Devices returns present shareable devices keyed by device ID.
	Devices() map[string]hostusb.Device
}

type Claim struct {
	Port            string    `json:"port"`
	AgentID         string    `json:"agent_id"`
	GrantID         string    `json:"grant_id"`
	GrantExpiresAt  time.Time `json:"grant_expires_at"` // zero for a standing grant
	ClaimedAt       time.Time `json:"claimed_at"`
	LastConfirmedAt time.Time `json:"last_confirmed_at"`
	Suspended       bool      `json:"suspended,omitempty"`

	nextCheck time.Time
	// checking holds the grant ID of the in-flight check, if any.
	checking  string
	lastState string
}

// Attachment is one device on a claimed port as a workbench sees it. An
// empty or suspended port is one attachment without a device.
type Attachment struct {
	Port     string `json:"port"`
	DeviceID string `json:"device_id,omitempty"`
	BusID    string `json:"busid,omitempty"`
	Speed    string `json:"speed,omitempty"`
	State    string `json:"state"`
}

// Holder describes a claim for port listings.
type Holder struct {
	AgentID        string     `json:"agent_id"`
	Since          time.Time  `json:"since"`
	State          string     `json:"state"`
	GrantExpiresAt *time.Time `json:"grant_expires_at,omitempty"`
}

type HeldError struct {
	Port, AgentID string
	Since         time.Time
}

func (e *HeldError) Error() string {
	return fmt.Sprintf("port %s is held by agent %s since %s; it must release it first", e.Port, e.AgentID, e.Since.UTC().Format(time.RFC3339))
}

var (
	ErrNotHeld      = errors.New("you do not hold this port")
	ErrUnknownPort  = errors.New("the Azima host has no port by that name; see list_ports")
	ErrGrantExpired = errors.New("grant has already expired")
)

type Manager struct {
	mu      sync.Mutex
	claims  map[string]*Claim
	ports   map[string]bool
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
	// stranded is the last reported set of match_busid entries Azima cannot free.
	stranded string
}

// New loads persisted claims for the configured ports; claims on ports that
// are no longer configured are dropped.
func New(statePath string, ports []string, k Kernel, g Grants, inv Inventory, log *slog.Logger) (*Manager, error) {
	m := &Manager{claims: map[string]*Claim{}, ports: map[string]bool{}, changed: make(chan struct{}), path: statePath, kernel: k, grants: g, inventory: inv, log: log, now: time.Now}
	for _, p := range ports {
		m.ports[p] = true
	}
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
			if !m.ports[c.Port] {
				log.Warn("dropping claim on an unconfigured port", "port", c.Port, "agent", c.AgentID)
				continue
			}
			m.claims[c.Port] = c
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
	sort.Slice(list, func(i, j int) bool { return list[i].Port < list[j].Port })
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

// expired reports whether the claim's grant has run out. A standing grant
// never expires here; grant checks still end it on release or revocation.
func (c *Claim) expired(now time.Time) bool {
	return !c.GrantExpiresAt.IsZero() && !now.Before(c.GrantExpiresAt)
}

// Claim creates or refreshes agentID's claim on port under grantID. A zero
// expiresAt means a standing grant.
func (m *Manager) Claim(agentID, port, grantID string, expiresAt time.Time) (Claim, error) {
	now := m.now()
	if !expiresAt.IsZero() && !expiresAt.After(now) {
		return Claim{}, ErrGrantExpired
	}
	if !m.ports[port] {
		return Claim{}, ErrUnknownPort
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.claims[port]
	if ok && c.AgentID != agentID {
		return Claim{}, &HeldError{Port: port, AgentID: c.AgentID, Since: c.ClaimedAt}
	}
	if !ok {
		c = &Claim{Port: port, AgentID: agentID, ClaimedAt: now}
		m.claims[port] = c
	}
	c.GrantID, c.GrantExpiresAt, c.LastConfirmedAt, c.Suspended = grantID, expiresAt, now, false
	c.nextCheck = now.Add(CheckInterval)
	m.save()
	m.bump()
	return *c, nil
}

// Release ends agentID's claim. The Nebartva grant is untouched.
func (m *Manager) Release(agentID, port string) error {
	m.mu.Lock()
	c, ok := m.claims[port]
	if !ok || c.AgentID != agentID {
		m.mu.Unlock()
		return ErrNotHeld
	}
	m.mu.Unlock()
	m.end(port, c.GrantID, "released by agent")
	return nil
}

// Revoked ends every claim held under grantID (Nebartva revocation push).
func (m *Manager) Revoked(grantID string) {
	m.mu.Lock()
	var ports []string
	for port, c := range m.claims {
		if c.GrantID == grantID {
			ports = append(ports, port)
		}
	}
	m.mu.Unlock()
	for _, port := range ports {
		m.end(port, grantID, "grant revoked (push)")
	}
}

// end removes the claim if it is still held under grantID and drops the
// connection of every device on the port.
func (m *Manager) end(port, grantID, reason string) {
	m.mu.Lock()
	c, ok := m.claims[port]
	if !ok || c.GrantID != grantID {
		m.mu.Unlock()
		return
	}
	delete(m.claims, port)
	m.save()
	m.bump()
	m.mu.Unlock()
	m.log.Info("claim ended", "port", port, "agent", c.AgentID, "grant", grantID, "reason", reason)
	m.disconnect(port)
}

func (m *Manager) disconnect(port string) {
	for _, d := range on(port, m.inventory.Devices()) {
		if err := m.kernel.Disconnect(d.BusID); err != nil {
			m.log.Error("disconnect", "port", port, "device", d.ID, "busid", d.BusID, "error", err)
		}
	}
}

// ReleaseUnclaimed frees usbip-host match_busid entries that belong to
// devices on ports nobody holds. The kernel has only 16 entries, and Azima's
// release used to leave every entry it used behind, so the table filled up
// and new device paths could no longer be imported. An entry is freed by
// binding its device to usbip-host (which re-records the device in the entry)
// and releasing it again; devices already bound are just released. Ports with
// a claim are left alone: their holder may be importing, and the next release
// frees them. Entries whose device is gone or is now a hub cannot be freed
// until a device returns to that path or usbip-host is reloaded; they are
// logged once per change.
func (m *Manager) ReleaseUnclaimed() {
	entries, err := m.kernel.MatchBusIDs()
	if err != nil {
		m.log.Error("read usbip-host match_busid", "error", err)
		return
	}
	devices := m.inventory.Devices()
	port := map[string]string{}
	for _, d := range devices {
		port[d.BusID] = d.Port
	}
	stranded := m.kernel.Stranded(entries)
	gone := map[string]bool{}
	for _, b := range stranded {
		gone[b] = true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, busID := range entries {
		p, lendable := port[busID]
		if !lendable || gone[busID] || m.claims[p] != nil {
			continue
		}
		if err := m.kernel.Free(busID); err != nil {
			m.log.Error("free usbip-host entry of an unclaimed device", "port", p, "busid", busID, "error", err)
			continue
		}
		m.log.Info("freed usbip-host entry of an unclaimed device", "port", p, "busid", busID)
	}
	if s := strings.Join(stranded, " "); s != m.stranded {
		m.stranded = s
		if len(stranded) > 0 {
			m.log.Warn("usbip-host match_busid entries are stranded until their device returns or usbip-host is reloaded", "count", len(stranded), "total", len(entries), "busids", s)
		}
	}
}

// on returns the devices on or behind port, ordered by bus ID.
func on(port string, devices map[string]hostusb.Device) []hostusb.Device {
	var out []hostusb.Device
	for _, d := range devices {
		if d.Port == port {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BusID < out[j].BusID })
	return out
}

// attachments describes c's port; call with mu held.
func (m *Manager) attachments(c *Claim, devices map[string]hostusb.Device) []Attachment {
	if c.Suspended {
		return []Attachment{{Port: c.Port, State: StateSuspended}}
	}
	present := on(c.Port, devices)
	if len(present) == 0 {
		return []Attachment{{Port: c.Port, State: StateEmpty}}
	}
	out := make([]Attachment, 0, len(present))
	for _, d := range present {
		state := StateWaiting
		switch {
		case m.kernel.Status(d.BusID) == hostusb.StatusUsed:
			state = StateConnected
		case d.Health == hostusb.HealthUnhealthy:
			state = StateUnhealthy
		}
		out = append(out, Attachment{Port: c.Port, DeviceID: d.ID, BusID: d.BusID, Speed: d.Speed, State: state})
	}
	return out
}

// portState summarizes a port independently of device order: connected
// when any device is connected, then unhealthy when any device is stuck, so
// the fault shows even when other devices on the port can still be lent.
func portState(atts []Attachment) string {
	has := map[string]bool{}
	for _, a := range atts {
		has[a.State] = true
	}
	switch {
	case has[StateConnected]:
		return StateConnected
	case has[StateUnhealthy]:
		return StateUnhealthy
	}
	return atts[0].State
}

// Workbench returns agentID's attachments and the state version.
func (m *Manager) Workbench(agentID string) (uint64, []Attachment) {
	devices := m.inventory.Devices()
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Attachment{}
	for _, c := range m.claims {
		if c.AgentID == agentID {
			out = append(out, m.attachments(c, devices)...)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].BusID < out[j].BusID
	})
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

// Holders reports every claim by port for listings; grant expiry is shown
// only to the holder.
func (m *Manager) Holders(viewer string) map[string]Holder {
	devices := m.inventory.Devices()
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]Holder{}
	for port, c := range m.claims {
		h := Holder{AgentID: c.AgentID, Since: c.ClaimedAt, State: portState(m.attachments(c, devices))}
		if c.AgentID == viewer && !c.GrantExpiresAt.IsZero() {
			t := c.GrantExpiresAt
			h.GrantExpiresAt = &t
		}
		out[port] = h
	}
	return out
}

// AuthorizeImport reports the port and device a workbench may import at
// busID: a healthy device on a port it holds. Suspended or expired claims
// and unhealthy devices are refused.
func (m *Manager) AuthorizeImport(agentID, busID string) (port, deviceID string, ok bool) {
	devices := m.inventory.Devices()
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range devices {
		if d.BusID != busID || d.Health == hostusb.HealthUnhealthy {
			continue
		}
		c, held := m.claims[d.Port]
		if held && c.AgentID == agentID && !c.Suspended && !c.expired(now) {
			return d.Port, d.ID, true
		}
	}
	return "", "", false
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
	type due struct{ port, grant string }
	var expired, checks []due
	m.mu.Lock()
	changed := false
	for port, c := range m.claims {
		if c.expired(now) {
			expired = append(expired, due{port, c.GrantID})
			continue
		}
		if c.checking == "" && !now.Before(c.nextCheck) {
			c.checking = c.GrantID
			checks = append(checks, due{port, c.GrantID})
		}
		var sig []string
		for _, a := range m.attachments(c, devices) {
			sig = append(sig, a.DeviceID+"@"+a.BusID+"="+a.State)
		}
		if state := strings.Join(sig, ","); state != c.lastState {
			c.lastState = state
			changed = true
		}
	}
	if changed {
		m.bump()
	}
	m.mu.Unlock()
	for _, e := range expired {
		m.end(e.port, e.grant, "grant expired")
	}
	for _, c := range checks {
		if m.syncChecks {
			m.check(ctx, c.port, c.grant)
		} else {
			go m.check(ctx, c.port, c.grant)
		}
	}
}

func (m *Manager) check(ctx context.Context, port, grantID string) {
	cctx, cancel := context.WithTimeout(ctx, CheckTimeout)
	active, err := m.grants.GrantActive(cctx, grantID)
	cancel()
	now := m.now()
	m.mu.Lock()
	c, ok := m.claims[port]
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
			m.log.Info("claim resumed", "port", port, "agent", c.AgentID)
		}
		m.mu.Unlock()
	case err == nil:
		m.mu.Unlock()
		m.end(port, grantID, "grant no longer active")
	default:
		suspend := !c.Suspended && now.Sub(c.LastConfirmedAt) >= Tolerance
		if suspend {
			c.Suspended = true
			m.save()
			m.bump()
		}
		m.mu.Unlock()
		m.log.Warn("grant check failed", "port", port, "grant", grantID, "error", err, "suspended", suspend)
		if suspend {
			m.disconnect(port)
		}
	}
}
