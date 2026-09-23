// Package guest runs inside a workbench. It follows the host's view of this
// workbench's claims and keeps one USB/IP session per claimed device:
// TLS to the host (via a TLS proxy), import, then a local socket pair whose
// kernel end is plugged into vhci_hcd while this process splices bytes.
package guest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/carlos-sarmiento/azima/internal/claims"
	"github.com/carlos-sarmiento/azima/internal/config"
	"github.com/carlos-sarmiento/azima/internal/usbip"
	"github.com/carlos-sarmiento/azima/internal/vhci"
)

const prelude = "AZIMA/1 "

type Guest struct {
	cfg  config.Guest
	vhci vhci.Controller
	tls  *tls.Config
	http *http.Client
	log  *slog.Logger

	mu       sync.Mutex
	desired  map[string]claims.Attachment
	sessions map[string]*session
	backoff  map[string]*retry
	wake     chan struct{}

	lastStatus string
}

type session struct {
	deviceID, busID string
	cancel          context.CancelFunc
	done            chan struct{}
	started         time.Time
	port            int
	localBusID      string
	ttys            []string
}

type retry struct {
	delay time.Duration
	next  time.Time
}

func New(cfg config.Guest, root string, log *slog.Logger) (*Guest, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca_file has no certificates")
		}
		tlsCfg.RootCAs = pool
	}
	return &Guest{
		cfg:      cfg,
		vhci:     vhci.Controller{Root: root},
		tls:      tlsCfg,
		http:     &http.Client{Timeout: 40 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}},
		log:      log,
		desired:  map[string]claims.Attachment{},
		sessions: map[string]*session{},
		backoff:  map[string]*retry{},
		wake:     make(chan struct{}, 1),
	}, nil
}

func (g *Guest) poke() {
	select {
	case g.wake <- struct{}{}:
	default:
	}
}

// Run follows host state until ctx ends, then detaches everything.
func (g *Guest) Run(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Join(g.cfg.RunDir, "dev"), 0o755); err != nil {
		return err
	}
	go g.follow(ctx)
	for {
		g.reconcile(ctx)
		g.writeStatus()
		select {
		case <-ctx.Done():
			g.mu.Lock()
			for _, s := range g.sessions {
				s.cancel()
			}
			g.mu.Unlock()
			return nil
		case <-g.wake:
		case <-time.After(time.Second): // gates backoff re-checks only
		}
	}
}

// follow long-polls the host; each response replaces the desired set.
func (g *Guest) follow(ctx context.Context) {
	var since uint64
	first := true
	delay := time.Second
	for ctx.Err() == nil {
		url := g.cfg.APIURL + "/v1/workbench/state"
		if !first {
			url += "?since=" + strconv.FormatUint(since, 10)
		}
		state, err := g.fetch(ctx, url)
		if err != nil {
			// The host enforces access; keep existing sessions and retry.
			g.log.Warn("host state unavailable", "error", err, "retry_in", delay)
			select {
			case <-ctx.Done():
			case <-time.After(delay):
			}
			delay = min(delay*2, 30*time.Second)
			continue
		}
		delay, first, since = time.Second, false, state.Version
		desired := map[string]claims.Attachment{}
		for _, a := range state.Attachments {
			desired[a.DeviceID] = a
		}
		g.mu.Lock()
		g.desired = desired
		g.mu.Unlock()
		g.poke()
	}
}

type hostState struct {
	Version     uint64              `json:"version"`
	AgentID     string              `json:"agent_id"`
	Attachments []claims.Attachment `json:"attachments"`
}

func (g *Guest) fetch(ctx context.Context, url string) (hostState, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer "+g.cfg.Token)
	resp, err := g.http.Do(req)
	if err != nil {
		return hostState{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return hostState{}, fmt.Errorf("host state: HTTP %d", resp.StatusCode)
	}
	var s hostState
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&s)
	return s, err
}

func wanted(a claims.Attachment) bool {
	return (a.State == claims.StateWaiting || a.State == claims.StateConnected) && usbip.ValidBusID(a.BusID)
}

func (g *Guest) reconcile(ctx context.Context) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	for id, s := range g.sessions {
		a, ok := g.desired[id]
		select {
		case <-s.done:
			delete(g.sessions, id)
			if now.Sub(s.started) > 30*time.Second {
				delete(g.backoff, id) // it worked for a while; retry promptly
			}
			continue
		default:
		}
		if !ok || !wanted(a) || a.BusID != s.busID {
			s.cancel() // done fires shortly and the entry is removed next pass
		}
	}
	for id, a := range g.desired {
		if _, running := g.sessions[id]; running || !wanted(a) {
			continue
		}
		r := g.backoff[id]
		if r != nil && now.Before(r.next) {
			continue
		}
		if r == nil {
			r = &retry{delay: time.Second}
			g.backoff[id] = r
		} else {
			r.delay = min(r.delay*2, 30*time.Second)
		}
		r.next = now.Add(r.delay)
		sctx, cancel := context.WithCancel(ctx)
		s := &session{deviceID: id, busID: a.BusID, cancel: cancel, done: make(chan struct{}), started: now, port: -1}
		g.sessions[id] = s
		go func() {
			defer close(s.done)
			defer g.poke()
			if err := g.runSession(sctx, s); err != nil && sctx.Err() == nil {
				g.log.Warn("session ended", "device", id, "busid", s.busID, "error", err)
			}
		}()
	}
	for id := range g.backoff {
		if _, ok := g.desired[id]; !ok {
			delete(g.backoff, id)
		}
	}
}

func (g *Guest) runSession(ctx context.Context, s *session) error {
	dialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}, Config: g.tls}
	raw, err := dialer.DialContext(ctx, "tcp", g.cfg.USBIPAddress)
	if err != nil {
		return err
	}
	conn := raw.(*tls.Conn)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.WriteString(conn, prelude+g.cfg.Token+"\n"); err != nil {
		return err
	}
	if err := usbip.WriteImportRequest(conn, s.busID); err != nil {
		return err
	}
	dev, err := usbip.ReadImportReply(conn)
	if err != nil {
		return fmt.Errorf("import %s: %w", s.busID, err)
	}
	conn.SetDeadline(time.Time{})

	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	kernelEnd := os.NewFile(uintptr(fds[0]), "vhci")
	localFile := os.NewFile(uintptr(fds[1]), "splice")
	local, err := net.FileConn(localFile)
	localFile.Close()
	if err != nil {
		kernelEnd.Close()
		return err
	}
	defer local.Close()
	port, err := g.vhci.Attach(kernelEnd.Fd(), dev)
	kernelEnd.Close() // the kernel holds its own reference once attached
	if err != nil {
		return err
	}
	defer g.detach(port, dev.DevID())
	g.log.Info("device attached", "device", s.deviceID, "busid", s.busID, "vhci_port", port)
	g.mu.Lock()
	s.port = port
	g.mu.Unlock()
	go g.discoverTTYs(ctx, s)

	errc := make(chan error, 2)
	go func() { _, err := io.Copy(local, conn); errc <- err }()
	go func() { _, err := io.Copy(conn, local); errc <- err }()
	select {
	case <-ctx.Done():
		return nil
	case err := <-errc:
		if err == nil {
			err = io.EOF
		}
		return err
	}
}

// detach frees the vhci port if it still carries this device.
func (g *Guest) detach(port int, devID uint32) {
	p, err := g.vhci.Port(port)
	if err == nil && p.Status != vhci.PortFree && p.DevID == devID {
		if err := g.vhci.Detach(port); err != nil {
			g.log.Warn("vhci detach", "port", port, "error", err)
		}
	}
}

// discoverTTYs waits for the kernel to enumerate the device's tty nodes.
func (g *Guest) discoverTTYs(ctx context.Context, s *session) {
	for i := 0; i < 50 && ctx.Err() == nil; i++ {
		p, err := g.vhci.Port(s.port)
		if err == nil && p.LocalBusID != "" {
			if ttys := g.vhci.TTYs(p.LocalBusID); len(ttys) > 0 && g.shareTTYs(ttys) {
				g.mu.Lock()
				s.localBusID, s.ttys = p.LocalBusID, ttys
				g.mu.Unlock()
				g.poke()
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// shareTTYs gives the tty group read/write access to each node once the
// kernel has created it. It reports false while a node is still missing.
func (g *Guest) shareTTYs(ttys []string) bool {
	gid := -1
	if group, err := user.LookupGroup(g.cfg.TTYGroup); err == nil {
		gid, _ = strconv.Atoi(group.Gid)
	}
	for _, t := range ttys {
		node := filepath.Join(g.cfg.DevDir, t)
		if _, err := os.Stat(node); err != nil {
			return false
		}
		if gid >= 0 {
			if err := os.Chown(node, 0, gid); err != nil {
				g.log.Warn("tty group", "node", node, "error", err)
			}
			if err := os.Chmod(node, 0o660); err != nil {
				g.log.Warn("tty mode", "node", node, "error", err)
			}
		}
	}
	return true
}

type statusEntry struct {
	DeviceID string   `json:"device_id"`
	State    string   `json:"state"`
	VHCIPort *int     `json:"vhci_port,omitempty"`
	TTYs     []string `json:"ttys,omitempty"`
}

// writeStatus publishes status.json and /run/azima/dev/<device>/<tty> links
// when they change.
func (g *Guest) writeStatus() {
	g.mu.Lock()
	entries := []statusEntry{}
	links := map[string][]string{}
	for id, a := range g.desired {
		e := statusEntry{DeviceID: id, State: a.State}
		if s, ok := g.sessions[id]; ok && s.port >= 0 {
			port := s.port
			e.VHCIPort = &port
			for _, t := range s.ttys {
				e.TTYs = append(e.TTYs, filepath.Join(g.cfg.DevDir, t))
				links[id] = append(links[id], t)
			}
		}
		entries = append(entries, e)
	}
	g.mu.Unlock()
	sort.Slice(entries, func(i, j int) bool { return entries[i].DeviceID < entries[j].DeviceID })
	b, _ := json.MarshalIndent(map[string]any{"attachments": entries}, "", "  ")
	if string(b) == g.lastStatus {
		return
	}
	g.lastStatus = string(b)
	tmp := filepath.Join(g.cfg.RunDir, ".status.json.tmp")
	if os.WriteFile(tmp, append(b, '\n'), 0o644) == nil {
		os.Rename(tmp, filepath.Join(g.cfg.RunDir, "status.json"))
	}
	devDir := filepath.Join(g.cfg.RunDir, "dev")
	existing, _ := os.ReadDir(devDir)
	for _, e := range existing {
		if _, ok := links[e.Name()]; !ok {
			os.RemoveAll(filepath.Join(devDir, e.Name()))
		}
	}
	for id, ttys := range links {
		dir := filepath.Join(devDir, id)
		os.MkdirAll(dir, 0o755)
		want := map[string]bool{}
		for _, t := range ttys {
			want[t] = true
			link := filepath.Join(dir, t)
			node := filepath.Join(g.cfg.DevDir, t)
			if target, err := os.Readlink(link); err != nil || target != node {
				os.Remove(link)
				os.Symlink(node, link)
			}
		}
		old, _ := os.ReadDir(dir)
		for _, e := range old {
			if !want[e.Name()] {
				os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
}
