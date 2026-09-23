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
	"slices"
	"sort"
	"strconv"
	"strings"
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
	port, deviceID, busID string
	cancel                context.CancelFunc
	done                  chan struct{}
	started               time.Time
	vhciPort              int
	localBusID            string
	// nodes are the device nodes (relative to DevDir) shared for this device.
	nodes []string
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
	g.linkBus()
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
			desired[key(a)] = a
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

// key identifies one device on one port; an empty or suspended port has no
// device.
func key(a claims.Attachment) string { return a.Port + "/" + a.DeviceID }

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
		s := &session{port: a.Port, deviceID: a.DeviceID, busID: a.BusID, cancel: cancel, done: make(chan struct{}), started: now, vhciPort: -1}
		g.sessions[id] = s
		go func() {
			defer close(s.done)
			defer g.poke()
			if err := g.runSession(sctx, s); err != nil && sctx.Err() == nil {
				g.log.Warn("session ended", "port", s.port, "device", s.deviceID, "busid", s.busID, "error", err)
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
	g.log.Info("device attached", "port", s.port, "device", s.deviceID, "busid", s.busID, "vhci_port", port)
	g.mu.Lock()
	s.vhciPort = port
	g.mu.Unlock()
	go g.watchNodes(ctx, s)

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

// watchNodes shares the device's nodes (ttys, hidraw, usbtmc, disks and
// their partitions, the raw USB node) as the kernel creates them, for as
// long as the session lives: drivers bind over several seconds (partitions
// after the disk), and enumeration can wait behind a previous device's
// teardown.
func (g *Guest) watchNodes(ctx context.Context, s *session) {
	var shared []string
	scanned := map[string]bool{}
	for start := time.Now(); ctx.Err() == nil; {
		p, err := g.vhci.Port(s.vhciPort)
		if err == nil && p.LocalBusID != "" {
			for _, host := range g.vhci.SCSIHosts(p.LocalBusID) {
				if !scanned[host] {
					scanned[host] = true
					go func() {
						if err := g.vhci.ScanSCSIHost(host); err != nil {
							g.log.Warn("scsi scan", "host", host, "error", err)
						}
					}()
				}
			}
			var present []string
			for _, n := range g.vhci.Nodes(p.LocalBusID) {
				if _, err := os.Stat(filepath.Join(g.cfg.DevDir, n)); err == nil {
					present = append(present, n)
				}
			}
			if !slices.Equal(present, shared) {
				g.shareNodes(present)
				shared = present
				g.mu.Lock()
				s.localBusID, s.nodes = p.LocalBusID, present
				g.mu.Unlock()
				g.poke()
			}
		}
		delay := 100 * time.Millisecond
		if time.Since(start) > 15*time.Second {
			delay = time.Second
		}
		select {
		case <-ctx.Done():
		case <-time.After(delay):
		}
	}
}

// shareNodes gives the device group (TTYGroup) read/write access to each
// node, so the unprivileged workbench user can open what it borrowed. Nodes
// of devices it did not borrow keep their root-only defaults.
func (g *Guest) shareNodes(nodes []string) {
	group, err := user.LookupGroup(g.cfg.TTYGroup)
	if err != nil {
		return
	}
	gid, _ := strconv.Atoi(group.Gid)
	for _, n := range nodes {
		node := filepath.Join(g.cfg.DevDir, n)
		if err := os.Chown(node, 0, gid); err != nil {
			g.log.Warn("device group", "node", node, "error", err)
		}
		if err := os.Chmod(node, 0o660); err != nil {
			g.log.Warn("device mode", "node", node, "error", err)
		}
	}
}

type statusEntry struct {
	Port     string   `json:"port"`
	DeviceID string   `json:"device_id,omitempty"`
	State    string   `json:"state"`
	VHCIPort *int     `json:"vhci_port,omitempty"`
	TTYs     []string `json:"ttys,omitempty"`
	// Nodes are every device node the device has, ttys included.
	Nodes []string `json:"nodes,omitempty"`
}

// writeStatus publishes status.json, /run/azima/dev/<port>/<tty> links, and
// the tty links in TTYLinkDir when they change.
func (g *Guest) writeStatus() {
	g.mu.Lock()
	entries := []statusEntry{}
	links := map[string][]string{}
	var linked []string
	for id, a := range g.desired {
		e := statusEntry{Port: a.Port, DeviceID: a.DeviceID, State: a.State}
		if s, ok := g.sessions[id]; ok && s.vhciPort >= 0 {
			port := s.vhciPort
			e.VHCIPort = &port
			for _, n := range s.nodes {
				e.Nodes = append(e.Nodes, g.nodePath(n))
				if strings.HasPrefix(n, "tty") {
					e.TTYs = append(e.TTYs, g.nodePath(n))
				}
				if !strings.Contains(n, "/") {
					links[a.Port] = append(links[a.Port], n)
					linked = append(linked, n)
				}
			}
		}
		entries = append(entries, e)
	}
	g.mu.Unlock()
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Port != entries[j].Port {
			return entries[i].Port < entries[j].Port
		}
		return entries[i].DeviceID < entries[j].DeviceID
	})
	b, _ := json.MarshalIndent(map[string]any{"attachments": entries}, "", "  ")
	if string(b) == g.lastStatus {
		return
	}
	g.lastStatus = string(b)
	g.linkNodes(linked)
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
	for port, nodes := range links {
		dir := filepath.Join(devDir, port)
		os.MkdirAll(dir, 0o755)
		want := map[string]bool{}
		for _, t := range nodes {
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

// nodePath is the path agents should open: under TTYLinkDir when enabled
// (bus/usb resolves there through the directory link).
func (g *Guest) nodePath(node string) string {
	if g.cfg.TTYLinkDir != "" && g.cfg.TTYLinkDir != g.cfg.DevDir {
		return filepath.Join(g.cfg.TTYLinkDir, node)
	}
	return filepath.Join(g.cfg.DevDir, node)
}

// linkBus links TTYLinkDir/bus/usb to the kernel's USB device nodes so
// libusb tools (openocd, probe-rs, picotool, dfu-util) find borrowed devices.
func (g *Guest) linkBus() {
	dir := g.cfg.TTYLinkDir
	if dir == "" || dir == g.cfg.DevDir {
		return
	}
	link, target := filepath.Join(dir, "bus", "usb"), filepath.Join(g.cfg.DevDir, "bus", "usb")
	if current, err := os.Readlink(link); err == nil && current == target {
		return
	}
	if _, err := os.Lstat(link); err == nil {
		g.log.Warn("usb bus link: path is taken", "link", link)
		return
	}
	os.MkdirAll(filepath.Dir(link), 0o755)
	if err := os.Symlink(target, link); err != nil {
		g.log.Warn("usb bus link", "link", link, "error", err)
	}
}

// linkNodes keeps a TTYLinkDir symlink for each attached device node so tools
// that enumerate /dev (pyserial, esptool, hidapi) find it and its USB
// VID/PID. Only links pointing into DevDir are ever replaced or removed.
func (g *Guest) linkNodes(nodes []string) {
	dir := g.cfg.TTYLinkDir
	if dir == "" || dir == g.cfg.DevDir {
		return
	}
	want := map[string]bool{}
	for _, t := range nodes {
		want[t] = true
		link, node := filepath.Join(dir, t), filepath.Join(g.cfg.DevDir, t)
		target, err := os.Readlink(link)
		switch {
		case err == nil && target == node:
		case err == nil && strings.HasPrefix(target, g.cfg.DevDir+"/"):
			os.Remove(link)
			fallthrough
		case errors.Is(err, os.ErrNotExist):
			if err := os.Symlink(node, link); err != nil {
				g.log.Warn("device link", "link", link, "error", err)
			}
		default:
			g.log.Warn("device link: path is taken", "link", link)
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		link := filepath.Join(dir, e.Name())
		if target, err := os.Readlink(link); err == nil && !want[e.Name()] && strings.HasPrefix(target, g.cfg.DevDir+"/") {
			os.Remove(link)
		}
	}
}
