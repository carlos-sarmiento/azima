// Package hostapi wires the host's HTTP surface (MCP, workbench long-poll,
// Nebartva callbacks, health) and the authenticated USB/IP import listener.
package hostapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/carlos-sarmiento/azima/internal/claims"
	"github.com/carlos-sarmiento/azima/internal/usbip"
)

// Prelude is the first line a workbench sends on a USB/IP connection.
const Prelude = "AZIMA/1 "

// Kernel is the subset of hostusb.Sysfs used by imports.
type Kernel interface {
	Record(busID string) (usbip.Device, error)
	Status(busID string) int
	Bind(busID string) error
	DropConnection(busID string) error
	HandSocket(busID string, fd uintptr) error
	Disconnect(busID string) error
}

type Workbenches struct {
	// Tokens maps sha256(token) hex to agent ID.
	Tokens map[string]string
}

// Agent resolves a workbench bearer token.
func (w Workbenches) Agent(token string) (string, bool) {
	if len(token) < 32 || len(token) > 256 {
		return "", false
	}
	sum := sha256.Sum256([]byte(token))
	agent, ok := w.Tokens[hex.EncodeToString(sum[:])]
	return agent, ok
}

// StateHandler serves GET /v1/workbench/state?since=N as a long poll.
func StateHandler(w Workbenches, m *claims.Manager) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		agent, known := w.Agent(token)
		if !ok || !known {
			http.Error(rw, "unauthorized", http.StatusUnauthorized)
			return
		}
		if s := r.URL.Query().Get("since"); s != "" {
			since, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				http.Error(rw, "invalid since", http.StatusBadRequest)
				return
			}
			ctx, cancel := contextWithTimeout(r, 25*time.Second)
			m.Wait(ctx, since)
			cancel()
		}
		version, attachments := m.Workbench(agent)
		rw.Header().Set("Content-Type", "application/json")
		rw.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(rw).Encode(map[string]any{"version": version, "agent_id": agent, "attachments": attachments})
	}
}

// Importer serves authenticated USB/IP imports. A TLS proxy terminates TLS and
// forwards plain TCP; the accepted socket is handed to the kernel.
type Importer struct {
	Workbenches Workbenches
	Claims      *claims.Manager
	Kernel      Kernel
	Log         *slog.Logger
}

func (im *Importer) Serve(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go im.handle(conn)
	}
}

// readLine reads one '\n'-terminated line byte by byte so nothing past the
// prelude is buffered away from the kernel.
func readLine(r io.Reader, max int) (string, error) {
	var b []byte
	one := make([]byte, 1)
	for len(b) < max {
		if _, err := io.ReadFull(r, one); err != nil {
			return "", err
		}
		if one[0] == '\n' {
			return string(b), nil
		}
		b = append(b, one[0])
	}
	return "", errors.New("prelude too long")
}

func (im *Importer) handle(conn net.Conn) {
	handed := false
	defer func() {
		if !handed {
			conn.Close()
		}
	}()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	line, err := readLine(conn, 300)
	token, ok := strings.CutPrefix(line, Prelude)
	agent, known := im.Workbenches.Agent(token)
	if err != nil || !ok || !known {
		im.Log.Warn("usbip: rejected connection", "remote", conn.RemoteAddr(), "reason", "bad prelude or token")
		return
	}
	busID, err := usbip.ReadImportRequest(conn)
	if err != nil {
		im.Log.Warn("usbip: bad import request", "agent", agent, "error", err)
		return
	}
	port, deviceID, ok := im.Claims.AuthorizeImport(agent, busID)
	if !ok {
		im.Log.Warn("usbip: import refused", "agent", agent, "busid", busID)
		usbip.WriteImportReply(conn, nil)
		return
	}
	fail := func(stage string, err error) {
		im.Log.Error("usbip: import failed", "agent", agent, "port", port, "device", deviceID, "busid", busID, "stage", stage, "error", err)
		usbip.WriteImportReply(conn, nil)
		im.Kernel.Disconnect(busID)
	}
	record, err := im.Kernel.Record(busID)
	if err != nil {
		fail("record", err)
		return
	}
	// A newer import from the rightful holder replaces a stale connection.
	if err := im.Kernel.DropConnection(busID); err != nil {
		fail("drop stale connection", err)
		return
	}
	if err := im.Kernel.Bind(busID); err != nil {
		fail("bind", err)
		return
	}
	for i := 0; i < 50 && im.Kernel.Status(busID) != 1; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	file, err := fileOf(conn)
	if err != nil {
		fail("socket", err)
		return
	}
	defer file.Close()
	conn.SetDeadline(time.Time{})
	if err := im.Kernel.HandSocket(busID, file.Fd()); err != nil {
		fail("hand socket", err)
		return
	}
	if err := usbip.WriteImportReply(conn, &record); err != nil {
		fail("reply", err)
		return
	}
	// The kernel holds its own reference to the socket; our descriptors can
	// close without ending the connection.
	handed = true
	conn.Close()
	im.Claims.Changed()
	im.Log.Info("usbip: device connected", "agent", agent, "port", port, "device", deviceID, "busid", busID)
}

// fileOf duplicates the connection's descriptor for handing to the kernel.
func fileOf(conn net.Conn) (*os.File, error) {
	f, ok := conn.(interface{ File() (*os.File, error) })
	if !ok {
		return nil, errors.New("connection has no file descriptor")
	}
	return f.File()
}

func contextWithTimeout(r *http.Request, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), d)
}
