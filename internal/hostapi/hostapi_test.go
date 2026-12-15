package hostapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/carlos-sarmiento/azima/internal/claims"
	"github.com/carlos-sarmiento/azima/internal/hostusb"
	"github.com/carlos-sarmiento/azima/internal/usbip"
)

var token = strings.Repeat("w", 40)

type fakeKernel struct {
	mu     sync.Mutex
	handed map[string]uintptr
	bound  map[string]bool
}

func (k *fakeKernel) Record(busID string) (usbip.Device, error) {
	return usbip.Device{BusID: busID, BusNum: 1, DevNum: 4, Speed: usbip.SpeedFull, IDVendor: 0x303a}, nil
}
func (k *fakeKernel) Status(busID string) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.bound[busID] {
		return hostusb.StatusAvailable
	}
	return 0
}
func (k *fakeKernel) Bind(busID string) error {
	k.mu.Lock()
	k.bound[busID] = true
	k.mu.Unlock()
	return nil
}
func (k *fakeKernel) DropConnection(string) error { return nil }
func (k *fakeKernel) HandSocket(busID string, fd uintptr) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.handed[busID] = fd
	return nil
}
func (k *fakeKernel) Disconnect(busID string) error {
	k.mu.Lock()
	delete(k.bound, busID)
	k.mu.Unlock()
	return nil
}

func (k *fakeKernel) MatchBusIDs() ([]string, error) { return nil, nil }
func (k *fakeKernel) Free(string) error              { return nil }
func (k *fakeKernel) Stranded([]string) []string     { return nil }

type inv map[string]hostusb.Device

func (i inv) Devices() map[string]hostusb.Device { return i }

type grants struct{}

func (grants) GrantActive(context.Context, string) (bool, error) { return true, nil }

func setup(t *testing.T) (*Importer, *claims.Manager, *fakeKernel, string) {
	sum := sha256.Sum256([]byte(token))
	k := &fakeKernel{handed: map[string]uintptr{}, bound: map[string]bool{}}
	devices := inv{"esp": {ID: "esp", Port: "upper-blue", BusID: "1-1.1", Speed: "12"}, "other": {ID: "other", Port: "lower-blue", BusID: "1-1.2"}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m, err := claims.New(filepath.Join(t.TempDir(), "c.json"), []string{"upper-blue", "lower-blue"}, k, grants{}, devices, log)
	if err != nil {
		t.Fatal(err)
	}
	im := &Importer{Workbenches: Workbenches{Tokens: map[string]string{hex.EncodeToString(sum[:]): "alice"}}, Claims: m, Kernel: k, Log: log}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go im.Serve(ln)
	return im, m, k, ln.Addr().String()
}

func importVia(t *testing.T, addr, tok, busID string) (usbip.Device, error) {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	io.WriteString(c, Prelude+tok+"\n")
	usbip.WriteImportRequest(c, busID)
	return usbip.ReadImportReply(c)
}

func TestImportRequiresTokenAndClaim(t *testing.T) {
	_, m, k, addr := setup(t)
	if _, err := importVia(t, addr, strings.Repeat("x", 40), "1-1.1"); err == nil {
		t.Fatal("unknown token imported")
	}
	if _, err := importVia(t, addr, token, "1-1.1"); err != usbip.ErrImportRefused {
		t.Fatalf("unclaimed import: %v", err)
	}
	m.Claim("alice", "upper-blue", "g", time.Now().Add(time.Hour))
	if _, err := importVia(t, addr, token, "1-1.2"); err != usbip.ErrImportRefused {
		t.Fatalf("import of another device: %v", err)
	}
	dev, err := importVia(t, addr, token, "1-1.1")
	if err != nil || dev.BusID != "1-1.1" || dev.IDVendor != 0x303a {
		t.Fatalf("claimed import: %+v %v", dev, err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, ok := k.handed["1-1.1"]; !ok || !k.bound["1-1.1"] {
		t.Fatal("socket not handed to the kernel")
	}
}

func TestStateLongPoll(t *testing.T) {
	_, m, _, _ := setup(t)
	sum := sha256.Sum256([]byte(token))
	h := StateHandler(Workbenches{Tokens: map[string]string{hex.EncodeToString(sum[:]): "alice"}}, m)
	get := func(q string) (int, map[string]any) {
		r := httptest.NewRequest("GET", "/v1/workbench/state"+q, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h(w, r)
		var out map[string]any
		json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	_, first := get("")
	v := uint64(first["version"].(float64))
	done := make(chan map[string]any)
	go func() { _, out := get("?since=" + jsonNum(v)); done <- out }()
	time.Sleep(50 * time.Millisecond)
	m.Claim("alice", "upper-blue", "g", time.Now().Add(time.Hour))
	select {
	case out := <-done:
		a := out["attachments"].([]any)
		if len(a) != 1 || a[0].(map[string]any)["busid"] != "1-1.1" {
			t.Fatalf("%v", out)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("long poll did not wake on change")
	}
	r := httptest.NewRequest("GET", "/v1/workbench/state", nil)
	r.Header.Set("Authorization", "Bearer nope")
	w := httptest.NewRecorder()
	h(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", w.Code)
	}
}

func jsonNum(v uint64) string { b, _ := json.Marshal(v); return string(b) }
