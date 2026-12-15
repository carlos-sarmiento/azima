// vmtest runs inside the e2e VM (one kernel plays USB host and workbench).
// It starts a fake Nebartva authority, a TLS terminator standing in for
// the TLS proxy, `azima host`, and `azima guest`, then drives the MCP tools and
// moves bytes between the gadget (/dev/ttyGS0) and the imported device.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	dir             = "/tmp/e2e"
	serviceToken    = "service-token-0123456789abcdefghijklmnop"
	validationToken = "validation-token-0123456789abcdefghijklmn"
	workbenchToken  = "workbench-token-alice-0123456789abcdefghij"
	deviceID        = "1d6b-0104-AZIMAE2E"
	portName        = "e2e"
	linkDir         = "/tmp/e2e/devlinks"
	udc             = "/sys/kernel/config/usb_gadget/g1/UDC"
)

var failures int

func check(name string, ok bool, detail ...any) {
	if ok {
		fmt.Printf("PASS %s\n", name)
		return
	}
	failures++
	fmt.Printf("FAIL %s %v\n", name, detail)
}

func must(err error) {
	if err != nil {
		fmt.Println("FATAL", err)
		dumpLogs()
		fmt.Println("E2E RESULT: FAIL")
		os.Exit(1)
	}
}

var hostCmd *exec.Cmd

func dumpLogs() {
	if hostCmd != nil && hostCmd.Process != nil {
		hostCmd.Process.Signal(syscall.SIGQUIT) // goroutine dump into host.log
		time.Sleep(time.Second)
		b, _ := os.ReadFile(filepath.Join(dir, "host.log"))
		if i := strings.Index(string(b), "goroutine "); i >= 0 {
			for _, g := range strings.Split(string(b[i:]), "\n\n") {
				if strings.Contains(g, "azima/internal") {
					fmt.Println("----- host goroutine\n" + g)
				}
			}
		}
	}
	for _, f := range []string{"host.log", "guest.log"} {
		b, _ := os.ReadFile(filepath.Join(dir, f))
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		if len(lines) > 40 {
			lines = lines[len(lines)-40:]
		}
		fmt.Printf("----- %s (tail)\n%s\n", f, strings.Join(lines, "\n"))
	}
}

// ---- certificates

func certs() (tls.Certificate, *x509.CertPool) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "e2e CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), DNSNames: []string{"azima.test", "azima-usbip.test", "nebartva.test"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	must(os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644))
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// ---- fake Nebartva

type grant struct {
	id, agent, typ, payload, scope string
	expires                        int64
	revoked                        bool
}

type authority struct {
	mu     sync.Mutex
	grants map[string]*grant
	down   bool
	n      int
}

func (a *authority) grant(agent, typ string, payload map[string]string, ttl time.Duration) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.n++
	b, _ := json.Marshal(payload)
	// Port grants are session-scoped; the list grant follows the agent.
	scope := "agent"
	if typ == "usb.port" {
		scope = "session"
	}
	g := &grant{id: fmt.Sprintf("grant-%d", a.n), agent: agent, typ: typ, payload: string(b), scope: scope}
	if ttl > 0 {
		g.expires = time.Now().Add(ttl).Unix()
	}
	a.grants[g.id] = g
	return g.id
}

func (a *authority) revoke(id string) {
	a.mu.Lock()
	a.grants[id].revoked = true
	a.mu.Unlock()
}

func (a *authority) setDown(down bool) {
	a.mu.Lock()
	a.down = down
	a.mu.Unlock()
}

func agentOf(attestation string) string {
	claims := func(tok string) map[string]any {
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			return nil
		}
		b, _ := base64.RawURLEncoding.DecodeString(parts[1])
		var m map[string]any
		json.Unmarshal(b, &m)
		return m
	}
	outer := claims(attestation)
	inner := claims(fmt.Sprint(outer["assertion"]))
	return fmt.Sprint(inner["agent_id"])
}

func (a *authority) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+serviceToken {
		http.Error(w, "bad service token", 401)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	now := time.Now().Unix()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.down {
		http.Error(w, "down", 503)
		return
	}
	switch {
	case r.URL.Path == "/v1/request-authenticate":
		var in struct {
			Attestation string `json:"request_attestation"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		agent := agentOf(in.Attestation)
		fmt.Fprintf(w, `{"version":"nebartva.request-authentication.v1","authenticated":true,"agent_id":%q,"expires_at":%d,"retry":false,"principal":{"agent_id":%q,"runtime_id":"vmtest","session_fingerprint":"fp-vmtest"}}`, agent, now+60, agent)
	case r.URL.Path == "/v1/request-authorize":
		var in struct {
			Attestation string `json:"request_attestation"`
			Capability  struct {
				Type    string            `json:"type"`
				Payload map[string]string `json:"payload"`
				// Azima always asks by session; Nebartva's agent grants also
				// cover a session ask.
				Scope string `json:"scope"`
			} `json:"capability"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		agent := agentOf(in.Attestation)
		payload, _ := json.Marshal(in.Capability.Payload)
		for _, g := range a.grants {
			if g.agent == agent && g.typ == in.Capability.Type && g.payload == string(payload) && in.Capability.Scope == "session" && (g.scope == "session" || g.scope == "agent") && !g.revoked && (g.expires == 0 || g.expires > now) {
				exp := "null"
				if g.expires != 0 {
					exp = fmt.Sprint(g.expires)
				}
				fmt.Fprintf(w, `{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":%q,"scope":%q,"expires_at":%s,"correlation_id":"c","retry":false,"principal":{"agent_id":%q,"runtime_id":"vmtest","session_fingerprint":"fp-vmtest"}}`, g.id, g.scope, exp, agent)
				return
			}
		}
		fmt.Fprint(w, `{"version":"nebartva.request-authorization.v1","allowed":false,"reason":"grant_required","expires_at":null,"correlation_id":"c","retry":false}`)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/grants/"):
		g, ok := a.grants[strings.TrimPrefix(r.URL.Path, "/v1/grants/")]
		if !ok {
			http.Error(w, `{"error":"grant_not_found"}`, 404)
			return
		}
		active := !g.revoked && (g.expires == 0 || g.expires > now)
		revoked := "null"
		if g.revoked {
			revoked = fmt.Sprint(now)
		}
		fmt.Fprintf(w, `{"grant_id":%q,"active":%v,"expires_at":%d,"revoked_at":%s}`, g.id, active, g.expires, revoked)
	default:
		http.NotFound(w, r)
	}
}

// ---- TLS proxy stand-in

func terminator(cert tls.Certificate) {
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	api, _ := url.Parse("http://127.0.0.1:8740")
	proxy := httputil.NewSingleHostReverseProxy(api)
	go func() {
		srv := &http.Server{Addr: "127.0.0.1:8443", Handler: proxy, TLSConfig: cfg}
		must(srv.ListenAndServeTLS("", ""))
	}()
	ln, err := tls.Listen("tcp", "127.0.0.1:8444", cfg)
	must(err)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				b, err := net.Dial("tcp", "127.0.0.1:8741")
				if err != nil {
					c.Close()
					return
				}
				go func() { io.Copy(b, c); b.Close() }()
				io.Copy(c, b)
				c.Close()
			}()
		}
	}()
}

// ---- MCP client

var client *http.Client

func attestation(agent string) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return "h." + base64.RawURLEncoding.EncodeToString(b) + ".s"
	}
	return enc(map[string]any{"version": "nebartva.request-attestation.v1", "aud": "azima", "assertion": enc(map[string]string{"version": "nebartva.local-session.v1", "aud": "nebartva-local-signer", "agent_id": agent})})
}

// tool returns the HTTP status, the structured result (on success), and
// the error text (tool error or HTTP body).
func tool(agent, name string, args map[string]any) (int, map[string]any, string) {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
	req, _ := http.NewRequest("POST", "https://azima.test:8443/mcp", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Nebartva-Request", attestation(agent))
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return resp.StatusCode, nil, string(raw)
	}
	var out struct {
		Result struct {
			IsError           bool             `json:"isError"`
			Content           []map[string]any `json:"content"`
			StructuredContent map[string]any   `json:"structuredContent"`
		} `json:"result"`
	}
	json.Unmarshal(raw, &out)
	if out.Result.IsError {
		return 200, nil, fmt.Sprint(out.Result.Content[0]["text"])
	}
	return 200, out.Result.StructuredContent, ""
}

// port returns the e2e port as agent sees it in list_ports.
func port(agent string) map[string]any {
	_, res, _ := tool(agent, "list_ports", map[string]any{})
	for _, p := range asList(res["ports"]) {
		if m := p.(map[string]any); m["port"] == portName {
			return m
		}
	}
	return nil
}

func heldBy(agent string) (string, string) {
	p := port(agent)
	if p == nil {
		return "", "missing"
	}
	if h, ok := p["held_by"].(map[string]any); ok {
		return fmt.Sprint(h["agent_id"]), fmt.Sprint(h["state"])
	}
	return "", "free"
}

func portDevices(agent string) []string {
	var ids []string
	for _, d := range asList(port(agent)["devices"]) {
		ids = append(ids, fmt.Sprint(d.(map[string]any)["device_id"]))
	}
	return ids
}

// gadgetBusID finds the e2e gadget's bus ID on the dummy host controller.
func gadgetBusID() string {
	paths, _ := filepath.Glob("/sys/bus/usb/devices/*/idProduct")
	for _, p := range paths {
		d := filepath.Dir(p)
		vid, _ := os.ReadFile(filepath.Join(d, "idVendor"))
		pid, _ := os.ReadFile(p)
		if strings.TrimSpace(string(vid)) == "1d6b" && strings.TrimSpace(string(pid)) == "0104" {
			return filepath.Base(d)
		}
	}
	must(fmt.Errorf("e2e gadget not enumerated"))
	return ""
}

// reidentify re-enumerates the gadget under another product ID and serial
// after gap unplugged.
func reidentify(product, serial string, gap time.Duration) {
	gadget := filepath.Dir(udc)
	must(os.WriteFile(udc, []byte("\n"), 0))
	must(os.WriteFile(gadget+"/idProduct", []byte(product), 0))
	must(os.WriteFile(gadget+"/strings/0x409/serialnumber", []byte(serial), 0))
	time.Sleep(gap)
	must(os.WriteFile(udc, []byte("dummy_udc.0"), 0))
}

const matchBusID = "/sys/bus/usb/drivers/usbip-host/match_busid"

// matchBusIDHas reports whether usbip-host's match_busid table lists busID;
// a failed read is an error, not an empty table.
func matchBusIDHas(busID string) (bool, error) {
	b, err := os.ReadFile(matchBusID)
	return slices.Contains(strings.Fields(string(b)), busID), err
}

// driverOf names busID's bound driver; an unbound device is an error.
func driverOf(busID string) (string, error) {
	target, err := os.Readlink("/sys/bus/usb/devices/" + busID + "/driver")
	return filepath.Base(target), err
}

// releasedToHost reports whether busID left the match_busid table and is
// bound to hostDriver again.
func releasedToHost(busID, hostDriver string) bool {
	listed, err := matchBusIDHas(busID)
	if err != nil || listed {
		return false
	}
	d, err := driverOf(busID)
	return err == nil && d == hostDriver
}

func readFile(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

func asList(v any) []any { l, _ := v.([]any); return l }

// ---- workbench status and serial I/O

type status struct {
	Attachments []struct {
		Port     string   `json:"port"`
		DeviceID string   `json:"device_id"`
		State    string   `json:"state"`
		TTYs     []string `json:"ttys"`
	} `json:"attachments"`
}

func guestTTY() string {
	b, err := os.ReadFile("/run/azima/status.json")
	if err != nil {
		return ""
	}
	var s status
	json.Unmarshal(b, &s)
	for _, a := range s.Attachments {
		if a.Port == portName && len(a.TTYs) > 0 {
			if _, err := os.Stat(a.TTYs[0]); err == nil {
				return a.TTYs[0]
			}
		}
	}
	return ""
}

// guestNodes lists every device node the workbench reports.
func guestNodes() []string {
	b, _ := os.ReadFile("/run/azima/status.json")
	var s struct {
		Attachments []struct {
			Nodes []string `json:"nodes"`
		} `json:"attachments"`
	}
	json.Unmarshal(b, &s)
	var out []string
	for _, a := range s.Attachments {
		out = append(out, a.Nodes...)
	}
	return out
}

// sharedNode returns the first reported node with prefix whose target is a
// device the dialout group may read and write.
func sharedNode(prefix string) string {
	for _, n := range guestNodes() {
		info, err := os.Stat(n)
		if err != nil || !strings.HasPrefix(n, prefix) {
			continue
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Gid == 20 && info.Mode().Perm() == 0o660 {
			return n
		}
	}
	return ""
}

func guestAttachments() int {
	b, _ := os.ReadFile("/run/azima/status.json")
	var s status
	json.Unmarshal(b, &s)
	return len(s.Attachments)
}

func waitFor(timeout time.Duration, cond func() bool) bool {
	for end := time.Now().Add(timeout); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if cond() {
			return true
		}
	}
	return false
}

func raw(dev string) *os.File {
	exec.Command("stty", "-F", dev, "raw", "-echo", "-echoe", "-echok", "-icanon", "-opost").Run()
	f, err := os.OpenFile(dev, os.O_RDWR|0x100 /* O_NOCTTY */, 0)
	if err != nil {
		return nil
	}
	return f
}

// echo writes msg on one tty and expects it on the other.
func echo(from, to, msg string) error {
	src, dst := raw(from), raw(to)
	if src == nil || dst == nil {
		return fmt.Errorf("cannot open %s or %s", from, to)
	}
	defer src.Close()
	defer dst.Close()
	got := make(chan string, 1)
	go func() {
		buf := make([]byte, 0, len(msg))
		one := make([]byte, 64)
		dst.SetReadDeadline(time.Now().Add(5 * time.Second))
		for len(buf) < len(msg) {
			n, err := dst.Read(one)
			if err != nil {
				break
			}
			buf = append(buf, one[:n]...)
		}
		got <- string(buf)
	}()
	time.Sleep(100 * time.Millisecond)
	if _, err := src.Write([]byte(msg)); err != nil {
		return err
	}
	if s := <-got; s != msg {
		return fmt.Errorf("read %q, want %q", s, msg)
	}
	return nil
}

func serialWorks(tag string) error {
	tty := guestTTY()
	if tty == "" {
		return fmt.Errorf("no guest tty")
	}
	if err := echo(tty, "/dev/ttyGS0", "to-device-"+tag); err != nil {
		return err
	}
	return echo("/dev/ttyGS0", tty, "from-device-"+tag)
}

// ---- processes

func start(name string, args ...string) *exec.Cmd {
	logf, err := os.Create(filepath.Join(dir, name+".log"))
	must(err)
	cmd := exec.Command("/azima", args...)
	cmd.Stdout, cmd.Stderr = logf, logf
	// The host trusts the fake authority through its nebartva.ca_file and
	// the guest through its own ca_file; the resource package ignores
	// SSL_CERT_FILE.
	must(cmd.Start())
	return cmd
}

func main() {
	must(os.MkdirAll(dir, 0o700))
	cert, pool := certs()
	client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	auth := &authority{grants: map[string]*grant{}}
	go func() {
		srv := &http.Server{Addr: "127.0.0.1:9443", Handler: auth, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
		must(srv.ListenAndServeTLS("", ""))
	}()
	terminator(cert)

	sum := sha256.Sum256([]byte(workbenchToken))
	hostCfg := fmt.Sprintf(`listen: {http: "127.0.0.1:8740", usbip: "127.0.0.1:8741"}
state_dir: %s/state
nebartva:
  authority_url: https://nebartva.test:9443
  service_id: azima
  service_token: %s
  validation_token: %s
  ca_file: %s/ca.pem
workbenches:
  - {agent_id: alice, token_sha256: "sha256:%s"}
usb:
  ports:
    %s: [%q]
    spare: ["9-9"]
`, dir, serviceToken, validationToken, dir, hex.EncodeToString(sum[:]), portName, gadgetBusID())
	must(os.MkdirAll(linkDir, 0o755))
	guestCfg := fmt.Sprintf("api_url: https://azima.test:8443\nusbip_address: azima-usbip.test:8444\ntoken: %s\nca_file: %s/ca.pem\ndev_dir: /run/vmdev\ntty_link_dir: %s\n", workbenchToken, dir, linkDir)
	must(os.WriteFile(filepath.Join(dir, "host.yaml"), []byte(hostCfg), 0o600))
	must(os.WriteFile(filepath.Join(dir, "guest.yaml"), []byte(guestCfg), 0o600))
	hostCmd = start("host", "host", "--config", filepath.Join(dir, "host.yaml"))
	start("guest", "guest", "--config", filepath.Join(dir, "guest.yaml"))
	must(func() error {
		if !waitFor(10*time.Second, func() bool {
			resp, err := client.Get("https://azima.test:8443/health")
			if err == nil {
				resp.Body.Close()
			}
			return err == nil && resp.StatusCode == 200
		}) {
			return fmt.Errorf("host never became healthy")
		}
		return nil
	}())

	dev := map[string]any{"port": portName}

	code, _, body := tool("alice", "list_ports", map[string]any{})
	check("list requires usb.list grant", code == 403 && strings.Contains(body, "usb.list"), code, body)
	auth.grant("alice", "usb.list", map[string]string{"resource": "azima"}, 0)
	auth.grant("carol", "usb.list", map[string]string{"resource": "azima"}, 0)
	who, state := heldBy("alice")
	check("gadget listed on its port and free", who == "" && state == "free" && slices.Contains(portDevices("alice"), deviceID), who, state, portDevices("alice"))

	code, _, body = tool("alice", "attach_port", dev)
	check("attach requires usb.port grant", code == 403 && strings.Contains(body, `{"port":"e2e"}`), code, body)

	hostDriver, err := driverOf(gadgetBusID())
	check("gadget starts on a host driver", err == nil && hostDriver != "usbip-host", hostDriver, err)

	g1 := auth.grant("alice", "usb.port", map[string]string{"port": portName}, time.Hour)
	code, res, body := tool("alice", "attach_port", dev)
	check("attach with grant", code == 200 && res != nil, code, body)
	check("workbench gets a tty", waitFor(15*time.Second, func() bool { return guestTTY() != "" }), guestTTY())
	check("tty shared with dialout", func() bool {
		info, err := os.Stat(guestTTY())
		st, ok := info.Sys().(*syscall.Stat_t)
		return err == nil && ok && st.Gid == 20 && info.Mode().Perm() == 0o660
	}(), guestTTY())
	check("tty linked where serial tools look", func() bool {
		target, err := os.Readlink(guestTTY())
		return err == nil && strings.HasPrefix(guestTTY(), linkDir+"/") && strings.HasPrefix(target, "/run/vmdev/")
	}(), guestTTY())
	check("tty link published per port", func() bool {
		m, _ := filepath.Glob("/run/azima/dev/" + portName + "/tty*")
		return len(m) == 1
	}())
	// Every node of a borrowed device is shared: the disk of its mass-storage
	// function, and its raw USB node for libusb tools through /dev/bus/usb.
	check("disk shared with the workbench", waitFor(15*time.Second, func() bool { return sharedNode(linkDir+"/sd") != "" }), guestNodes())
	check("raw USB node shared under bus/usb", func() bool {
		n := sharedNode(linkDir + "/bus/usb/")
		target, err := os.Readlink(linkDir + "/bus/usb")
		return n != "" && err == nil && target == "/run/vmdev/bus/usb"
	}(), guestNodes())
	err = serialWorks("1")
	check("bytes flow both ways", err == nil, err)
	who, state = heldBy("carol")
	check("other agent sees holder", who == "alice" && state == "connected", who, state)
	auth.grant("carol", "usb.port", map[string]string{"port": portName}, time.Hour)
	_, _, body = tool("carol", "attach_port", dev)
	check("other agent cannot take it", strings.Contains(body, "held by agent alice"), body)

	// Replug: the board re-enumerates (as an ESP32 does entering its bootloader).
	must(os.WriteFile(udc, []byte("\n"), 0))
	time.Sleep(time.Second)
	must(os.WriteFile(udc, []byte("dummy_udc.0"), 0))
	check("reconnects after re-enumeration", waitFor(20*time.Second, func() bool { return guestTTY() != "" && serialWorks("2") == nil }))

	// Entering a bootloader changes the identity too (an ESP32-S3 goes from
	// its board vendor's IDs to Espressif's); the port stays lent.
	reidentify("0x0105", "AZIMABOOT", time.Second)
	check("port keeps lending through a new identity", waitFor(20*time.Second, func() bool { return guestTTY() != "" && serialWorks("2b") == nil }))
	who, _ = heldBy("carol")
	check("new identity listed on the held port", who == "alice" && slices.Contains(portDevices("carol"), "1d6b-0105-AZIMABOOT"), who, portDevices("carol"))
	reidentify("0x0104", "AZIMAE2E", time.Second)
	check("original identity reconnects", waitFor(20*time.Second, func() bool { return guestTTY() != "" && serialWorks("2c") == nil }))
	// An ESP32-S3 is back in its bootloader about half a second after esptool
	// resets it; the workbench must enumerate a reattach that fast.
	reidentify("0x0105", "AZIMABOOT", 150*time.Millisecond)
	check("fast identity change reconnects", waitFor(20*time.Second, func() bool { return guestTTY() != "" && serialWorks("2d") == nil }))
	reidentify("0x0104", "AZIMAE2E", 150*time.Millisecond)
	check("fast change back reconnects", waitFor(20*time.Second, func() bool { return guestTTY() != "" && serialWorks("2e") == nil }))
	// As esptool does: the tty is open and busy when the board resets.
	busy := raw(guestTTY())
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				busy.Write([]byte("sync"))
				time.Sleep(5 * time.Millisecond)
			}
		}
	}()
	time.Sleep(300 * time.Millisecond)
	reidentify("0x0105", "AZIMABOOT", 150*time.Millisecond)
	close(stop)
	check("identity change with the tty busy reconnects", waitFor(20*time.Second, func() bool { return guestTTY() != "" && serialWorks("2f") == nil }))
	busy.Close()
	reidentify("0x0104", "AZIMAE2E", 150*time.Millisecond)
	check("change back after a busy tty reconnects", waitFor(20*time.Second, func() bool { return guestTTY() != "" && serialWorks("2g") == nil }))
	// As a flashing tool resetting the board does: toggle DTR/RTS while the
	// device changes identity. Each toggle is a synchronous control transfer;
	// one in flight at the disconnect must not stall the reattach.
	lines := raw(guestTTY())
	stop = make(chan struct{})
	go func() {
		bits := uintptr(0x2 | 0x4)                             // TIOCM_DTR | TIOCM_RTS
		for req := uintptr(0x5416); ; req ^= 0x5416 ^ 0x5417 { // TIOCMBIS, TIOCMBIC
			select {
			case <-stop:
				return
			default:
				syscall.Syscall(syscall.SYS_IOCTL, lines.Fd(), req, uintptr(unsafe.Pointer(&bits)))
			}
		}
	}()
	time.Sleep(300 * time.Millisecond)
	began := time.Now()
	reidentify("0x0105", "AZIMABOOT", 150*time.Millisecond)
	close(stop)
	back := waitFor(20*time.Second, func() bool { return guestTTY() != "" })
	took := time.Since(began)
	lines.Close()
	fmt.Printf("INFO  tty back %.1fs after an identity change during modem-line toggles\n", took.Seconds())
	fast := !strings.Contains(readFile("/proc/cmdline"), "azima_kernel=1") || took < 3*time.Second
	check("reattach during modem-line toggles is prompt", back && fast && serialWorks("2h") == nil, took)
	reidentify("0x0104", "AZIMAE2E", 150*time.Millisecond)
	check("change back after modem-line toggles reconnects", waitFor(20*time.Second, func() bool { return guestTTY() != "" && serialWorks("2i") == nil }))

	auth.setDown(true)
	time.Sleep(12 * time.Second)
	err = serialWorks("3")
	check("authority outage within tolerance keeps the device", err == nil, err)
	auth.setDown(false)

	_, _, body = tool("alice", "release_port", dev)
	check("release", body == "", body)
	check("release detaches the workbench", waitFor(5*time.Second, func() bool { return guestAttachments() == 0 && guestTTY() == "" }))
	// usbip-host has only 16 match_busid entries; a release must free its own
	// and hand the device back to the driver it had before it was lent.
	check("release frees the usbip-host entry and restores the host driver", waitFor(5*time.Second, func() bool { return releasedToHost(gadgetBusID(), hostDriver) }), readFile(matchBusID), hostDriver)
	code, _, body = tool("alice", "attach_port", dev)
	check("reattach under the same grant", code == 200 && body == "", code, body)
	check("reattached device works", waitFor(15*time.Second, func() bool { return guestTTY() != "" && serialWorks("4") == nil }))

	start := time.Now()
	auth.revoke(g1)
	check("revoked grant disconnects within one check", waitFor(10*time.Second, func() bool { return guestAttachments() == 0 }), time.Since(start))
	who, _ = heldBy("carol")
	check("revocation frees the port", who == "", who)

	g2 := auth.grant("alice", "usb.port", map[string]string{"port": portName}, time.Hour)
	tool("alice", "attach_port", dev)
	waitFor(15*time.Second, func() bool { return guestTTY() != "" })
	auth.revoke(g2) // Nebartva revokes, then pushes
	req, _ := http.NewRequest("POST", "https://azima.test:8443/.well-known/nebartva/revocations", strings.NewReader(fmt.Sprintf(`{"grant_id":%q,"revoked_at":%d,"reason":"released_by_agent"}`, g2, time.Now().Unix())))
	req.Header.Set("Authorization", "Bearer "+validationToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	check("revocation push accepted", err == nil && resp.StatusCode == 204)
	start = time.Now()
	check("revocation push disconnects immediately", waitFor(3*time.Second, func() bool { return guestAttachments() == 0 }), time.Since(start))

	auth.grant("alice", "usb.port", map[string]string{"port": portName}, 20*time.Second)
	tool("alice", "attach_port", dev)
	check("short grant attaches", waitFor(15*time.Second, func() bool { return guestTTY() != "" }))
	check("expiry disconnects at the deadline", waitFor(25*time.Second, func() bool { return guestAttachments() == 0 }))
	check("expiry frees the usbip-host entry and restores the host driver", waitFor(5*time.Second, func() bool { return releasedToHost(gadgetBusID(), hostDriver) }), readFile(matchBusID), hostDriver)
	code, _, body = tool("carol", "attach_port", dev)
	check("port free for the next agent", code == 200 && body == "", code, body)

	if failures > 0 {
		dumpLogs()
		fmt.Printf("E2E RESULT: FAIL (%d)\n", failures)
		os.Exit(1)
	}
	fmt.Println("E2E RESULT: PASS")
}
