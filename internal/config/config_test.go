package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const host = `
listen: {http: "127.0.0.1:8740", usbip: "127.0.0.1:8741"}
state_dir: /var/lib/azima
nebartva:
  authority_url: https://nebartva.example.com
  service_token: sssssssssssssssssssssssssssssssss
  validation_token: vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv
  timeout: 4s
workbenches:
  - agent_id: alice
    token_sha256: sha256:9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08
usb:
  deny: ["1-1.3"]
  ports:
    upper-blue: ["1-1.1", "2-1"]
    lower-black: ["1-1.4"]
`

func TestHost(t *testing.T) {
	h, err := ParseHost([]byte(host))
	if err != nil {
		t.Fatal(err)
	}
	if h.Nebartva.Timeout.Seconds() != 4 || h.Nebartva.ServiceID != "azima" || h.WorkbenchTokens()["9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"] != "alice" || len(h.USB.Ports["upper-blue"]) != 2 {
		t.Fatalf("%+v", h)
	}
	if h, err := ParseHost([]byte(strings.Replace(host, "timeout: 4s", "timeout: 1500ms", 1))); err != nil || h.Nebartva.Timeout != 1500*time.Millisecond {
		t.Fatal("1500ms rejected", err)
	}
	if h, err := ParseHost([]byte(strings.Replace(host, "  timeout: 4s\n", "", 1))); err != nil || h.Nebartva.Timeout != 5*time.Second {
		t.Fatal("omitted timeout must select the package default of 5s", err)
	}
	if h, err := ParseHost([]byte(strings.Replace(host, "  timeout: 4s\n", "  timeout: 4s\n  service_id: azima\n", 1))); err != nil || h.Nebartva.ServiceID != "azima" {
		t.Fatal("explicit service_id rejected", err)
	}
	if s := fmt.Sprintf("%+v %#v", h, h); strings.Contains(s, "sssssssss") || strings.Contains(s, "vvvvvvvvv") {
		t.Fatal("tokens leak through formatting")
	}
	for name, doc := range map[string]string{
		"unknown field": host + "extra: 1\n",
		"two docs":      host + "---\n" + host,
		"bad digest":    strings.Replace(host, "9F86", "ZZ86", 1),
		"bare digest":   strings.Replace(host, "token_sha256: sha256:9F86", "token_sha256: 9F86", 1),
		"old timeout":   strings.Replace(host, "timeout: 4s", "timeout_seconds: 4", 1),
		"bare timeout":  strings.Replace(host, "timeout: 4s", "timeout: 4", 1),
		"compound":      strings.Replace(host, "timeout: 4s", "timeout: 1s500ms", 1),
		"zero timeout":  strings.Replace(host, "timeout: 4s", "timeout: 0s", 1),
		"other service": strings.Replace(host, "timeout: 4s", "timeout: 4s\n  service_id: Azima", 1),
		"same tokens":   strings.Replace(host, "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv", "sssssssssssssssssssssssssssssssss", 1),
		"short token":   strings.Replace(host, "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv", "vvvv", 1),
		"no nebartva":   strings.Replace(host, "nebartva:", "nebartva_old:", 1),
		"long timeout":  strings.Replace(host, "timeout: 4s", "timeout: 31s", 1),
		"duplicate":     strings.Replace(host, "usb:", "  - agent_id: alice\n    token_sha256: sha256:9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08\nusb:", 1),
		"no ports":      host[:strings.Index(host, "  ports:")],
		"shared bus ID": strings.Replace(host, `["1-1.4"]`, `["1-1.1"]`, 1),
		"nested port":   strings.Replace(host, `["1-1.4"]`, `["1-1.1.2"]`, 1),
		"bad name":      strings.Replace(host, "lower-black:", "Lower Black:", 1),
		"bad bus ID":    strings.Replace(host, `["1-1.4"]`, `["usb1"]`, 1),
	} {
		if _, err := ParseHost([]byte(doc)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestGuestAndFileMode(t *testing.T) {
	doc := "api_url: https://azima.example.com\nusbip_address: azima-usbip.example.com:443\ntoken: " + strings.Repeat("t", 40) + "\n"
	g, err := ParseGuest([]byte(doc))
	if err != nil || g.RunDir != "/run/azima" {
		t.Fatalf("%+v %v", g, err)
	}
	if _, err := ParseGuest([]byte(strings.Replace(doc, "https", "http", 1))); err == nil {
		t.Error("plain http accepted")
	}
	p := filepath.Join(t.TempDir(), "guest.yaml")
	os.WriteFile(p, []byte(doc), 0o600)
	os.Chmod(p, 0o644)
	if _, err := LoadGuest(t.Context(), Source{File: p}); err == nil {
		t.Error("world-readable config accepted")
	}
	os.Chmod(p, 0o600)
	if _, err := LoadGuest(t.Context(), Source{File: p}); err != nil {
		t.Error(err)
	}
}
