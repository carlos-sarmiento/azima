// Package config loads Azima's strict YAML configuration from a protected
// file or from Kalip.
package config

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/carlos-sarmiento/nebartva/go/nebartvaresource"
	"gopkg.in/yaml.v3"

	"github.com/carlos-sarmiento/azima/internal/usbip"
)

type Host struct {
	Listen struct {
		HTTP  string `yaml:"http"`
		USBIP string `yaml:"usbip"`
	} `yaml:"listen"`
	StateDir string `yaml:"state_dir"`
	// Nebartva is the standard nebartvaresource block, validated by nebartvaresource.
	Nebartva    Nebartva `yaml:"nebartva"`
	Workbenches []struct {
		AgentID     string `yaml:"agent_id"`
		TokenSHA256 string `yaml:"token_sha256"`
	} `yaml:"workbenches"`
	USB struct {
		Deny []string `yaml:"deny"`
		// Ports names the lendable physical ports: name -> the bus IDs the
		// port enumerates as (a USB 3 port has a USB 2 and a USB 3 bus ID).
		// A port lends every device on or behind it.
		Ports map[string][]string `yaml:"ports"`
	} `yaml:"usb"`
}

var portName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// digestPrefix marks a token digest (sha256:<hex>).
const digestPrefix = "sha256:"

// WorkbenchTokens maps sha256(token) hex to agent ID.
func (h Host) WorkbenchTokens() map[string]string {
	out := map[string]string{}
	for _, w := range h.Workbenches {
		out[strings.ToLower(strings.TrimPrefix(w.TokenSHA256, digestPrefix))] = w.AgentID
	}
	return out
}

// ServiceID is Azima's Nebartva service ID, the default for
// nebartva.service_id.
const ServiceID = "azima"

// Nebartva is the standard nebartva block: authority_url, service_id,
// service_token or service_token_file, validation_token or
// validation_token_file, and timeout (a unit-string duration, default 5s).
// service_id may be omitted and defaults to azima, so configurations written
// before the key was required keep loading.
type Nebartva struct {
	*nebartvaresource.Config
}

func (n *Nebartva) UnmarshalYAML(node *yaml.Node) error {
	var raw map[string]any
	if err := node.Decode(&raw); err != nil || raw == nil {
		return fmt.Errorf("line %d: nebartva must be a mapping", node.Line)
	}
	if _, ok := raw["service_id"]; !ok {
		raw["service_id"] = ServiceID
	}
	loaded, err := nebartvaresource.LoadConfig(raw)
	if err != nil {
		return fmt.Errorf("line %d: %w", node.Line, err)
	}
	n.Config = loaded
	return nil
}

func (h *Host) validate() error {
	if h.Listen.HTTP == "" || h.Listen.USBIP == "" || h.StateDir == "" {
		return errors.New("listen.http, listen.usbip, and state_dir are required")
	}
	if h.Nebartva.Config == nil {
		return errors.New("nebartva is required")
	}
	if h.Nebartva.ServiceToken.Value() == h.Nebartva.ValidationToken.Value() {
		return errors.New("nebartva service_token and validation_token must differ")
	}
	seen := map[string]bool{}
	for _, w := range h.Workbenches {
		digest, prefixed := strings.CutPrefix(w.TokenSHA256, digestPrefix)
		b, err := hex.DecodeString(digest)
		if w.AgentID == "" || !prefixed || err != nil || len(b) != sha256.Size || seen[w.AgentID] {
			return fmt.Errorf("workbench %q: agent_id must be unique and token_sha256 a sha256:<hex> digest", w.AgentID)
		}
		seen[w.AgentID] = true
	}
	if len(h.USB.Ports) == 0 {
		return errors.New("usb.ports must name at least one lendable port")
	}
	owner := map[string]string{}
	for name, busIDs := range h.USB.Ports {
		if !portName.MatchString(name) || len(busIDs) == 0 {
			return fmt.Errorf("usb.ports: %q needs a lowercase name and at least one bus ID", name)
		}
		for _, b := range busIDs {
			if !usbip.ValidBusID(b) || owner[b] != "" {
				return fmt.Errorf("usb.ports.%s: bus ID %q is invalid or already used", name, b)
			}
			owner[b] = name
		}
	}
	for b, name := range owner {
		for other, otherName := range owner {
			if otherName != name && strings.HasPrefix(b, other+".") {
				return fmt.Errorf("usb.ports: %s (%s) sits behind %s (%s)", b, name, other, otherName)
			}
		}
	}
	return nil
}

type Guest struct {
	APIURL       string `yaml:"api_url"`
	USBIPAddress string `yaml:"usbip_address"`
	Token        string `yaml:"token"`
	// CAFile optionally pins a CA bundle (tests); production uses system roots.
	CAFile string `yaml:"ca_file"`
	// RunDir receives status.json and per-device tty links.
	RunDir string `yaml:"run_dir"`
	// DevDir holds the kernel's device nodes. Kata workbenches mount the VM's
	// devtmpfs here because the container's /dev only has static nodes.
	DevDir string `yaml:"dev_dir"`
	// TTYGroup owns attached tty nodes (mode 0660) so the unprivileged
	// workbench user can open them. Skipped when the group does not exist.
	TTYGroup string `yaml:"tty_group"`
	// TTYLinkDir, when set, receives a symlink per attached device node
	// (ttys, hidraw, usbtmc, disks) and a bus/usb link to the raw USB nodes
	// (the workbench uses /dev), so tools that look in /dev (pyserial,
	// esptool, hidapi, libusb) find borrowed devices and their USB VID/PID.
	// TTYGroup gets read/write access to every one of those nodes.
	TTYLinkDir string `yaml:"tty_link_dir"`
}

func (g *Guest) validate() error {
	u, err := url.Parse(g.APIURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("api_url must be an https URL")
	}
	if g.USBIPAddress == "" || len(g.Token) < 32 {
		return errors.New("usbip_address and a token of at least 32 characters are required")
	}
	if g.RunDir == "" {
		g.RunDir = "/run/azima"
	}
	if g.DevDir == "" {
		g.DevDir = "/dev"
	}
	if g.TTYGroup == "" {
		g.TTYGroup = "dialout"
	}
	return nil
}

func decode(data []byte, v interface{ validate() error }) error {
	if len(data) > 1<<20 {
		return errors.New("config larger than 1 MiB")
	}
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if err := d.Decode(v); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return errors.New("config must be a single YAML document")
	}
	return v.validate()
}

// Source is either a local file or a Kalip URL plus bearer token file.
type Source struct {
	File      string
	URL       string
	TokenFile string
}

func (s Source) read(ctx context.Context) ([]byte, error) {
	if s.URL == "" && s.File == "" {
		return nil, errors.New("no configuration: set AZIMA_CONFIG_URL and AZIMA_CONFIG_TOKEN_FILE (Kalip) or AZIMA_CONFIG (file)")
	}
	if s.URL == "" {
		info, err := os.Stat(s.File)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%s must be a regular file readable only by its owner", s.File)
		}
		return os.ReadFile(s.File)
	}
	u, err := url.Parse(s.URL)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return nil, errors.New("config URL must be https without credentials")
	}
	token, err := os.ReadFile(s.TokenFile)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("config fetch: HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
}

func LoadHost(ctx context.Context, s Source) (Host, error) {
	var h Host
	data, err := s.read(ctx)
	if err == nil {
		err = decode(data, &h)
	}
	return h, err
}

func LoadGuest(ctx context.Context, s Source) (Guest, error) {
	var g Guest
	data, err := s.read(ctx)
	if err == nil {
		err = decode(data, &g)
	}
	return g, err
}

// ParseHost and ParseGuest decode in-memory documents (tests, tooling).
func ParseHost(data []byte) (Host, error) {
	var h Host
	return h, decode(data, &h)
}

func ParseGuest(data []byte) (Guest, error) {
	var g Guest
	return g, decode(data, &g)
}
