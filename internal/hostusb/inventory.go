// Package hostusb reads the USB host's device inventory from sysfs and drives
// the usbip-host driver. Paths are resolved under Root so tests can use a
// fixture tree; production uses "/".
package hostusb

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/carlos-sarmiento/azima/internal/usbip"
)

// Device is one shareable USB device.
type Device struct {
	ID           string `json:"device_id"`
	Port         string `json:"port"`
	BusID        string `json:"busid"`
	VendorID     string `json:"vendor_id"`
	ProductID    string `json:"product_id"`
	Manufacturer string `json:"manufacturer,omitempty"`
	Product      string `json:"product,omitempty"`
	Serial       string `json:"serial,omitempty"`
	Speed        string `json:"speed"`
	// Health is HealthOK or HealthUnhealthy; HealthNote explains either.
	Health     string `json:"health"`
	HealthNote string `json:"health_note,omitempty"`
	Driver     string `json:"-"`
}

// Device health. Only HealthOK devices are lent.
const (
	HealthOK        = "ok"
	HealthUnhealthy = "unhealthy"
)

// Health notes.
const (
	NoteUnconfigured = "the host did not select a configuration (for example, it refused the device's power request); a workbench can still configure it"
	NoteStuck        = "the device has no configuration and its hub port reports it detached, which happens after failed resets; it will not work until it is replugged or its hub is power-cycled"
)

// health classifies busID from attributes the kernel already holds. It never
// reads attributes that send USB requests, such as the hub port's disable
// file or the device's descriptors.
//
// A device without an active configuration is either one the host chose not
// to configure, typically after refusing its power request (its hub port
// still reads "addressed" and a workbench can configure it), or one left
// behind by failed port resets (its hub port reads "not attached"). Only the
// second is unhealthy.
func (s Sysfs) health(busID string) (string, string) {
	if cfg := s.attr(busID, "bConfigurationValue"); cfg != "" && cfg != "0" {
		return HealthOK, ""
	}
	if s.attr(busID, "port/state") == "not attached" {
		return HealthUnhealthy, NoteStuck
	}
	return HealthOK, NoteUnconfigured
}

// Label is a short human description for approvals and listings.
func (d Device) Label() string {
	name := strings.TrimSpace(d.Manufacturer + " " + d.Product)
	if name == "" {
		name = "USB device"
	}
	s := fmt.Sprintf("%s (%s:%s", name, d.VendorID, d.ProductID)
	if d.Serial != "" {
		s += ", serial " + d.Serial
	}
	return s + ", " + d.Port + " port)"
}

// DefaultDeny lists devices integral to common USB hosts (Raspberry Pi
// Ethernet controllers and the Pi 4 VL805 hub).
var DefaultDeny = []string{"0424:ec00", "0424:7800", "2109:3431"}

type Sysfs struct {
	Root string
	// Deny holds "vid:pid" pairs or bus IDs that must never be listed.
	Deny []string
	// Ports maps each lendable port name to its bus IDs. Only devices on or
	// behind a named port are listed.
	Ports map[string][]string
}

// PortOf names the port busID is on or behind, if any.
func PortOf(ports map[string][]string, busID string) (string, bool) {
	for name, ids := range ports {
		for _, id := range ids {
			if busID == id || strings.HasPrefix(busID, id+".") {
				return name, true
			}
		}
	}
	return "", false
}

func (s Sysfs) path(parts ...string) string {
	return filepath.Join(append([]string{s.Root}, parts...)...)
}

func (s Sysfs) attr(busID, name string) string {
	b, err := os.ReadFile(s.path("sys/bus/usb/devices", busID, name))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// Scan returns shareable devices sorted by device ID.
func (s Sysfs) Scan() ([]Device, error) {
	entries, err := os.ReadDir(s.path("sys/bus/usb/devices"))
	if err != nil {
		return nil, err
	}
	deny := map[string]bool{}
	for _, d := range append(append([]string{}, DefaultDeny...), s.Deny...) {
		deny[strings.ToLower(d)] = true
	}
	var out []Device
	for _, e := range entries {
		busID := e.Name()
		// Root hubs are "usbN"; interfaces contain ':'.
		if !usbip.ValidBusID(busID) {
			continue
		}
		if s.attr(busID, "bDeviceClass") == "09" {
			continue // hubs are traversed, never lent
		}
		if s.onVHCI(busID) {
			continue // imported from another USB/IP host; never re-lent
		}
		port, ok := PortOf(s.Ports, busID)
		if !ok {
			continue // not on a lendable port
		}
		d := Device{
			Port:         port,
			BusID:        busID,
			VendorID:     strings.ToLower(s.attr(busID, "idVendor")),
			ProductID:    strings.ToLower(s.attr(busID, "idProduct")),
			Manufacturer: s.attr(busID, "manufacturer"),
			Product:      s.attr(busID, "product"),
			Serial:       s.attr(busID, "serial"),
			Speed:        s.attr(busID, "speed"),
			Driver:       s.driver(busID),
		}
		d.Health, d.HealthNote = s.health(busID)
		if d.VendorID == "" || d.ProductID == "" || deny[d.VendorID+":"+d.ProductID] || deny[busID] {
			continue
		}
		d.ID = DeviceID(d.VendorID, d.ProductID, d.Serial, busID)
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// onVHCI reports whether busID hangs off a USB/IP virtual host controller.
func (s Sysfs) onVHCI(busID string) bool {
	target, err := filepath.EvalSymlinks(s.path("sys/bus/usb/devices", busID))
	return err == nil && strings.Contains(target, "/vhci_hcd.")
}

func (s Sysfs) driver(busID string) string {
	target, err := os.Readlink(s.path("sys/bus/usb/devices", busID, "driver"))
	if err != nil {
		return ""
	}
	return filepath.Base(target)
}

func sanitize(serial string) string {
	var b strings.Builder
	for _, r := range serial {
		if r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	s := b.String()
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

// DeviceID is stable across ports when the device has a serial number and
// falls back to the physical port otherwise.
func DeviceID(vid, pid, serial, busID string) string {
	if s := sanitize(serial); s != "" {
		return vid + "-" + pid + "-" + s
	}
	return vid + "-" + pid + "-p" + busID
}

// ValidDeviceID bounds IDs accepted from agents and Nebartva.
func ValidDeviceID(id string) bool {
	if id == "" || len(id) > 96 || strings.Count(id, "-") < 2 {
		return false
	}
	return sanitize(id) == id
}

// Record builds the usbip_usb_device reply for busID from sysfs.
func (s Sysfs) Record(busID string) (usbip.Device, error) {
	if s.attr(busID, "idVendor") == "" {
		return usbip.Device{}, fmt.Errorf("device %s not present", busID)
	}
	hex := func(name string) uint64 { v, _ := strconv.ParseUint(s.attr(busID, name), 16, 16); return v }
	dec := func(name string) uint64 { v, _ := strconv.ParseUint(s.attr(busID, name), 10, 32); return v }
	return usbip.Device{
		Path:  "/sys/devices/" + busID,
		BusID: busID, BusNum: uint32(dec("busnum")), DevNum: uint32(dec("devnum")),
		Speed:    SpeedValue(s.attr(busID, "speed")),
		IDVendor: uint16(hex("idVendor")), IDProduct: uint16(hex("idProduct")), BCDDevice: uint16(hex("bcdDevice")),
		DeviceClass: uint8(hex("bDeviceClass")), DeviceSubClass: uint8(hex("bDeviceSubClass")),
		DeviceProtocol: uint8(hex("bDeviceProtocol")), ConfigurationValue: uint8(dec("bConfigurationValue")),
		NumConfigurations: uint8(dec("bNumConfigurations")), NumInterfaces: uint8(dec("bNumInterfaces")),
	}, nil
}

// SpeedValue maps sysfs Mb/s strings to enum usb_device_speed.
func SpeedValue(sysfs string) uint32 {
	switch sysfs {
	case "1.5":
		return usbip.SpeedLow
	case "12":
		return usbip.SpeedFull
	case "480":
		return usbip.SpeedHigh
	case "5000":
		return usbip.SpeedSuper
	case "10000", "20000":
		return 6 // USB_SPEED_SUPER_PLUS
	}
	return 0
}

// Cache holds the latest scan; Refresh is called on uevents.
type Cache struct {
	Sysfs   Sysfs
	mu      sync.Mutex
	devices map[string]Device
}

// Refresh rescans sysfs and reports whether the shareable set or any
// device's health changed.
func (c *Cache) Refresh() (bool, error) {
	list, err := c.Sysfs.Scan()
	if err != nil {
		return false, err
	}
	next := make(map[string]Device, len(list))
	for _, d := range list {
		next[d.ID] = d
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	changed := len(next) != len(c.devices)
	for id, d := range next {
		if old, ok := c.devices[id]; !ok || old.BusID != d.BusID || old.Health != d.Health {
			changed = true
		}
	}
	c.devices = next
	return changed, nil
}

// Devices returns a copy of the current shareable devices by ID.
func (c *Cache) Devices() map[string]Device {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]Device, len(c.devices))
	for k, v := range c.devices {
		out[k] = v
	}
	return out
}
