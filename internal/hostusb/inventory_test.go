package hostusb

import (
	"os"
	"path/filepath"
	"testing"
)

type fakeDev struct {
	busID   string
	attrs   map[string]string
	connect string
	driver  string
}

func fixture(t *testing.T, devs []fakeDev) string {
	t.Helper()
	root := t.TempDir()
	base := filepath.Join(root, "sys/bus/usb/devices")
	for _, d := range devs {
		dir := filepath.Join(base, d.busID)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for k, v := range d.attrs {
			if err := os.WriteFile(filepath.Join(dir, k), []byte(v+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if d.connect != "" {
			os.MkdirAll(filepath.Join(dir, "port"), 0o755)
			os.WriteFile(filepath.Join(dir, "port", "connect_type"), []byte(d.connect+"\n"), 0o644)
		}
		if d.driver != "" {
			drv := filepath.Join(root, "sys/bus/usb/drivers", d.driver)
			os.MkdirAll(drv, 0o755)
			if err := os.Symlink(drv, filepath.Join(dir, "driver")); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root
}

func dev(vid, pid string, extra map[string]string) map[string]string {
	m := map[string]string{"idVendor": vid, "idProduct": pid, "bDeviceClass": "00", "speed": "12", "busnum": "1", "devnum": "5", "bConfigurationValue": "1"}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func TestScanClassifiesExternalDevices(t *testing.T) {
	root := fixture(t, []fakeDev{
		{busID: "usb1", attrs: dev("1d6b", "0002", map[string]string{"bDeviceClass": "09"})},
		{busID: "1-1", attrs: dev("2109", "3431", map[string]string{"bDeviceClass": "09"})}, // hub
		{busID: "1-1:1.0", attrs: map[string]string{"bInterfaceClass": "09"}},               // interface
		{busID: "1-1.1", attrs: dev("303A", "1001", map[string]string{"serial": "7C:9E:BD:4A", "product": "USB JTAG"}), connect: "hotplug", driver: "usb"},
		{busID: "1-1.2", attrs: dev("10c4", "ea60", nil), connect: "unknown"},                 // no serial
		{busID: "1-1.3", attrs: dev("0424", "ec00", nil)},                                     // default deny
		{busID: "1-1.4", attrs: dev("046d", "c52b", nil), connect: "hardwired"},               // not a named port
		{busID: "1-1.6", attrs: dev("aaaa", "bbbb", nil)},                                     // config deny by bus ID
		{busID: "1-1.7", attrs: dev("cccc", "dddd", nil)},                                     // config deny by vid:pid
		{busID: "1-1.8", attrs: dev("05e3", "0610", map[string]string{"bDeviceClass": "09"})}, // external hub
		{busID: "1-1.8.2", attrs: dev("0403", "6001", map[string]string{"serial": "FT1"})},    // behind the hub
	})
	// A device imported over USB/IP sits under vhci_hcd; it must never be re-lent.
	vhciDev := filepath.Join(root, "sys/devices/platform/vhci_hcd.0/usb3/3-1")
	os.MkdirAll(vhciDev, 0o755)
	for k, v := range dev("303a", "1001", map[string]string{"serial": "7C:9E:BD:4A"}) {
		os.WriteFile(filepath.Join(vhciDev, k), []byte(v), 0o644)
	}
	os.Symlink(vhciDev, filepath.Join(root, "sys/bus/usb/devices/3-1"))
	ports := map[string][]string{"upper-blue": {"1-1.1", "2-1"}, "lower-blue": {"1-1.2"}, "black": {"1-1.3", "1-1.6", "1-1.7", "1-1.8"}}
	got, err := Sysfs{Root: root, Deny: []string{"1-1.6", "CCCC:DDDD"}, Ports: ports}.Scan()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"0403-6001-FT1", "10c4-ea60-p1-1.2", "303a-1001-7C9EBD4A"}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i, d := range got {
		if d.ID != want[i] {
			t.Errorf("device %d: got %q want %q", i, d.ID, want[i])
		}
	}
	if got[2].Driver != "usb" || got[2].Port != "upper-blue" || got[2].Label() != "USB JTAG (303a:1001, serial 7C:9E:BD:4A, upper-blue port)" {
		t.Errorf("unexpected %+v / %q", got[2], got[2].Label())
	}
	if got[0].Port != "black" || got[0].BusID != "1-1.8.2" {
		t.Errorf("device behind a hub not lent with its port: %+v", got[0])
	}
}

// The kernel shows an empty bConfigurationValue when a device has no active
// configuration. Whether that is a fault depends on the hub port's cached
// state: after failed resets it reads "not attached"; after a power refusal
// the device stays "addressed" and a workbench can still configure it.
func TestScanReportsHealthFromCachedState(t *testing.T) {
	unconfigured := map[string]string{"bConfigurationValue": ""}
	root := fixture(t, []fakeDev{
		{busID: "1-1.1", attrs: dev("0403", "6001", map[string]string{"serial": "OK"})},
		{busID: "1-1.2", attrs: dev("0403", "6001", map[string]string{"serial": "STUCK", "bConfigurationValue": ""})},
		{busID: "1-1.3", attrs: dev("feed", "6061", map[string]string{"serial": "POWER", "bConfigurationValue": ""})},
		{busID: "1-1.4", attrs: dev("1209", "0009", unconfigured)}, // port state unreadable
	})
	base := filepath.Join(root, "sys/bus/usb/devices")
	for busID, state := range map[string]string{"1-1.1": "configured", "1-1.2": "not attached", "1-1.3": "addressed"} {
		os.MkdirAll(filepath.Join(base, busID, "port"), 0o755)
		os.WriteFile(filepath.Join(base, busID, "port", "state"), []byte(state+"\n"), 0o644)
	}
	ports := map[string][]string{"p": {"1-1"}}
	got, err := Sysfs{Root: root, Ports: ports}.Scan()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][2]string{
		"1-1.1": {HealthOK, ""},
		"1-1.2": {HealthUnhealthy, NoteStuck},
		"1-1.3": {HealthOK, NoteUnconfigured},
		"1-1.4": {HealthOK, NoteUnconfigured},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for _, d := range got {
		if w := want[d.BusID]; d.Health != w[0] || d.HealthNote != w[1] {
			t.Errorf("%s: got %q/%q want %q/%q", d.BusID, d.Health, d.HealthNote, w[0], w[1])
		}
	}

	// Health changes are reported as inventory changes so claims republish.
	c := &Cache{Sysfs: Sysfs{Root: root, Ports: ports}}
	if changed, err := c.Refresh(); err != nil || !changed {
		t.Fatalf("first refresh: %v %v", changed, err)
	}
	if changed, _ := c.Refresh(); changed {
		t.Fatal("unchanged rescan reported a change")
	}
	os.WriteFile(filepath.Join(base, "1-1.2", "bConfigurationValue"), []byte("1\n"), 0o644)
	if changed, _ := c.Refresh(); !changed {
		t.Fatal("recovery was not reported as a change")
	}
}

func TestPortOf(t *testing.T) {
	ports := map[string][]string{"upper-blue": {"1-1.1", "2-1"}}
	for busID, want := range map[string]string{"1-1.1": "upper-blue", "2-1": "upper-blue", "1-1.1.4": "upper-blue", "1-1.10": "", "2-10": "", "1-1.2": ""} {
		if got, _ := PortOf(ports, busID); got != want {
			t.Errorf("%s: got %q want %q", busID, got, want)
		}
	}
}

func TestDeviceIDValidation(t *testing.T) {
	for _, ok := range []string{"303a-1001-7C9EBD4A", "10c4-ea60-p1-1.2"} {
		if !ValidDeviceID(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "abc", "303a-1001-a b", "303a-1001-../x", "303a-1001-x/y"} {
		if ValidDeviceID(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRecord(t *testing.T) {
	root := fixture(t, []fakeDev{{busID: "2-1", attrs: dev("303a", "1001", map[string]string{"speed": "480", "bcdDevice": "0101", "bNumInterfaces": " 2", "bConfigurationValue": "1", "bNumConfigurations": "1"})}})
	r, err := Sysfs{Root: root}.Record("2-1")
	if err != nil {
		t.Fatal(err)
	}
	if r.IDVendor != 0x303a || r.Speed != 3 || r.BusNum != 1 || r.DevNum != 5 || r.NumInterfaces != 2 || r.BCDDevice != 0x0101 {
		t.Fatalf("%+v", r)
	}
	if _, err := (Sysfs{Root: root}).Record("9-9"); err == nil {
		t.Fatal("missing device produced a record")
	}
}
