package hostusb

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// usbipDriver creates the usbip-host driver attributes as empty files, so a
// test can read back the last value written to each.
func usbipDriver(t *testing.T, root string) string {
	t.Helper()
	drv := filepath.Join(root, "sys/bus/usb/drivers/usbip-host")
	if err := os.MkdirAll(drv, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, attr := range []string{"bind", "unbind", "rebind", "match_busid"} {
		if err := os.WriteFile(filepath.Join(drv, attr), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return drv
}

func written(t *testing.T, drv, attr string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(drv, attr))
	if err != nil {
		return ""
	}
	return string(b)
}

func TestReleaseFreesEntryThroughRebind(t *testing.T) {
	root := fixture(t, []fakeDev{{busID: "1-1.2", attrs: dev("0403", "6001", map[string]string{"usbip_status": "1"}), driver: "usbip-host"}})
	drv := usbipDriver(t, root)
	if err := (Sysfs{Root: root}).Release("1-1.2"); err != nil {
		t.Fatal(err)
	}
	if got := written(t, drv, "unbind"); got != "1-1.2" {
		t.Fatalf("unbind got %q", got)
	}
	// "del" leaves an unbound (ADDED) entry in the kernel table; only rebind
	// frees it.
	if got := written(t, drv, "rebind"); got != "1-1.2" {
		t.Fatalf("rebind got %q", got)
	}
	if got := written(t, drv, "match_busid"); got != "" {
		t.Fatalf("match_busid should not be written when rebind succeeds, got %q", got)
	}
}

func TestReleaseOfGoneDeviceSkipsRebind(t *testing.T) {
	root := fixture(t, []fakeDev{{busID: "1-1.2", attrs: map[string]string{"usbip_status": "1"}, driver: "usbip-host"}})
	drv := usbipDriver(t, root)
	if err := (Sysfs{Root: root}).Release("1-1.2"); err != nil {
		t.Fatal(err)
	}
	if got := written(t, drv, "rebind"); got != "" {
		t.Fatalf("rebind must not run without the device, got %q", got)
	}
	if got := written(t, drv, "match_busid"); got != "del 1-1.2" {
		t.Fatalf("match_busid got %q", got)
	}
}

func TestBindRefusesMissingDevicesAndHubs(t *testing.T) {
	root := fixture(t, []fakeDev{{busID: "1-1.3", attrs: dev("1209", "0001", map[string]string{"bDeviceClass": "09"}), driver: "usb"}})
	drv := usbipDriver(t, root)
	s := Sysfs{Root: root}
	if err := s.Bind("1-1.9"); err == nil {
		t.Fatal("bound a missing device")
	}
	if err := s.Bind("1-1.3"); err == nil {
		t.Fatal("bound a hub")
	}
	if got := written(t, drv, "match_busid"); got != "" {
		t.Fatalf("a refused bind must not take a match_busid entry, got %q", got)
	}
}

func TestStrandedAndMatchBusIDs(t *testing.T) {
	root := fixture(t, []fakeDev{
		{busID: "1-1.2", attrs: dev("0403", "6001", nil), driver: "usb"},
		{busID: "1-1.3", attrs: dev("1209", "0001", map[string]string{"bDeviceClass": "09"}), driver: "usb"},
	})
	drv := usbipDriver(t, root)
	os.WriteFile(filepath.Join(drv, "match_busid"), []byte("1-1.2 1-1.3 1-1.4 \n"), 0o644)
	s := Sysfs{Root: root}
	entries, err := s.MatchBusIDs()
	if err != nil || strings.Join(entries, ",") != "1-1.2,1-1.3,1-1.4" {
		t.Fatalf("entries %v %v", entries, err)
	}
	if got := s.Stranded(entries); !slices.Equal(got, []string{"1-1.3", "1-1.4"}) {
		t.Fatalf("stranded %v", got)
	}
}
