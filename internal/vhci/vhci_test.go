package vhci

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/carlos-sarmiento/azima/internal/usbip"
)

const status = `hub port sta spd dev      sockfd local_busid
hs  0000 006 003 00010002 000010 2-1
hs  0001 004 000 00000000 000000 0-0
ss  0002 004 000 00000000 000000 0-0
ss  0003 004 000 00000000 000000 0-0
`

func TestPortsAndAttach(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "sys/devices/platform/vhci_hcd.0")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o644)
	os.WriteFile(filepath.Join(dir, "attach"), nil, 0o644)
	c := Controller{Root: root}

	ports, err := c.Ports()
	if err != nil || len(ports) != 4 || ports[0].Status != PortUsed || ports[0].DevID != 0x10002 {
		t.Fatalf("%+v %v", ports, err)
	}
	n, err := c.Attach(7, usbip.Device{BusNum: 1, DevNum: 9, Speed: usbip.SpeedHigh})
	if err != nil || n != 1 {
		t.Fatalf("hs attach: %d %v", n, err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "attach"))
	if string(got) != "1 7 65545 3" {
		t.Fatalf("attach wrote %q", got)
	}
	if n, err := c.Attach(7, usbip.Device{Speed: usbip.SpeedSuper}); err != nil || n != 2 {
		t.Fatalf("ss attach: %d %v", n, err)
	}

	if ports[0].LocalBusID != "2-1" || ports[1].LocalBusID != "" {
		t.Fatalf("local bus IDs %+v", ports)
	}
	os.MkdirAll(filepath.Join(root, "sys/bus/usb/devices/2-1:1.0/tty/ttyACM0"), 0o755)
	os.MkdirAll(filepath.Join(root, "sys/bus/usb/devices/2-1:1.2/ttyUSB0"), 0o755)
	if ttys := c.TTYs("2-1"); len(ttys) != 2 || ttys[0] != "ttyACM0" || ttys[1] != "ttyUSB0" {
		t.Fatalf("ttys %v", ttys)
	}
}

// A port whose previous device is still being torn down must not be reused:
// the old device's URB cancellations would go to the new connection and wedge
// the hub.
func TestAttachSkipsPortsStillHoldingTheirPreviousDevice(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "sys/devices/platform/vhci_hcd.0")
	for _, hub := range []struct{ name, speed, bus string }{{"usb1", "480", "1"}, {"usb2", "10000", "2"}} {
		os.MkdirAll(filepath.Join(dir, hub.name), 0o755)
		os.WriteFile(filepath.Join(dir, hub.name, "speed"), []byte(hub.speed+"\n"), 0o644)
		os.WriteFile(filepath.Join(dir, hub.name, "busnum"), []byte(hub.bus+"\n"), 0o644)
	}
	os.WriteFile(filepath.Join(dir, "status"), []byte(`hub port sta spd dev      sockfd local_busid
hs  0000 004 000 00000000 000000 0-0
hs  0001 004 000 00000000 000000 0-0
ss  0002 004 000 00000000 000000 0-0
ss  0003 004 000 00000000 000000 0-0
`), 0o644)
	os.WriteFile(filepath.Join(dir, "attach"), nil, 0o644)
	c := Controller{Root: root}

	os.MkdirAll(filepath.Join(dir, "usb1/1-1/1-1:1.1"), 0o755) // port 0's old device lingers
	if n, err := c.Attach(7, usbip.Device{Speed: usbip.SpeedFull}); err != nil || n != 1 {
		t.Fatalf("attach must skip the unsettled port: %d %v", n, err)
	}
	os.MkdirAll(filepath.Join(dir, "usb1/1-2"), 0o755)
	if _, err := c.Attach(7, usbip.Device{Speed: usbip.SpeedFull}); err == nil {
		t.Fatal("attached while every free port still held its previous device")
	}
	os.MkdirAll(filepath.Join(dir, "usb2/2-1"), 0o755) // ss ports map to their own hub
	if n, err := c.Attach(7, usbip.Device{Speed: usbip.SpeedSuper}); err != nil || n != 3 {
		t.Fatalf("ss attach: %d %v", n, err)
	}
	os.RemoveAll(filepath.Join(dir, "usb1/1-1"))
	if n, err := c.Attach(7, usbip.Device{Speed: usbip.SpeedFull}); err != nil || n != 0 {
		t.Fatalf("settled port not reused: %d %v", n, err)
	}
}
