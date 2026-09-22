// Package vhci drives the USB/IP virtual host controller (vhci_hcd) inside a
// workbench.
package vhci

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/carlos-sarmiento/azima/internal/usbip"
)

// Port status values (enum usbip_device_status for vhci devices).
const (
	PortFree       = 4 // VDEV_ST_NULL
	PortNotAssign  = 5
	PortUsed       = 6
	PortErrorState = 7
)

type Port struct {
	Hub    string // "hs" or "ss"
	Number int
	Status int
	DevID  uint32
	// LocalBusID is the attached device's bus ID on the vhci bus ("2-1").
	LocalBusID string
}

type Controller struct {
	// Root is "/" in production; tests use a fixture tree.
	Root string
}

func (c Controller) dir() string {
	return filepath.Join(c.Root, "sys/devices/platform/vhci_hcd.0")
}

// Ports parses vhci_hcd.0/status:
//
//	hub port sta spd dev      sockfd local_busid
//	hs  0000 004 000 00000000 000000 0-0
func (c Controller) Ports() ([]Port, error) {
	b, err := os.ReadFile(filepath.Join(c.dir(), "status"))
	if err != nil {
		return nil, err
	}
	var ports []Port
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		n, err1 := strconv.Atoi(f[1])
		st, err2 := strconv.Atoi(f[2])
		dev, err3 := strconv.ParseUint(f[4], 16, 32)
		if err := errors.Join(err1, err2, err3); err != nil {
			return nil, fmt.Errorf("vhci status line %q: %w", line, err)
		}
		p := Port{Hub: f[0], Number: n, Status: st, DevID: uint32(dev)}
		if len(f) >= 7 && f[6] != "0-0" {
			p.LocalBusID = f[6]
		}
		ports = append(ports, p)
	}
	return ports, nil
}

// Port returns the current state of one port.
func (c Controller) Port(number int) (Port, error) {
	ports, err := c.Ports()
	if err != nil {
		return Port{}, err
	}
	for _, p := range ports {
		if p.Number == number {
			return p, nil
		}
	}
	return Port{}, fmt.Errorf("vhci port %d not found", number)
}

// Attach plugs an imported device into a free port of the right hub and
// returns the port number. fd must be the kernel side of the connection.
func (c Controller) Attach(fd uintptr, dev usbip.Device) (int, error) {
	hub := "hs"
	if dev.Speed >= usbip.SpeedSuper {
		hub = "ss"
	}
	ports, err := c.Ports()
	if err != nil {
		return 0, err
	}
	for _, p := range ports {
		if p.Hub != hub || p.Status != PortFree {
			continue
		}
		value := fmt.Sprintf("%d %d %d %d", p.Number, fd, dev.DevID(), dev.Speed)
		if err := os.WriteFile(filepath.Join(c.dir(), "attach"), []byte(value), 0); err != nil {
			return 0, fmt.Errorf("vhci attach: %w", err)
		}
		return p.Number, nil
	}
	return 0, fmt.Errorf("no free %s vhci port", hub)
}

func (c Controller) Detach(port int) error {
	return os.WriteFile(filepath.Join(c.dir(), "detach"), []byte(strconv.Itoa(port)), 0)
}

// TTYs lists tty device names ("ttyACM0", "ttyUSB0") created for a device
// attached on the vhci bus as localBusID (the status file's local_busid).
func (c Controller) TTYs(localBusID string) []string {
	if !usbip.ValidBusID(localBusID) {
		return nil
	}
	var out []string
	matches, _ := filepath.Glob(filepath.Join(c.Root, "sys/bus/usb/devices", localBusID+":*", "tty*"))
	for _, m := range matches {
		if filepath.Base(m) == "tty" { // cdc-acm: <intf>/tty/ttyACM0
			inner, _ := filepath.Glob(filepath.Join(m, "tty*"))
			for _, i := range inner {
				out = append(out, filepath.Base(i))
			}
			continue
		}
		out = append(out, filepath.Base(m)) // usb-serial: <intf>/ttyUSB0
	}
	return out
}
