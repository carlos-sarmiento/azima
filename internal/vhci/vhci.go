// Package vhci drives the USB/IP virtual host controller (vhci_hcd) inside a
// workbench.
package vhci

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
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
	free := false
	for _, p := range ports {
		if p.Hub != hub || p.Status != PortFree {
			continue
		}
		free = true
		if c.residual(p, ports) {
			continue
		}
		value := fmt.Sprintf("%d %d %d %d", p.Number, fd, dev.DevID(), dev.Speed)
		if err := os.WriteFile(filepath.Join(c.dir(), "attach"), []byte(value), 0); err != nil {
			return 0, fmt.Errorf("vhci attach: %w", err)
		}
		return p.Number, nil
	}
	if free {
		return 0, fmt.Errorf("every free %s vhci port still holds its previous device", hub)
	}
	return 0, fmt.Errorf("no free %s vhci port", hub)
}

// residual reports whether the USB core still holds the device last attached
// to p: after a disconnect its drivers may still be cancelling URBs (a serial
// tool had the tty busy). vhci routes those cancellations by port, so a new
// device on the same port receives them; its host never saw those URBs, the
// old teardown waits forever, and the hub never enumerates the new device.
func (c Controller) residual(p Port, ports []Port) bool {
	index := 0 // p's position among its hub's ports
	for _, q := range ports {
		if q.Hub == p.Hub && q.Number < p.Number {
			index++
		}
	}
	roots, _ := filepath.Glob(filepath.Join(c.dir(), "usb*"))
	for _, root := range roots {
		speed, err1 := os.ReadFile(filepath.Join(root, "speed"))
		bus, err2 := os.ReadFile(filepath.Join(root, "busnum"))
		if err1 != nil || err2 != nil {
			continue
		}
		hub := "hs"
		if mbps, _ := strconv.Atoi(strings.TrimSpace(string(speed))); mbps >= 5000 {
			hub = "ss"
		}
		if hub != p.Hub {
			continue
		}
		child := fmt.Sprintf("%s-%d", strings.TrimSpace(string(bus)), index+1)
		if _, err := os.Stat(filepath.Join(root, child)); err == nil {
			return true
		}
	}
	return false
}

func (c Controller) Detach(port int) error {
	return os.WriteFile(filepath.Join(c.dir(), "detach"), []byte(strconv.Itoa(port)), 0)
}

// Nodes lists the device nodes, relative to /dev, the kernel created for a
// device attached on the vhci bus as localBusID: its raw USB node
// ("bus/usb/001/002") and every node below it, such as ttyACM0, hidraw0,
// usbtmc0, sda, and sda1. Nodes appear as drivers bind, so callers poll.
func (c Controller) Nodes(localBusID string) []string {
	if !usbip.ValidBusID(localBusID) {
		return nil
	}
	root, err := filepath.EvalSymlinks(filepath.Join(c.Root, "sys/bus/usb/devices", localBusID))
	if err != nil {
		return nil
	}
	var out []string
	// WalkDir does not follow symlinks, so subsystem, driver, and port links
	// never lead it out of the device's own subtree.
	filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.Name() != "uevent" || d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		for _, line := range strings.Split(string(b), "\n") {
			if name, ok := strings.CutPrefix(line, "DEVNAME="); ok && name != "" && !strings.Contains(name, "..") {
				out = append(out, name)
			}
		}
		return nil
	})
	sort.Strings(out)
	return out
}

var scsiHost = regexp.MustCompile(`^host[0-9]+$`)

// SCSIHosts lists the SCSI hosts ("host1") a device attached as localBusID
// registered, such as a usb-storage drive's.
func (c Controller) SCSIHosts(localBusID string) []string {
	if !usbip.ValidBusID(localBusID) {
		return nil
	}
	root, err := filepath.EvalSymlinks(filepath.Join(c.Root, "sys/bus/usb/devices", localBusID))
	if err != nil {
		return nil
	}
	var out []string
	filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err == nil && d.IsDir() && scsiHost.MatchString(d.Name()) {
			out = append(out, d.Name())
			return filepath.SkipDir
		}
		return nil
	})
	return out
}

// ScanSCSIHost asks the kernel to scan host for devices. Kata boots its
// guests with scsi_mod.scan=none (it hot-plugs its own virtio-scsi disks), so
// a borrowed USB drive's host is never scanned on its own.
func (c Controller) ScanSCSIHost(host string) error {
	if !scsiHost.MatchString(host) {
		return fmt.Errorf("invalid SCSI host %q", host)
	}
	return os.WriteFile(filepath.Join(c.Root, "sys/class/scsi_host", host, "scan"), []byte("- - -"), 0)
}
