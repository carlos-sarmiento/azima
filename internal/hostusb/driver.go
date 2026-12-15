package hostusb

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// usbip-host status values (enum usbip_device_status for stub devices).
const (
	StatusAvailable = 1
	StatusUsed      = 2
	StatusError     = 3
)

func (s Sysfs) write(value string, parts ...string) error {
	p := s.path(parts...)
	if err := os.WriteFile(p, []byte(value), 0); err != nil {
		return fmt.Errorf("write %s: %w", p, err)
	}
	return nil
}

// Status returns the usbip-host status for busID, or 0 when the device is not
// bound to usbip-host.
func (s Sysfs) Status(busID string) int {
	v, err := strconv.Atoi(s.attr(busID, "usbip_status"))
	if err != nil {
		return 0
	}
	return v
}

// ErrBusIDTableFull reports that every usbip-host match_busid entry is taken.
// The kernel has 16 (MAX_BUSID) and frees an entry only through its rebind
// attribute, so entries also stay taken by devices that were unplugged while
// bound until usbip-host is reloaded.
var ErrBusIDTableFull = errors.New("usbip-host match_busid table is full (the kernel allows 16 exported bus IDs)")

// Bind moves busID from its current driver to usbip-host, as `usbip bind`
// does. Binding an already bound device is a no-op.
//
// The device must be present and not a hub: usbip-host never probes either,
// and a match_busid entry that was never probed can neither be freed nor
// safely passed to rebind, so it would hold one of the 16 slots for good.
func (s Sysfs) Bind(busID string) error {
	if s.driver(busID) == "usbip-host" {
		return nil
	}
	if s.attr(busID, "idVendor") == "" {
		return fmt.Errorf("device %s not present", busID)
	}
	if s.attr(busID, "bDeviceClass") == "09" {
		return fmt.Errorf("device %s is a hub; usbip-host does not export hubs", busID)
	}
	if err := s.write("add "+busID, "sys/bus/usb/drivers/usbip-host/match_busid"); err != nil {
		if errors.Is(err, syscall.ENOMEM) {
			return fmt.Errorf("bind %s: %w", busID, ErrBusIDTableFull)
		}
		return err
	}
	if d := s.driver(busID); d != "" {
		if err := s.write(busID, "sys/bus/usb/drivers", d, "unbind"); err != nil {
			return err
		}
	}
	return s.write(busID, "sys/bus/usb/drivers/usbip-host/bind")
}

// HandSocket gives the kernel the connected socket for an import.
func (s Sysfs) HandSocket(busID string, fd uintptr) error {
	return s.write(strconv.FormatUint(uint64(fd), 10), "sys/bus/usb/devices", busID, "usbip_sockfd")
}

// Disconnect drops an active USB/IP connection, waits for the stub to become
// available again, and returns the device to its normal host driver.
func (s Sysfs) Disconnect(busID string) error {
	var errs []error
	if s.Status(busID) == StatusUsed {
		errs = append(errs, s.write("-1", "sys/bus/usb/devices", busID, "usbip_sockfd"))
		for i := 0; i < 50 && s.Status(busID) == StatusUsed; i++ {
			time.Sleep(20 * time.Millisecond)
		}
	}
	errs = append(errs, s.Release(busID))
	return errors.Join(errs...)
}

// DropConnection ends an active connection but keeps the device bound to
// usbip-host so a replacement import can proceed immediately.
func (s Sysfs) DropConnection(busID string) error {
	if s.Status(busID) != StatusUsed {
		return nil
	}
	if err := s.write("-1", "sys/bus/usb/devices", busID, "usbip_sockfd"); err != nil {
		return err
	}
	for i := 0; i < 100 && s.Status(busID) == StatusUsed; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if s.Status(busID) == StatusUsed {
		return fmt.Errorf("device %s still in use after disconnect", busID)
	}
	return nil
}

// Release unbinds busID from usbip-host (if bound), frees its match_busid
// entry and hands the device back to its host driver, as `usbip unbind` does.
//
// Only the rebind attribute frees the entry. After unbind the entry is in
// state ADDED, and "del" leaves an ADDED entry in the table with its name
// set; rebind marks it OTHER, reprobes the device (usbip-host skips OTHER)
// and then deletes it. Writing "del" plus drivers_probe instead leaked one of
// the kernel's 16 entries on every release.
//
// rebind dereferences the usb_device the entry was last probed with, so it is
// written only while the device that was just unbound is still present. If
// rebind fails after marking the entry OTHER, "del" frees it.
func (s Sysfs) Release(busID string) error {
	if s.driver(busID) != "usbip-host" {
		return nil
	}
	if err := s.write(busID, "sys/bus/usb/drivers/usbip-host/unbind"); err != nil {
		return err
	}
	if s.attr(busID, "idVendor") != "" {
		err := s.write(busID, "sys/bus/usb/drivers/usbip-host/rebind")
		if err == nil {
			return nil
		}
		return errors.Join(err, s.write("del "+busID, "sys/bus/usb/drivers/usbip-host/match_busid"))
	}
	return s.write("del "+busID, "sys/bus/usb/drivers/usbip-host/match_busid")
}

// MatchBusIDs lists the bus IDs in usbip-host's match_busid table.
func (s Sysfs) MatchBusIDs() ([]string, error) {
	b, err := os.ReadFile(s.path("sys/bus/usb/drivers/usbip-host/match_busid"))
	if err != nil {
		return nil, err
	}
	return strings.Fields(string(b)), nil
}

// Free releases the match_busid entry of a present, non-hub device that is
// not connected. Only a device the entry was probed with can be passed to
// rebind, so an unbound device is bound first: the kernel records it in the
// existing entry, and Release then frees the entry.
func (s Sysfs) Free(busID string) error {
	if s.Status(busID) == StatusUsed {
		return fmt.Errorf("device %s is connected", busID)
	}
	if err := s.Bind(busID); err != nil {
		return err
	}
	return s.Release(busID)
}

// Stranded lists match_busid entries Azima cannot free: the device was
// unplugged while bound, or the path now holds a hub. The kernel keeps such
// an entry until the same device path is bound again or usbip-host reloads.
func (s Sysfs) Stranded(entries []string) []string {
	var out []string
	for _, busID := range entries {
		if s.attr(busID, "idVendor") == "" || s.attr(busID, "bDeviceClass") == "09" {
			out = append(out, busID)
		}
	}
	return out
}
