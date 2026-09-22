package hostusb

import (
	"errors"
	"fmt"
	"os"
	"strconv"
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

// Bind moves busID from its current driver to usbip-host, as `usbip bind`
// does. Binding an already bound device is a no-op.
func (s Sysfs) Bind(busID string) error {
	if s.driver(busID) == "usbip-host" {
		return nil
	}
	if err := s.write("add "+busID, "sys/bus/usb/drivers/usbip-host/match_busid"); err != nil {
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

// Release unbinds busID from usbip-host (if bound) and reprobes it so the
// host driver takes it back, as `usbip unbind` does.
func (s Sysfs) Release(busID string) error {
	if s.driver(busID) != "usbip-host" {
		return nil
	}
	errs := []error{
		s.write(busID, "sys/bus/usb/drivers/usbip-host/unbind"),
		s.write("del "+busID, "sys/bus/usb/drivers/usbip-host/match_busid"),
	}
	if _, err := os.Stat(s.path("sys/bus/usb/devices", busID)); err == nil {
		errs = append(errs, s.write(busID, "sys/bus/usb/drivers_probe"))
	}
	return errors.Join(errs...)
}
