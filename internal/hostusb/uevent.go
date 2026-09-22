package hostusb

import (
	"bytes"
	"context"
	"syscall"
)

// WatchUSB calls changed whenever the kernel reports a USB add, remove, bind,
// or unbind event. It returns when ctx is done or the netlink socket fails.
func WatchUSB(ctx context.Context, changed func()) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.NETLINK_KOBJECT_UEVENT)
	if err != nil {
		return err
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: 1}); err != nil {
		syscall.Close(fd)
		return err
	}
	go func() {
		<-ctx.Done()
		syscall.Close(fd)
	}()
	buf := make([]byte, 64<<10)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if err == syscall.EINTR || err == syscall.ENOBUFS {
				changed() // events may have been lost; rescan
				continue
			}
			return err
		}
		if bytes.Contains(buf[:n], []byte("\x00SUBSYSTEM=usb\x00")) {
			changed()
		}
	}
}
