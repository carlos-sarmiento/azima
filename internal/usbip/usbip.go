// Package usbip encodes the USB/IP user-space handshake (op_common plus the
// import request and reply). After a successful import both kernels speak
// URB traffic on the socket directly; this package never sees it.
package usbip

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	Version     = 0x0111
	OpReqImport = 0x8003
	OpRepImport = 0x0003

	StatusOK    = 0
	StatusError = 1

	BusIDSize    = 32
	PathSize     = 256
	DeviceSize   = 312
	headerSize   = 8
	importReqLen = headerSize + BusIDSize
)

// Kernel speed values (enum usb_device_speed).
const (
	SpeedLow   = 1
	SpeedFull  = 2
	SpeedHigh  = 3
	SpeedSuper = 5
)

// Device is struct usbip_usb_device.
type Device struct {
	Path                string
	BusID               string
	BusNum, DevNum      uint32
	Speed               uint32
	IDVendor, IDProduct uint16
	BCDDevice           uint16
	DeviceClass         uint8
	DeviceSubClass      uint8
	DeviceProtocol      uint8
	ConfigurationValue  uint8
	NumConfigurations   uint8
	NumInterfaces       uint8
}

// DevID is the value vhci_hcd expects in its attach file.
func (d Device) DevID() uint32 { return d.BusNum<<16 | d.DevNum }

func fixed(s string, n int) []byte {
	b := make([]byte, n)
	copy(b, s)
	return b
}

func cstring(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func (d Device) MarshalBinary() []byte {
	var buf bytes.Buffer
	buf.Write(fixed(d.Path, PathSize))
	buf.Write(fixed(d.BusID, BusIDSize))
	_ = binary.Write(&buf, binary.BigEndian, []uint32{d.BusNum, d.DevNum, d.Speed})
	_ = binary.Write(&buf, binary.BigEndian, []uint16{d.IDVendor, d.IDProduct, d.BCDDevice})
	buf.Write([]byte{d.DeviceClass, d.DeviceSubClass, d.DeviceProtocol, d.ConfigurationValue, d.NumConfigurations, d.NumInterfaces})
	return buf.Bytes()
}

func UnmarshalDevice(b []byte) (Device, error) {
	if len(b) != DeviceSize {
		return Device{}, fmt.Errorf("usbip: device record is %d bytes", len(b))
	}
	be := binary.BigEndian
	o := PathSize + BusIDSize
	return Device{
		Path:   cstring(b[:PathSize]),
		BusID:  cstring(b[PathSize:o]),
		BusNum: be.Uint32(b[o:]), DevNum: be.Uint32(b[o+4:]), Speed: be.Uint32(b[o+8:]),
		IDVendor: be.Uint16(b[o+12:]), IDProduct: be.Uint16(b[o+14:]), BCDDevice: be.Uint16(b[o+16:]),
		DeviceClass: b[o+18], DeviceSubClass: b[o+19], DeviceProtocol: b[o+20],
		ConfigurationValue: b[o+21], NumConfigurations: b[o+22], NumInterfaces: b[o+23],
	}, nil
}

func header(code uint16, status uint32) []byte {
	h := make([]byte, headerSize)
	binary.BigEndian.PutUint16(h, Version)
	binary.BigEndian.PutUint16(h[2:], code)
	binary.BigEndian.PutUint32(h[4:], status)
	return h
}

// ValidBusID accepts kernel bus IDs such as "1-1" or "3-1.4.2".
func ValidBusID(s string) bool {
	if s == "" || len(s) >= BusIDSize {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	return strings.Count(s, "-") == 1 && !strings.HasPrefix(s, "-") && !strings.HasSuffix(s, "-")
}

func WriteImportRequest(w io.Writer, busID string) error {
	if !ValidBusID(busID) {
		return errors.New("usbip: invalid bus ID")
	}
	_, err := w.Write(append(header(OpReqImport, 0), fixed(busID, BusIDSize)...))
	return err
}

func ReadImportRequest(r io.Reader) (string, error) {
	b := make([]byte, importReqLen)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	if binary.BigEndian.Uint16(b) != Version || binary.BigEndian.Uint16(b[2:]) != OpReqImport {
		return "", errors.New("usbip: not an import request")
	}
	busID := cstring(b[headerSize:])
	if !ValidBusID(busID) {
		return "", errors.New("usbip: invalid bus ID")
	}
	return busID, nil
}

// WriteImportReply sends a success reply with the device record, or a bare
// error header when d is nil (as usbipd does).
func WriteImportReply(w io.Writer, d *Device) error {
	if d == nil {
		_, err := w.Write(header(OpRepImport, StatusError))
		return err
	}
	_, err := w.Write(append(header(OpRepImport, StatusOK), d.MarshalBinary()...))
	return err
}

var ErrImportRefused = errors.New("usbip: import refused by server")

func ReadImportReply(r io.Reader) (Device, error) {
	h := make([]byte, headerSize)
	if _, err := io.ReadFull(r, h); err != nil {
		return Device{}, err
	}
	if binary.BigEndian.Uint16(h) != Version || binary.BigEndian.Uint16(h[2:]) != OpRepImport {
		return Device{}, errors.New("usbip: not an import reply")
	}
	if binary.BigEndian.Uint32(h[4:]) != StatusOK {
		return Device{}, ErrImportRefused
	}
	b := make([]byte, DeviceSize)
	if _, err := io.ReadFull(r, b); err != nil {
		return Device{}, err
	}
	return UnmarshalDevice(b)
}
