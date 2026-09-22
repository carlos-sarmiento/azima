package usbip

import (
	"bytes"
	"errors"
	"testing"
)

func TestImportRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteImportRequest(&buf, "3-1.4"); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 40 {
		t.Fatalf("request is %d bytes", buf.Len())
	}
	busID, err := ReadImportRequest(&buf)
	if err != nil || busID != "3-1.4" {
		t.Fatalf("got %q, %v", busID, err)
	}

	d := Device{Path: "/sys/devices/x/3-1.4", BusID: "3-1.4", BusNum: 3, DevNum: 7, Speed: SpeedHigh,
		IDVendor: 0x303a, IDProduct: 0x1001, BCDDevice: 0x0100, DeviceClass: 0xef, DeviceSubClass: 2,
		DeviceProtocol: 1, ConfigurationValue: 1, NumConfigurations: 1, NumInterfaces: 2}
	if err := WriteImportReply(&buf, &d); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 8+DeviceSize {
		t.Fatalf("reply is %d bytes", buf.Len())
	}
	got, err := ReadImportReply(&buf)
	if err != nil || got != d {
		t.Fatalf("got %+v, %v", got, err)
	}
	if d.DevID() != 3<<16|7 {
		t.Fatal("devid")
	}
}

func TestRefusedReply(t *testing.T) {
	var buf bytes.Buffer
	_ = WriteImportReply(&buf, nil)
	if _, err := ReadImportReply(&buf); !errors.Is(err, ErrImportRefused) {
		t.Fatalf("got %v", err)
	}
}

func TestBusIDValidation(t *testing.T) {
	for _, ok := range []string{"1-1", "3-1.4.2", "12-10"} {
		if !ValidBusID(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "usb1", "1-", "-1", "1-1-1", "1-1/../x", "1 -1", "1-1\x00"} {
		if ValidBusID(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	var buf bytes.Buffer
	buf.Write(header(OpReqImport, 0))
	buf.Write(fixed("../../etc", BusIDSize))
	if _, err := ReadImportRequest(&buf); err == nil {
		t.Fatal("path traversal bus ID accepted")
	}
}
