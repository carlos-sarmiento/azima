#!/bin/busybox sh
# PID 1 for the shipped-kernel smoke boot: the exact Kata guest kernel must
# boot and register the USB/IP client and the serial drivers in usbip.conf.
/bin/busybox --install -s /bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
echo; fail=0  # The console line before this has no newline.
check() { if [ -e "$2" ]; then echo "PASS  $1"; else echo "FAIL  $1 ($2 missing)"; fail=1; fi; }
check "vhci_hcd controller" /sys/devices/platform/vhci_hcd.0/attach
for d in cdc_acm cp210x ch341 ftdi_sio pl2303 option; do
  check "$d driver" /sys/bus/usb/drivers/$d
done
echo "-----"
if [ $fail = 0 ]; then echo "E2E RESULT: PASS"; else echo "E2E RESULT: FAIL"; fi
poweroff -f
