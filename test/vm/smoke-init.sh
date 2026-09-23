#!/bin/busybox sh
# PID 1 for the shipped-kernel smoke boot: the exact Kata guest kernel must
# boot and register the USB/IP client and the serial drivers in usbip.conf.
/bin/busybox --install -s /bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
echo; fail=0  # The console line before this has no newline.
check() { if [ -e "$2" ]; then echo "PASS  $1"; else echo "FAIL  $1 ($2 missing)"; fail=1; fi; }
check "vhci_hcd controller" /sys/devices/platform/vhci_hcd.0/attach
# The drivers kernel/usbip.conf builds in, by the name they register.
for d in cdc_acm cp210x ch341 ftdi_sio pl2303 option xr_serial ti_usb_3410_5052 qcserial \
    usb-storage uas usbhid cdc_ether cdc_ncm cdc_mbim rndis_host qmi_wwan cdc_wdm r8152 ax88179_178a \
    usbtmc gs_usb peak_usb; do
  check "$d driver" /sys/bus/usb/drivers/$d
done
for fs in vfat exfat; do
  if grep -qw $fs /proc/filesystems; then echo "PASS  $fs filesystem"; else echo "FAIL  $fs filesystem"; fail=1; fi
done
echo "-----"
if [ $fail = 0 ]; then echo "E2E RESULT: PASS"; else echo "E2E RESULT: FAIL"; fi
poweroff -f
