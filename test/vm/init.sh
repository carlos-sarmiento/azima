#!/bin/busybox sh
# PID 1 inside the e2e VM: load USB modules, create an ACM gadget, run vmtest.
/bin/busybox --install -s /bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
mkdir -p /tmp /run /etc; ip link set lo up
echo "127.0.0.1 localhost azima.test azima-usbip.test nebartva.test" > /etc/hosts
printf 'root:x:0:\ndialout:x:20:\n' > /etc/group
# Like a Kata workbench: the VM's devtmpfs mounted apart from /dev.
mkdir -p /run/vmdev && mount -t devtmpfs devtmpfs /run/vmdev
# scan=none as Kata guests boot (built-in kernels take it from the command line).
for m in $(cat /modules.order); do
  opt=""; [ "$m" = scsi_mod.ko ] && opt="scan=none"
  insmod /mods/$m $opt 2>&1 | grep -v 'File exists'
done
mount -t configfs none /sys/kernel/config
G=/sys/kernel/config/usb_gadget/g1; mkdir $G; cd $G
echo 0x1d6b > idVendor; echo 0x0104 > idProduct
mkdir strings/0x409; echo AZIMAE2E > strings/0x409/serialnumber
echo Azima > strings/0x409/manufacturer; echo "e2e gadget" > strings/0x409/product
mkdir configs/c.1 functions/acm.usb0; ln -s functions/acm.usb0 configs/c.1/
# A mass-storage function too, so the workbench also gets a disk.
dd if=/dev/zero of=/tmp/msc.img bs=1M count=8 2>/dev/null
mkdir functions/mass_storage.usb0; echo /tmp/msc.img > functions/mass_storage.usb0/lun.0/file
ln -s functions/mass_storage.usb0 configs/c.1/
echo dummy_udc.0 > UDC; cd /
sleep 1
/vmtest
poweroff -f
