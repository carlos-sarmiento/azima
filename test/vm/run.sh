#!/bin/sh
# Runs inside the harness container: build an initramfs and boot the VM, on
# Debian's kernel with modules or on a Kata guest kernel in /work/kernel.
set -e
R=/tmp/root; rm -rf $R; mkdir -p $R/bin $R/mods $R/proc $R/sys $R/dev
cp /usr/bin/busybox $R/bin/busybox
cp /work/out/azima $R/azima; cp /work/out/vmtest $R/vmtest
INIT=/work/init.sh; [ "$E2E_MODE" = smoke ] && INIT=/work/smoke-init.sh
cp $INIT $R/init; chmod +x $R/init
: > $R/modules.order
# scsi_mod.scan=none as in Kata guests, so the guest must scan borrowed drives.
APPEND=""
if [ -f /work/kernel/vmlinux-azima ]; then
  KERNEL=/work/kernel/vmlinux-azima  # Built-in drivers, no modules.
  APPEND="azima_kernel=1"            # vmtest holds Azima's kernel to its patches
else
  KVER=$(ls /lib/modules | head -1)
  KERNEL=/boot/vmlinuz-$KVER
  for line in $(modprobe -a -S $KVER --show-depends configfs dummy_hcd libcomposite usb_f_acm usb_f_mass_storage usbip-host vhci-hcd cdc_acm usb-storage sd_mod | awk '/^insmod/{print $2}'); do
    n=$(basename $line .xz); n=${n%.zst}
    if [ ! -f $R/mods/$n ]; then
      case $line in *.xz) xz -dc $line > $R/mods/$n;; *.zst) zstd -dc $line > $R/mods/$n;; *) cp $line $R/mods/$n;; esac
      echo $n >> $R/modules.order
    fi
  done
fi
(cd $R && find . | cpio -o -H newc --quiet | gzip) > /tmp/initrd.gz
ACCEL="-enable-kvm -cpu host"; [ -w /dev/kvm ] || ACCEL="-accel tcg"
timeout 600 qemu-system-x86_64 $ACCEL -M q35 -m 1024 -smp 2 -nographic -no-reboot \
  -kernel $KERNEL -initrd /tmp/initrd.gz -append "console=ttyS0 quiet loglevel=1 panic=-1 rdinit=/init scsi_mod.scan=none $APPEND"
