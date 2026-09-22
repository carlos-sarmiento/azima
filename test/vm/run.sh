#!/bin/sh
# Runs inside the harness container: build an initramfs and boot the VM.
set -e
KVER=$(ls /lib/modules | head -1)
R=/tmp/root; rm -rf $R; mkdir -p $R/bin $R/mods $R/proc $R/sys $R/dev
cp /usr/bin/busybox $R/bin/busybox
cp /work/out/azima $R/azima; cp /work/out/vmtest $R/vmtest; cp /work/init.sh $R/init; chmod +x $R/init
: > $R/modules.order
for line in $(modprobe -a -S $KVER --show-depends configfs dummy_hcd libcomposite usb_f_acm usbip-host vhci-hcd cdc_acm | awk '/^insmod/{print $2}'); do
  n=$(basename $line .xz); n=${n%.zst}
  if [ ! -f $R/mods/$n ]; then
    case $line in *.xz) xz -dc $line > $R/mods/$n;; *.zst) zstd -dc $line > $R/mods/$n;; *) cp $line $R/mods/$n;; esac
    echo $n >> $R/modules.order
  fi
done
(cd $R && find . | cpio -o -H newc --quiet | gzip) > /tmp/initrd.gz
ACCEL="-enable-kvm -cpu host"; [ -w /dev/kvm ] || ACCEL="-accel tcg"
timeout 600 qemu-system-x86_64 $ACCEL -m 1024 -smp 2 -nographic -no-reboot \
  -kernel /boot/vmlinuz-$KVER -initrd /tmp/initrd.gz -append "console=ttyS0 quiet loglevel=1 panic=-1 rdinit=/init"
