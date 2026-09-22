#!/bin/sh
# Merge Kata's shipped guest config with usbip.conf, verify every requested
# option survived dependency resolution, then build vmlinux.
set -e
cd /src/linux
cp /work/kata-*-config-* .config
scripts/kconfig/merge_config.sh -m .config /work/usbip.conf
make olddefconfig
missing=0
grep '^CONFIG_' /work/usbip.conf | while IFS= read -r want; do
  grep -qx "$want" .config || { echo "MISSING after olddefconfig: $want"; exit 1; }
done
make -j"$(nproc)" vmlinux
mkdir -p /out
cp vmlinux /out/vmlinux-azima
cp .config /out/config-azima
