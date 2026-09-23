#!/bin/sh
# Usage: build.sh <out-dir> <fragment>...
# Merge Kata's shipped guest config with the fragments, verify every requested
# option survived dependency resolution, then build vmlinux.
set -e
out=$1; shift
cd /src/linux
cp /work/kata-*-config-* .config
scripts/kconfig/merge_config.sh -m .config "$@"
make olddefconfig
for want in $(grep -h '^CONFIG_' "$@"); do
  grep -qx "$want" .config || { echo "MISSING after olddefconfig: $want"; exit 1; }
done
make -j"$(nproc)" vmlinux
mkdir -p "$out"
cp vmlinux "$out/vmlinux-azima"
cp .config "$out/config-azima"
