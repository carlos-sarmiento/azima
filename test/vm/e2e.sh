#!/bin/sh
# Build static binaries, boot the e2e VM, and fail unless it reports PASS.
#   E2E_KERNEL=<vmlinux>  boot this Kata guest kernel instead of Debian's
#   E2E_MODE=smoke        only check that the kernel boots with its USB drivers
set -e
[ -n "$E2E_KERNEL" ] && E2E_KERNEL=$(realpath "$E2E_KERNEL")
cd "$(dirname "$0")"
mkdir -p out
CGO_ENABLED=0 go build -trimpath -o out/azima ../../cmd/azima
CGO_ENABLED=0 go build -trimpath -o out/vmtest ./vmtest
rm -rf out/kernel; mkdir -p out/kernel
[ -n "$E2E_KERNEL" ] && cp "$E2E_KERNEL" out/kernel/vmlinux-azima
docker build -q -t azima-e2e-vm . >/dev/null
KVM=""; [ -e /dev/kvm ] && KVM="--device /dev/kvm"
docker run --rm $KVM -e E2E_MODE="${E2E_MODE:-e2e}" azima-e2e-vm 2>&1 | tee out/e2e.log | grep -E '^(PASS|FAIL|FATAL|INFO|E2E RESULT|-----)' || true
grep -q '^E2E RESULT: PASS' out/e2e.log
