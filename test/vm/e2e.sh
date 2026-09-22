#!/bin/sh
# Build static binaries, boot the e2e VM, and fail unless it reports PASS.
set -e
cd "$(dirname "$0")"
mkdir -p out
CGO_ENABLED=0 go build -trimpath -o out/azima ../../cmd/azima
CGO_ENABLED=0 go build -trimpath -o out/vmtest ./vmtest
docker build -q -t azima-e2e-vm . >/dev/null
KVM=""; [ -e /dev/kvm ] && KVM="--device /dev/kvm"
docker run --rm $KVM azima-e2e-vm 2>&1 | tee out/e2e.log | grep -E '^(PASS|FAIL|FATAL|E2E RESULT|-----)' || true
grep -q '^E2E RESULT: PASS' out/e2e.log
