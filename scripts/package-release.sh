#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

version=$(tr -d '[:space:]' < VERSION)
mkdir -p dist
for arch in amd64 arm64; do
    stage="dist/stage-linux-${arch}"
    mkdir -p "$stage"
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath \
        -ldflags "-s -w -X main.version=${version}" \
        -o "$stage/azima" ./cmd/azima
    cp README.md VERSION "$stage/"
    cp -R deploy "$stage/"
    tar -czf "dist/azima_${version}_linux_${arch}.tar.gz" -C "$stage" azima README.md VERSION deploy
done
# Kata guest kernel with USB/IP, built from the pinned Kata config. kata-version
# names the Kata release it belongs to, so deployments install them together.
scripts/build-kernel.sh kernel dist/stage-kernel
python3 scripts/kata_kernel.py kata-version > dist/stage-kernel/kata-version
tar -czf "dist/azima-kata-kernel_${version}_amd64.tar.gz" -C dist/stage-kernel vmlinux-azima config-azima kata-version

cd dist
sha256sum "azima_${version}_linux_amd64.tar.gz" "azima_${version}_linux_arm64.tar.gz" \
    "azima-kata-kernel_${version}_amd64.tar.gz" > SHA256SUMS
