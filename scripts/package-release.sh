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
# Kata guest kernel with USB/IP; the kernel version follows the pinned Kata config.
kernel_version=$(ls kernel/kata-*-config-* | sed 's/.*config-\([0-9.]*\)-.*/\1/')
docker build --build-arg KERNEL_VERSION="$kernel_version" --output type=local,dest=dist/stage-kernel kernel
tar -czf "dist/azima-kata-kernel_${version}_amd64.tar.gz" -C dist/stage-kernel vmlinux-azima config-azima

cd dist
sha256sum "azima_${version}_linux_amd64.tar.gz" "azima_${version}_linux_arm64.tar.gz" \
    "azima-kata-kernel_${version}_amd64.tar.gz" > SHA256SUMS
