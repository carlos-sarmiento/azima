#!/usr/bin/env bash
# Usage: build-kernel.sh kernel|e2e <dest-dir>
# Builds the Kata guest kernel for the pinned Kata config into <dest-dir>.
set -euo pipefail
cd "$(dirname "$0")/.."
target=${1:?usage: build-kernel.sh kernel|e2e <dest-dir>}
dest=${2:?usage: build-kernel.sh kernel|e2e <dest-dir>}
docker build --target "$target" \
    --build-arg KERNEL_VERSION="$(python3 scripts/kata_kernel.py kernel-version)" \
    --output "type=local,dest=$dest" kernel
