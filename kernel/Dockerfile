# Builds the Kata guest kernel with Azima's USB/IP fragment. Export with
#   docker build --output type=local,dest=<dir> kernel/
FROM debian:trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential bc bison flex libelf-dev libssl-dev xz-utils curl ca-certificates cpio python3 && rm -rf /var/lib/apt/lists/*
ARG KERNEL_VERSION=6.18.35
RUN mkdir -p /src/linux && curl -fsSL "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-${KERNEL_VERSION}.tar.xz" | tar -xJ -C /src/linux --strip-components=1
COPY build.sh usbip.conf kata-*-config-* /work/
RUN sh /work/build.sh

FROM scratch
COPY --from=build /out/ /
