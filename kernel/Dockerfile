# Builds the Kata guest kernel with Azima's USB/IP fragment. Export with
#   scripts/build-kernel.sh kernel <dir>   (the shipped kernel)
#   scripts/build-kernel.sh e2e <dir>      (plus the e2e VM's test options)
FROM debian:trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential bc bison flex libelf-dev libssl-dev xz-utils curl ca-certificates cpio python3 patch && rm -rf /var/lib/apt/lists/*
ARG KERNEL_VERSION
RUN test -n "$KERNEL_VERSION" && mkdir -p /src/linux && curl -fsSL "https://cdn.kernel.org/pub/linux/kernel/v${KERNEL_VERSION%%.*}.x/linux-${KERNEL_VERSION}.tar.xz" | tar -xJ -C /src/linux --strip-components=1
# Fixes Azima carries on top of the kernel; a patch that no longer applies
# fails the build (and the Kata follow-up) until it is updated.
COPY patches/ /work/patches/
RUN cd /src/linux && for p in /work/patches/*.patch; do echo "applying $p"; patch -p1 --forward --fuzz=0 < "$p"; done
COPY build.sh usbip.conf kata-*-config-* /work/
RUN sh /work/build.sh /out /work/usbip.conf

# Rebuilds the same tree incrementally, so only the added drivers compile.
FROM build AS build-e2e
COPY e2e.conf /work/
RUN sh /work/build.sh /out /work/usbip.conf /work/e2e.conf

FROM scratch AS e2e
COPY --from=build-e2e /out/ /

FROM scratch AS kernel
COPY --from=build /out/ /
