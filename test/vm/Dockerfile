# e2e harness: QEMU plus a Debian kernel with dummy_hcd, usbip, and gadget
# modules. Test inputs are copied in (the CI docker daemon is remote).
FROM debian:trixie
RUN apt-get update && apt-get install -y --no-install-recommends qemu-system-x86 linux-image-amd64 busybox-static kmod cpio xz-utils zstd && rm -rf /var/lib/apt/lists/*
COPY out/azima out/vmtest init.sh smoke-init.sh run.sh /work/
COPY out/kernel/ /work/kernel/
RUN mkdir -p /work/out && mv /work/azima /work/vmtest /work/out/
CMD ["sh", "/work/run.sh"]
