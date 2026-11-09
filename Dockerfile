# Azima host: lends this machine's external USB devices to agent workbenches.
#
# EXCEPTION to arbitrary-uid images: runs as root in a privileged container.
# It binds devices to usbip-host and hands sockets to the kernel through the
# host's sysfs (usbip_sockfd), which needs root and a writable /sys; SELinux
# confines non-privileged containers away from sysfs. The host loads the
# usbip-host module (containers cannot load modules). Kernel uevents reach the
# container on a bridge network, so hot-plug detection works unchanged.
FROM --platform=$BUILDPLATFORM golang:alpine AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
# The private Nebartva resource module comes only from the checksum-verified
# file proxy CI prepares, mounted as the named
# build context private-go-proxy; public modules still come from the Go proxy.
RUN --mount=type=bind,from=private-go-proxy,target=/private-go-proxy \
    GOFLAGS=-mod=readonly GONOPROXY=none GOPRIVATE= \
    GOPROXY=file:///private-go-proxy,https://proxy.golang.org go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY VERSION ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=$(cat VERSION)" -o /out/azima ./cmd/azima

# No RUN in the target stage, so multi-arch builds need no emulation.
FROM alpine:latest
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build --chmod=0755 /out/azima /usr/local/bin/azima
EXPOSE 8740 8741
VOLUME /var/lib/azima
# Configuration: AZIMA_CONFIG_URL and AZIMA_CONFIG_TOKEN_FILE (Kalip), or
# AZIMA_CONFIG for a mounted file.
ENTRYPOINT ["/usr/local/bin/azima", "host"]
