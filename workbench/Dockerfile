# Azima workbench: an agent's sandboxed machine for borrowed USB devices.
#
# EXCEPTION to arbitrary-uid images: this image runs as root. It is a whole
# sandbox machine, not an application — sshd needs root for privilege
# separation, and the entrypoint mounts a private sysfs and the VM's devtmpfs
# and writes vhci_hcd attach files. It only runs under the kata-azima runtime,
# where root is confined to the Kata VM. The agent logs in as the unprivileged
# `agent` user (passwordless sudo inside the VM, by design).

FROM ghcr.io/carlos-sarmiento/kalip-init:latest AS kalip

FROM golang:alpine AS build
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
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(cat VERSION)" -o /out/azima ./cmd/azima

FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server sudo ca-certificates curl git less nano vim-tiny procps \
        iproute2 iputils-ping unzip xz-utils bzip2 build-essential \
        python3 python3-venv python3-pip pipx picocom usbutils \
    && rm -rf /var/lib/apt/lists/*
# Shared tools live outside the agent's home so image updates refresh them.
RUN PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install esptool \
    && PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install platformio \
    && curl -fsSL https://raw.githubusercontent.com/arduino/arduino-cli/master/install.sh | BINDIR=/usr/local/bin sh
# Go (latest release) and Rust (rustup, stable). Toolchains are shared under
# /opt and writable by any user inside the VM so the agent can add Rust
# targets or components (for example for embedded boards); per-user caches,
# `cargo install`, and `go install` land in the persistent home.
ENV RUSTUP_HOME=/opt/rustup \
    PATH=/usr/local/go/bin:/opt/cargo/bin:$PATH
RUN version=$(curl -fsSL 'https://go.dev/VERSION?m=text' | head -1) \
    && curl -fsSL "https://go.dev/dl/${version}.linux-$(dpkg --print-architecture).tar.gz" | tar -xz -C /usr/local \
    && curl -fsSL https://sh.rustup.rs | CARGO_HOME=/opt/cargo sh -s -- -y --no-modify-path --profile default --default-toolchain stable \
    && chmod -R a+rwX /opt/rustup /opt/cargo \
    && printf '%s\n' 'export RUSTUP_HOME=/opt/rustup' 'export PATH=/usr/local/go/bin:/opt/cargo/bin:$HOME/.cargo/bin:$HOME/go/bin:$PATH' > /etc/profile.d/toolchains.sh
RUN useradd --create-home --uid 1000 --user-group --groups dialout,sudo --shell /bin/bash agent \
    && echo 'agent ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/agent \
    && chmod u=r,g=r,o= /etc/sudoers.d/agent \
    && mkdir -p /run/sshd /etc/ssh/sshd_config.d
COPY workbench/sshd.conf /etc/ssh/sshd_config.d/10-workbench.conf
COPY workbench/entrypoint.sh /usr/local/sbin/workbench-entrypoint
COPY --from=kalip /usr/local/bin/kalip-init /usr/local/bin/kalip-init
COPY --from=build /out/azima /usr/local/bin/azima
RUN chmod a+rx /usr/local/sbin/workbench-entrypoint /usr/local/bin/azima /usr/local/bin/kalip-init \
    && chmod -R a+rX /opt/pipx
EXPOSE 22
ENTRYPOINT ["/usr/local/sbin/workbench-entrypoint"]
