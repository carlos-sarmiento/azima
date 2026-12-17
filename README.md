# Azima

Azima (Swahili *-azima*: to lend or borrow an object that must be returned)
lends the USB ports of a small USB host, and every device plugged into them,
to agents' Kata workbenches over USB/IP. Every use is authorized by a
Nebartva grant for a named port, and the USB host is the single enforcement
point.

Grants are per port because a port is what Azima can actually control: a
board changes its USB identity when it enters a bootloader, and a hub puts
several devices behind one port. A seven-port hub, for example, uses
`port-1` through `port-7`, with each name covering both USB 2 and USB 3 paths
of one socket. The Raspberry Pi's own ports are excluded. Use `list_ports`
for the configured names and connected devices.

One static binary has two modes:

- `azima host` runs in a privileged container on the USB host
  (`ghcr.io/carlos-sarmiento/azima`, published by CI for amd64 and arm64). It
  lists its ports and what is plugged into them, serves the MCP tools, tracks
  port claims, checks grants, and hands authenticated USB/IP connections to
  the kernel. The host only
  loads the `usbip-host` module; kernel uevents reach the container on a
  bridge network, so hot-plug detection works unchanged.
- `azima guest` runs inside each workbench. It follows the host's view of
  that workbench's claimed ports and keeps every device on them attached
  through `vhci_hcd`. It links each device node (ttys, hidraw, usbtmc,
  disks) and `/dev/bus/usb` into the workbench's `/dev` and gives the agent's
  group access to them, so serial, HID, storage, and libusb tools work as
  with a locally plugged device.

## How a device reaches a workbench

```text
workbench kernel ⇄ socketpair ⇄ azima guest ══TLS══ TLS proxy (USB host)
    ── localhost TCP ──► azima host → usbip_sockfd → device
```

A TLS proxy terminates TLS on the USB host and forwards plain TCP locally. The
workbench sends `AZIMA/1 <workbench-token>` and a standard `OP_REQ_IMPORT`;
the host accepts only a device on a port claimed by that workbench's agent
and gives
the accepted socket to the kernel. The workbench kernel cannot speak TLS, so
the guest splices between TLS and a local socket pair whose other end is
attached to `vhci_hcd`.

## Agent contract

MCP endpoint: `POST /mcp`. Tools:

| Tool           | Nebartva capability                        |
| -------------- | ------------------------------------------ |
| `list_ports`   | `usb.list`, payload `{"resource":"azima"}` |
| `attach_port`  | `usb.port`, payload `{"port":"<name>"}`    |
| `release_port` | identity only; the caller must hold it     |

- `list_ports` shows every configured port, the devices on it (vendor,
  product, serial, bus ID), and who holds it.
- Agents request `usb.list` at agent scope, standing or finite (up to one
  year). They request `usb.port` at session scope, never standing, for 300
  to 259,200 seconds;
  the validation callback refuses any other request with a standard
  rejection code (`capability_invalid`, `scope_unsupported`,
  `standing_unsupported`, `ttl_out_of_range`, or `request_invalid`). A port
  grant covers everything plugged into the port while it lasts.
- Each tool call asks Nebartva whether the calling session holds the grant
  (an agent grant also covers it) and honors whichever grant Nebartva finds.
- Nebartva checks, callbacks, and grant status reads use the shared Go
  package `github.com/carlos-sarmiento/nebartva/go/nebartvaresource`; the host
  config's `nebartva` block is its standard configuration block (`service_id` defaults to
  `azima`, `timeout` to `5s`). The package trusts the authority only through
  its pinned Mozilla roots plus the block's optional `ca_file`, never the
  system store or `SSL_CERT_FILE`.
- Azima passes the `Nebartva-Request` header (up to 64 KiB) to Nebartva
  unchanged and takes the caller's agent ID only from the verified principal
  in Nebartva's answer (`include_principal`). Relayed attestations from an MCP
  gateway and issuer agent IDs such as `mcpgw.laptop`
  therefore work; an answer without a valid principal fails with 503.
- A Nebartva service identity (an agent ID such as `service.scheduler`) is
  refused on `POST /mcp` with 403 `service_identity_http_only`: MCP is for
  agents, and a service identity calls the host's HTTP API. The refusal
  follows a Nebartva allow, so it names the HTTP API rather than `usb.list`
  or `usb.port`. Where no grant matches, Nebartva denies the capability
  before it identifies the caller, so there is no verified principal to
  refuse and Azima answers the ordinary grant hint, exactly as it would for
  an agent.
- Listing needs only a verified identity, never a grant: `initialize`,
  `ping`, `tools/list`, `prompts/list`, `resources/list`,
  `resources/templates/list`, and the skill answer any caller Nebartva
  authenticates, so a gateway can list Azima under its own identity
  (`mcpgw.gateway`).
- `release_port` ends the claim but never the grant.
- A grant that is released, revoked, or expired ends the claim and drops the
  connection. Grants are checked every 5 seconds per claim. If Nebartva is
  unreachable for more than 5 minutes the claim is suspended and resumes
  automatically.
- Other agents' claims are visible in `list_ports` as `held_by`.
- The host config names the ports (`usb.ports`: name to bus IDs); only
  devices on or behind a named port are lendable.

The embedded skill (`internal/mcp/skills/azima/SKILL.md`) documents the
workflow for agents.

## Host endpoints

| Path                                     | Caller                    |
| ---------------------------------------- | ------------------------- |
| `POST /mcp`                              | agents (Nebartva)         |
| `GET /v1/workbench/state`                | workbenches (long poll)   |
| `POST /.well-known/nebartva/validate`    | Nebartva grant validation |
| `POST /.well-known/nebartva/revocations` | Nebartva revocation push  |
| `GET /health`                            | monitoring                |
| `GET /.well-known/openapi.json`          | anyone (no credentials)   |

Both Nebartva callbacks take the validation token as
`Authorization: Bearer`. A revocation push's `revoked_at` may be unix seconds
or an RFC 3339 timestamp.

`GET /.well-known/openapi.json` serves the OpenAPI document for these
endpoints (`cmd/azima/openapi.json`); a test fails when a route is missing
from it.

The USB/IP listener is separate (`listen.usbip`).

For hands-on testing, `AZIMA_DEBUG_LISTEN=127.0.0.1:8742` adds a second
`POST /mcp` that skips Nebartva: the caller names its agent in the
`X-Azima-Agent` header, and port claims get a one-hour grant that is always
active. The address must be loopback, so the endpoint is reachable only with
`docker exec` into the host's container; the public endpoint keeps requiring
Nebartva. Leave it unset in normal operation.

## Configuration

Both modes read strict YAML from `--config FILE` (mode 0600), usually a
mounted file, or fetch it over HTTPS with `--config-url` and
`--config-token-file` (or the `AZIMA_CONFIG*` environment variables), for
example from a [Kalip](https://github.com/carlos-sarmiento/kalip) server. See `deploy/host.example.yaml` and
`deploy/guest.example.yaml`. The host container runs as root and needs
`--privileged` (sysfs writes for `usbip-host` and `usbip_sockfd` are
root-only), a volume at `/var/lib/azima`, and
a TLS proxy in front: HTTP to port 8740 and a TLS-terminating TCP
route to port 8741.

## Workbench image

`workbench/` builds `ghcr.io/carlos-sarmiento/azima-workbench` (published on
every push to `main`). It runs only under the `kata-azima` Docker runtime with
`CAP_SYS_ADMIN`, and its PID 1 runs as root inside the Kata VM. The agent
logs in as `agent` (uid and gid 10001 unless `AGENT_UID` remaps it). The
entrypoint mounts the VM's own sysfs and devtmpfs under
`/run/azima`, seeds the persistent `/home/agent`, reinstalls packages listed in
`~/.workbench/apt-packages`, uses the guest config mounted at
`/run/azima/guest.yaml` or renders it there with `kalip-init`, and runs
`sshd` plus `azima guest`.

Deployment mounts:

| Path                   | Content                                                  |
| ---------------------- | -------------------------------------------------------- |
| `/run/secrets`         | `ssh_host_ed25519_key`, `authorized_keys`, `kalip-token` (only with `kalip-init`) |
| `/home/agent`          | persistent agent home                                    |
| `/etc/resolv.conf`     | a real resolver (Docker's 127.0.0.11 fails inside Kata)  |

The agent has passwordless `sudo` inside the VM, so it can read everything in
the workbench, including its SSH host key, its config token (if any), and the workbench
token. Both tokens must be scoped to that workbench: the config token reads only
its own guest config, and the workbench token can only follow and import devices
its own agent has already claimed under a Nebartva grant. Never place a broader
credential in a workbench.

Environment: `KALIP_INIT_URL` and `KALIP_INIT_TOKEN_FILE` when `kalip-init`
renders the guest config, and optionally
`AGENT_UID` to map the `agent` user (and its group) to a host service uid.

## Agent client

Release archives provide `azima` and a `workbench` link: from an agent's own
container, `workbench <command>` runs a command in its workbench,
`workbench push`/`pull` copy files, and `workbench status` lists attached
devices. It reads `/run/secrets/workbench-ssh-config` (override with
`AZIMA_WORKBENCH_SSH_CONFIG`) and always uses the real `/usr/bin/ssh`, so
ssh wrapper shims are bypassed.

## Development

```sh
make check       # gofmt, vet, race tests, kernel-pin script tests
make e2e         # boots a QEMU VM and exercises the real kernel path
make kernel      # the Kata guest kernel into dist/stage-kernel
make kernel-test # smoke-boots that kernel, then the e2e on its tree
make release     # linux amd64/arm64 archives plus SHA256SUMS in dist/
```

The e2e VM uses one kernel as both USB host and workbench: a configfs ACM
gadget on `dummy_hcd` is the device, a fake Nebartva and a TLS terminator
stand in for the real services, and the test drives the MCP tools while
moving bytes through the serial link. It uses KVM when `/dev/kvm` exists and
TCG otherwise.

## Releases

CalVer in `VERSION` (`YYYY.MM.DD`, `.N` for same-day releases). CI
publishes `ghcr.io/carlos-sarmiento/azima` and
`ghcr.io/carlos-sarmiento/azima-workbench` on every push to `main` and for
each `v*` tag. A `v*` tag also creates a
[GitHub release](https://github.com/carlos-sarmiento/azima/releases) with the
binary archives, the Kata guest kernel archive
(`azima-kata-kernel_<version>_amd64.tar.gz`, built from `kernel/`), and
`SHA256SUMS`, all produced by `make release`.

Kata's own guest kernels have no USB support. Azima's adds USB/IP plus the
drivers for what workbenches borrow: USB serial, storage (FAT, exFAT), HID,
USB networking and LTE modems, USBTMC, and USB-CAN. `kernel/` pins Kata's shipped
config for one Kata release (`kata-<kata>-config-<kernel>`) and adds
`kernel/usbip.conf`; the build fails if any requested option is dropped. The
kernel archive's `kata-version` file names that Kata release, and a
deployment can install exactly it, so runtime and kernel move
together.

Before a release, `make kernel-test` boots the shipped kernel to check its
USB/IP client and serial drivers, then runs the full e2e on the same kernel
tree plus the test-only gadget options in `kernel/e2e.conf`. When Kata
publishes a new release, `python3 scripts/kata_kernel.py update` pins that
release's config; test the rebuilt kernel and bump `VERSION` with it.

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

GNU Affero General Public License v3.0 or later; see [LICENSE](LICENSE).
