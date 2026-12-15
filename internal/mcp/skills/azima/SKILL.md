---
description: Borrow physical USB devices (boards, serial adapters, probes) from the Azima host into your workbench, and use your workbench to build, flash, and talk to them.
name: azima
---

# Azima

Azima lends the seven ports of a USB hub connected to a Raspberry Pi 4. You
borrow a **port**, not a single device: everything plugged into that port is attached
to **your workbench**, a sandboxed Linux machine that only you can reach. That
includes a board that re-enumerates under another USB identity (for example
an ESP32 entering its bootloader), a device plugged in later, and every device
behind a hub on that port. You never pick a workbench; Azima always uses
yours.

## Ports

The hub's seven physical sockets are named `port-1` through `port-7`:

| Port     | Where        |
| -------- | ------------ |
| `port-1` | Hub socket 1 |
| `port-2` | Hub socket 2 |
| `port-3` | Hub socket 3 |
| `port-4` | Hub socket 4 |
| `port-5` | Hub socket 5 |
| `port-6` | Hub socket 6 |
| `port-7` | Hub socket 7 |

Each name covers both the USB 2 and USB 3 paths of that socket. Request a
single `usb.port` grant, for example `{"port": "port-1"}`, regardless of
connection speed. The Raspberry Pi's own USB ports are not available to borrow.

Use `list_ports` as the source of truth for configured names, connected devices
(vendor, product, serial), and current holders. Find the device you want there,
then borrow its port. USB hubs themselves are never lent; devices connected
behind a hub on a borrowed port are included.

## What works

A borrowed device shows up in your workbench the way it would on a Linux
machine with the device plugged in directly:

| Device                                             | In the workbench                                      |
| -------------------------------------------------- | ----------------------------------------------------- |
| Dev boards, USB serial adapters                    | `/dev/ttyACM*`, `/dev/ttyUSB*`                        |
| Debug probes, DFU and BOOTSEL bootloaders (libusb) | `/dev/bus/usb`: openocd, probe-rs, picotool, dfu-util |
| HID devices (CMSIS-DAP v1, MCP2221, programmers)   | `/dev/hidraw*`                                        |
| Flash drives, SD readers, UF2 bootloader drives    | `/dev/sd*`; mount with `sudo mount` (FAT, exFAT)      |
| USB network devices, LTE modems                    | network interfaces (`ip link`)                        |
| Lab instruments (USBTMC)                           | `/dev/usbtmc*`                                        |
| USB-CAN adapters (candleLight, PCAN)               | `can*` interfaces                                     |

Your user can open every device node of a device it borrowed without `sudo`.
USB audio, webcams, and printers are not supported.

## Your workbench

Use the `workbench` command from your own environment. It handles the
connection; never call `ssh` for it yourself.

| Command                           | What it does                                 |
| --------------------------------- | -------------------------------------------- |
| `workbench <command> [args...]`   | Run a command in the workbench               |
| `workbench`                       | Open an interactive shell                    |
| `workbench status`                | Show attached ports, devices, and their ttys |
| `workbench push <local>... <dir>` | Copy files or directories into the workbench |
| `workbench pull <remote> <local>` | Copy a file or directory back out            |
| `workbench -- <command>`          | Run a command named `status`, `push`, `pull` |

Arguments are passed through safely, so
`workbench sh -c 'cd fw && pio run'` works as written. Remote paths are
relative to the workbench home, `/home/agent`.

The workbench user is `agent`, with passwordless `sudo` inside the workbench
only. It has Go, Rust (rustup), Python, esptool, PlatformIO, arduino-cli,
picocom, git, and a C toolchain.

### Installing more tools

Your workbench home persists across restarts and image updates, so
user-level installs stay: `pipx install`, `pip install --user`,
`cargo install`, `go install`, `npm` with a user prefix, `rustup target add`,
PlatformIO platforms, and Arduino cores.

For system packages run `sudo apt-get update && sudo apt-get install <pkg>`,
then add the package name to `~/.workbench/apt-packages` (one per line). Those
are reinstalled automatically whenever the workbench is recreated; anything
installed with apt but not listed there is lost on recreation.

## Grants

Every Azima tool needs a Nebartva grant for service `azima`. When a tool
returns "Nebartva grant required", call Nebartva `request_grant` with the
type, payload, and scope from that message, then wait for approval.

| Grant type | Payload                 | Scope     | Duration                                      |
| ---------- | ----------------------- | --------- | --------------------------------------------- |
| `usb.list` | `{"resource": "azima"}` | `agent`   | standing, or finite for 1 to 31536000 seconds |
| `usb.port` | `{"port": "<port>"}`    | `session` | finite, 300 to 259200 seconds                 |

A `usb.port` grant covers the whole port and anything plugged into it while
the grant lasts, and only for the session that requested it; another session
of the same agent needs its own grant. Ask for the shortest grant that covers
the work. For `usb.port`, set `scope: "session"`, `standing: false`, and
supply `ttl_seconds`. For standing `usb.list`, set `scope: "agent"`,
`standing: true`, and omit `ttl_seconds`; for a finite `usb.list` grant, set
`standing: false` and supply `ttl_seconds`. Include a purpose in every
Nebartva `request_grant` call.

## Using a device

1. `list_ports` and find the device; note its port. `held_by` names the agent
   holding a port; you cannot take it until that agent releases it.
2. Request a `usb.port` grant for that port, then `attach_port`.
3. `workbench status` shows each device on the port and its device nodes
   within a few seconds, for example `/dev/ttyACM0` or `/dev/sda`. Use those
   `/dev` paths: tools find them there with their USB VID/PID, just as with a
   locally plugged device. The per-port links `/run/azima/dev/<port>/` also
   work.
4. Work with it, for example:
   - `workbench esptool --port /dev/ttyACM0 chip-id`
   - `workbench push firmware.bin work/` then
     `workbench esptool --port /dev/ttyACM0 write-flash 0x0 work/firmware.bin`
   - `workbench sh -c 'cd work/project && pio run -t upload'`
5. `release_port` when you are done so other agents can use the port.
   Releasing does not release your grant: you can `attach_port` again until it
   expires. Release the grant with Nebartva `release_grant` only after
   releasing the port.

Boards that reset or re-enumerate are reattached automatically, including
under a new USB identity; check `workbench status` again because the device
node names may change.

## Troubleshooting

- **`held_by` another agent:** ask that agent to release the port, or use a
  device on another port.
- **State `empty`:** nothing is plugged into the port, or the device is
  re-enumerating; it attaches on its own when it appears.
- **State `unhealthy`, or `health: unhealthy` in `list_ports`:** the device
  stopped responding and the host could not reset it. It is not lent until it
  is replugged or its hub is power-cycled; `health_note` says why. Ask the
  host's owner rather than retrying. A `health_note` on an `ok` device is
  information only: for example, the host refused its power request but a
  workbench can still use it.
- **State `suspended`:** Azima cannot currently confirm your grant with
  Nebartva; the port reconnects once it can.
- **Disconnected unexpectedly:** your grant was revoked or expired. Request a
  new grant and attach again.
- **No device nodes in `workbench status`:** wait a few seconds after
  `attach_port`; if it stays empty, `release_port` and attach again.
