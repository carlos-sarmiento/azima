---
description: Borrow physical USB devices (boards, serial adapters, probes) from the Azima host into your workbench, and use your workbench to build, flash, and talk to them.
name: azima
---

# Azima

Azima lends the USB ports of the Azima host, a Raspberry Pi 4. You borrow a
**port**, not a single device: everything plugged into that port is attached
to **your workbench**, a sandboxed Linux machine that only you can reach. That
includes a board that re-enumerates under another USB identity (for example
an ESP32 entering its bootloader), a device plugged in later, and every device
behind a hub on that port. You never pick a workbench; Azima always uses
yours.

## Ports

The host's ports are named by where they are on the Pi, so people and agents
can talk about them the same way:

| Port          | Where                     |
| ------------- | ------------------------- |
| `upper-blue`  | Blue (USB 3) port, upper  |
| `lower-blue`  | Blue (USB 3) port, lower  |
| `upper-black` | Black (USB 2) port, upper |
| `lower-black` | Black (USB 2) port, lower |

`list_ports` shows every port, what is plugged into it right now (vendor,
product, serial), and who holds it. Find the device you want there, then
borrow its port.

Devices running at USB 3 speed in a blue port are not lendable yet; boards and
serial adapters are USB 2 and work in any port.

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

Every Azima tool needs a Nebartva grant for service `azima`, scope `agent`.
When a tool returns "Nebartva grant required", call Nebartva `request_grant`
with the type and payload from that message, then wait for approval.

| Grant type | Payload                 | Duration                      |
| ---------- | ----------------------- | ----------------------------- |
| `usb.list` | `{"resource": "azima"}` | standing or finite            |
| `usb.port` | `{"port": "<port>"}`    | finite, 300 to 259200 seconds |

A `usb.port` grant covers the whole port and anything plugged into it while
the grant lasts. Ask for the shortest grant that covers the work.

## Using a device

1. `list_ports` and find the device; note its port. `held_by` names the agent
   holding a port; you cannot take it until that agent releases it.
2. Request a `usb.port` grant for that port, then `attach_port`.
3. `workbench status` shows each device on the port and its tty within a few
   seconds, for example `/dev/ttyACM0`. Use that `/dev` path: serial tools
   (pyserial, esptool) find it there with its USB VID/PID. The per-port links
   `/run/azima/dev/<port>/<tty>` also work.
4. Work with it, for example:
   - `workbench esptool --port /dev/ttyACM0 chip-id`
   - `workbench push firmware.bin work/` then
     `workbench esptool --port /dev/ttyACM0 write-flash 0x0 work/firmware.bin`
   - `workbench sh -c 'cd work/project && pio run -t upload'`
5. `release_port` when you are done so other agents can use the port.
   Releasing does not release your grant: you can `attach_port` again until it
   expires. Release the grant with Nebartva `release_grant` only after
   releasing the port.

### Devices come and go

A USB device disconnects and reappears whenever it resets: after flashing,
when it enters or leaves a bootloader, when its firmware crashes or reboots,
or when it is power-cycled. It may come back as a different device (another
USB ID and product name) with a different tty. Azima reattaches whatever
appears on your port, so you never need a new grant for this, but:

- A program that had the tty open loses it at that moment and usually fails
  with an I/O error or "device not found". That is expected, not a broken
  device. Many tools reset the device themselves, so a failure right after
  such a reset is normally this.
- The device takes a moment to return: typically 1 to 5 seconds, sometimes
  longer when a program had its tty open. Wait until `workbench status` shows
  a tty on the port again, then retry the command once.
- Never cache a tty name across a reset. Read it from `workbench status` each
  time, or use `/run/azima/dev/<port>/`, which always holds the port's
  current ttys.

## Troubleshooting

- **`held_by` another agent:** ask that agent to release the port, or use a
  device on another port.
- **State `empty`:** nothing is plugged into the port, or the device is
  re-enumerating; it attaches on its own when it appears.
- **State `suspended`:** Azima cannot currently confirm your grant with
  Nebartva; the port reconnects once it can.
- **Disconnected unexpectedly:** your grant was revoked or expired. Request a
  new grant and attach again.
- **Command failed with an I/O error or the tty vanished:** the device reset
  and is re-enumerating (see "Devices come and go"). Wait for its tty in
  `workbench status`, then retry.
- **No tty in `workbench status`:** wait up to 15 seconds after `attach_port`
  or a reset; some devices have no serial interface at all. If a serial
  device still shows none, `release_port` and attach again.
