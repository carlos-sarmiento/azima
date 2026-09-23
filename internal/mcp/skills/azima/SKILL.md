---
description: Borrow physical USB devices (boards, serial adapters, probes) from the Azima host into your workbench, and use your workbench to build, flash, and talk to them.
name: azima
---

# Azima

Azima lends physical USB devices that are plugged into the Azima host:
microcontroller boards, USB serial adapters, debug probes. A device you attach
appears inside **your workbench**, a sandboxed Linux machine that only you can
reach. You never pick a workbench; Azima always uses yours.

## Your workbench

Use the `workbench` command from your own environment. It handles the
connection; never call `ssh` for it yourself.

| Command                           | What it does                                  |
| --------------------------------- | --------------------------------------------- |
| `workbench <command> [args...]`   | Run a command in the workbench                |
| `workbench`                       | Open an interactive shell                     |
| `workbench status`                | Show attached devices and their tty paths     |
| `workbench push <local>... <dir>` | Copy files or directories into the workbench  |
| `workbench pull <remote> <local>` | Copy a file or directory back out             |
| `workbench -- <command>`          | Run a command named `status`, `push`, `pull`  |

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

| Grant type   | Payload                     | Duration                      |
| ------------ | --------------------------- | ----------------------------- |
| `usb.list`   | `{"resource": "azima"}`     | standing or finite            |
| `usb.device` | `{"device": "<device_id>"}` | finite, 300 to 259200 seconds |

Ask for the shortest `usb.device` grant that covers the work.

## Using a device

1. `list_devices` shows every lendable device. `held_by` names the agent
   holding a device; you cannot take it until that agent releases it.
2. Request a `usb.device` grant for the `device_id`, then `attach_device`.
3. `workbench status` shows the device's tty within a few seconds, for
   example `/run/azima/devtmpfs/ttyACM0`. The stable path
   `/run/azima/dev/<device_id>/<tty>` also works and survives renumbering.
4. Work with it, for example:
   - `workbench esptool --port /run/azima/devtmpfs/ttyACM0 chip-id`
   - `workbench push firmware.bin work/` then
     `workbench esptool --port /run/azima/devtmpfs/ttyACM0 write-flash 0x0 work/firmware.bin`
   - `workbench sh -c 'cd work/project && pio run -t upload'`
5. `release_device` when you are done so other agents can use the device.
   Releasing does not release your grant: you can `attach_device` again until
   it expires. Release the grant with Nebartva `release_grant` only after
   releasing the device.

Boards that re-enumerate are reattached automatically, including when they
come back under another USB identity: an ESP32-S3 entering its bootloader
turns from the board vendor's IDs into Espressif's. Your claim follows the
physical port, so one `usb.device` grant covers both; `list_devices` shows the
stand-in identity as held by you with `lent_as` naming your device. Check
`workbench status` again after a reset because the tty name may change, and
release with either device ID.

## Troubleshooting

- **`held_by` another agent:** ask that agent to release it, or pick another
  device.
- **State `absent`:** the device is unplugged or re-enumerating; it returns on
  its own when it reappears.
- **State `suspended`:** Azima cannot currently confirm your grant with
  Nebartva; the device reconnects once it can.
- **Disconnected unexpectedly:** your grant was revoked or expired. Request a
  new grant and attach again.
- **No tty in `workbench status`:** wait a few seconds after `attach_device`;
  if it stays empty, `release_device` and attach again.
