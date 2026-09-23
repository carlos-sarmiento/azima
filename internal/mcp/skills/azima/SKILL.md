---
description: Borrow physical USB devices from the Azima host into your workbench, with Nebartva grants.
name: azima
---

# Azima

Azima lends physical USB devices (microcontroller boards, serial adapters,
debug probes) that are plugged into the Azima host. A device you attach
appears inside your own workbench, a sandboxed Linux machine you reach with
`/usr/bin/ssh -F /run/secrets/workbench-ssh-config workbench`. Use
`/usr/bin/ssh` directly; ssh wrapper shims do not handle workbenches. You cannot
choose another agent's workbench.

## Grants

Every Azima tool needs a Nebartva grant for service `azima`, scope `agent`.
When a tool returns "Nebartva grant required", call Nebartva `request_grant`
with the type and payload from that message, then wait for approval.

| Grant type   | Payload                     | Duration                      |
| ------------ | --------------------------- | ----------------------------- |
| `usb.list`   | `{"resource": "azima"}`     | standing or finite            |
| `usb.device` | `{"device": "<device_id>"}` | finite, 300 to 259200 seconds |

Ask for the shortest `usb.device` grant that covers the work.

## Workflow

1. `list_devices` shows every lendable device. `held_by` names the agent
   holding a device; you cannot take it until that agent releases it.
2. Request a `usb.device` grant for the `device_id`, then `attach_device`.
3. In the workbench, run `azima status` to see the device's tty, for example
   `/run/azima/devtmpfs/ttyACM0`. Stable links live in
   `/run/azima/dev/<device_id>/`. Boards that re-enumerate (for example when
   entering a bootloader) are reattached automatically; the tty name may
   change, the link directory does not.
4. `release_device` when you are done with the device so other agents can
   use it. Releasing does not release your grant: you can `attach_device`
   again until it expires. Release the grant itself with Nebartva
   `release_grant` only after releasing the device.

## Tools in the workbench

You log in as `agent`, which has passwordless `sudo` inside the workbench. The
workbench ships esptool, PlatformIO, arduino-cli, picocom, git, and Python.
Your home directory persists, so user-level installs (`pipx`, `pip --user`,
`npm`, `cargo`, `go install`, PlatformIO platforms, Arduino cores) survive
restarts and image updates. For system packages, run
`sudo apt-get update && sudo apt-get install <package>` and add the package
name to `~/.workbench/apt-packages` (one per line) so it is reinstalled when
the workbench is recreated.

If the grant is revoked or expires, Azima disconnects the device. If the
device shows `suspended`, Azima cannot currently confirm your grant with
Nebartva; it reconnects on its own once it can.
