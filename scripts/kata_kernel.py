#!/usr/bin/env python3
"""Follow Kata's guest kernel: the pinned config is Kata's shipped config for
one Kata release. Python stdlib plus GNU tar with zstd."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.request

KERNEL_DIR = Path(__file__).resolve().parent.parent / "kernel"
LATEST = "https://api.github.com/repos/kata-containers/kata-containers/releases/latest"
PIN = re.compile(r"kata-(?P<kata>[0-9][0-9A-Za-z.-]*)-config-(?P<kernel>[0-9]+\.[0-9]+(?:\.[0-9]+)?)-(?P<build>[0-9]+)")
SHIPPED = re.compile(r"(?:\./)?opt/kata/share/kata-containers/config-(?P<kernel>[0-9]+\.[0-9]+(?:\.[0-9]+)?)-(?P<build>[0-9]+)")


def pinned(kernel_dir=KERNEL_DIR):
    """The single pinned config: (path, Kata version, upstream kernel version)."""
    pins = [p for p in kernel_dir.iterdir() if PIN.fullmatch(p.name)]
    if len(pins) != 1:
        raise ValueError(f"expected exactly one kata-*-config-* pin in {kernel_dir}, found {len(pins)}")
    match = PIN.fullmatch(pins[0].name)
    return pins[0], match["kata"], match["kernel"]


def select_asset(release, arch="amd64"):
    name = f'kata-go-static-{release["tag_name"]}-{arch}.tar.zst'
    for asset in release["assets"]:
        if asset["name"] == name:
            if not str(asset.get("digest", "")).startswith("sha256:"):
                raise ValueError(f"{name} has no sha256 digest")
            return asset
    raise ValueError(f"release {release['tag_name']} has no {name}")


def select_config(names):
    """The generic guest config among Kata's shipped ones (not -debug, -nvidia-gpu, ...)."""
    found = [n for n in names if SHIPPED.fullmatch(n)]
    if len(found) != 1:
        raise ValueError(f"expected one generic shipped kernel config, found {found}")
    match = SHIPPED.fullmatch(found[0])
    return found[0], f'{match["kernel"]}-{match["build"]}'


def fetch_config(asset, workdir):
    """Stream the archive through tar, keeping only kernel configs, and verify
    its digest before anything extracted is used."""
    tar = subprocess.Popen(
        ["tar", "--zstd", "-x", "-C", str(workdir), "--wildcards", "*/share/kata-containers/config-*"],
        stdin=subprocess.PIPE)
    digest = hashlib.sha256()
    request = urllib.request.Request(asset["browser_download_url"], headers={"User-Agent": "azima-kernel-update"})
    with urllib.request.urlopen(request, timeout=120) as response:
        while chunk := response.read(1 << 20):
            digest.update(chunk)
            tar.stdin.write(chunk)
    tar.stdin.close()
    if tar.wait() != 0:
        raise ValueError("could not unpack the Kata archive")
    if "sha256:" + digest.hexdigest() != asset["digest"]:
        raise ValueError(f'{asset["name"]} does not match its published digest')
    names = [str(p.relative_to(workdir)) for p in workdir.rglob("config-*")]
    member, version = select_config(names)
    return (workdir / member).read_bytes(), version


def output(**values):
    for key, value in values.items():
        print(f"{key}={value}")
    if "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            out.writelines(f"{key}={value}\n" for key, value in values.items())


def update():
    """Replace the pin when Kata's latest release differs from it."""
    old, kata, _ = pinned()
    # Never send the CI job token to GitHub: this request is anonymous.
    request = urllib.request.Request(LATEST, headers={"Accept": "application/vnd.github+json",
                                                      "User-Agent": "azima-kernel-update"})
    with urllib.request.urlopen(request, timeout=60) as response:
        release = json.load(response)
    tag = release["tag_name"]
    if not re.fullmatch(r"[0-9][0-9A-Za-z.-]*", tag):
        raise ValueError(f"unexpected Kata tag {tag!r}")
    if tag == kata:
        output(changed="false", kata_version=kata)
        return
    with tempfile.TemporaryDirectory() as workdir:
        config, version = fetch_config(select_asset(release), Path(workdir))
    new = KERNEL_DIR / f"kata-{tag}-config-{version}"
    old.unlink()
    new.write_bytes(config)
    _, _, kernel = pinned()
    output(changed="true", kata_version=tag, kernel_version=kernel, previous_kata_version=kata)


def main():
    commands = {
        "update": update,
        "kata-version": lambda: print(pinned()[1]),
        "kernel-version": lambda: print(pinned()[2]),
    }
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        raise ValueError("usage: kata_kernel.py update|kata-version|kernel-version")
    commands[sys.argv[1]]()


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError) as error:
        sys.exit(f"Kata kernel: {error}")
