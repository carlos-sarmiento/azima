import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

import kata_kernel


def archive(root):
    """A small kata-go-static look-alike with Kata's three shipped configs."""
    share = root / "src/opt/kata/share/kata-containers"
    share.mkdir(parents=True)
    for suffix in ("", "-debug", "-nvidia-gpu"):
        (share / f"config-6.18.40-205{suffix}").write_text(f"CONFIG_X=y # {suffix or 'generic'}\n")
    (root / "src/opt/kata/bin").mkdir()
    (root / "src/opt/kata/bin/kata-runtime").write_text("binary")
    path = root / "kata.tar.zst"
    subprocess.run(["tar", "--zstd", "-cf", str(path), "-C", str(root / "src"), "./opt"], check=True)
    return path


class PinTests(unittest.TestCase):
    def test_pin_parses_versions(self):
        with tempfile.TemporaryDirectory() as tmp:
            kernel = Path(tmp)
            (kernel / "usbip.conf").write_text("")
            (kernel / "kata-4.2.0-config-6.18.35-202").write_text("")
            path, kata, version = kata_kernel.pinned(kernel)
            self.assertEqual((path.name, kata, version), ("kata-4.2.0-config-6.18.35-202", "4.2.0", "6.18.35"))
            (kernel / "kata-4.3.0-config-6.18.40-205").write_text("")
            with self.assertRaises(ValueError):
                kata_kernel.pinned(kernel)

    def test_repository_has_one_pin(self):
        kata_kernel.pinned()


class SelectionTests(unittest.TestCase):
    def test_asset_needs_digest(self):
        release = {"tag_name": "4.3.0", "assets": [
            {"name": "kata-go-static-4.3.0-arm64.tar.zst", "digest": "sha256:1"},
            {"name": "kata-go-static-4.3.0-amd64.tar.zst", "digest": "sha256:2"},
        ]}
        self.assertEqual(kata_kernel.select_asset(release)["digest"], "sha256:2")
        release["assets"][1].pop("digest")
        with self.assertRaises(ValueError):
            kata_kernel.select_asset(release)
        with self.assertRaises(ValueError):
            kata_kernel.select_asset({"tag_name": "4.3.0", "assets": []})

    def test_generic_config_only(self):
        names = ["opt/kata/share/kata-containers/config-6.18.40-205-debug",
                 "./opt/kata/share/kata-containers/config-6.18.40-205",
                 "opt/kata/share/kata-containers/config-6.18.40-205-nvidia-gpu"]
        self.assertEqual(kata_kernel.select_config(names)[1], "6.18.40-205")
        with self.assertRaises(ValueError):
            kata_kernel.select_config(names[:1])
        with self.assertRaises(ValueError):
            kata_kernel.select_config(names + ["opt/kata/share/kata-containers/config-6.19-1"])


class FetchTests(unittest.TestCase):
    def test_extracts_verified_generic_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = archive(Path(tmp))
            asset = {"name": path.name, "browser_download_url": path.as_uri(),
                     "digest": "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()}
            work = Path(tmp) / "work"
            work.mkdir()
            config, version = kata_kernel.fetch_config(asset, work)
            self.assertEqual((config, version), (b"CONFIG_X=y # generic\n", "6.18.40-205"))
            self.assertFalse(any(work.rglob("kata-runtime")))

    def test_rejects_digest_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = archive(Path(tmp))
            asset = {"name": path.name, "browser_download_url": path.as_uri(), "digest": "sha256:" + "0" * 64}
            work = Path(tmp) / "work"
            work.mkdir()
            with self.assertRaisesRegex(ValueError, "digest"):
                kata_kernel.fetch_config(asset, work)


if __name__ == "__main__":
    unittest.main()
