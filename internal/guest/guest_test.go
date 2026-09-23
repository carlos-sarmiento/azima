package guest

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/carlos-sarmiento/azima/internal/config"
)

func TestLinkNodesManagesOnlyItsOwnLinks(t *testing.T) {
	devDir, linkDir := t.TempDir(), t.TempDir()
	g := &Guest{cfg: config.Guest{DevDir: devDir, TTYLinkDir: linkDir}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	os.WriteFile(filepath.Join(linkDir, "ttyS0"), nil, 0o600)                       // a real node
	os.Symlink("/elsewhere/ttyUSB0", filepath.Join(linkDir, "ttyUSB0"))             // not ours
	os.Symlink(filepath.Join(devDir, "ttyACM9"), filepath.Join(linkDir, "ttyACM9")) // stale

	g.linkNodes([]string{"ttyACM0", "ttyS0"})

	if target, err := os.Readlink(filepath.Join(linkDir, "ttyACM0")); err != nil || target != filepath.Join(devDir, "ttyACM0") {
		t.Fatalf("attached tty not linked: %q %v", target, err)
	}
	if _, err := os.Lstat(filepath.Join(linkDir, "ttyACM9")); !os.IsNotExist(err) {
		t.Fatal("stale link to a detached tty kept")
	}
	if info, err := os.Lstat(filepath.Join(linkDir, "ttyS0")); err != nil || info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("a real node was replaced")
	}
	if target, _ := os.Readlink(filepath.Join(linkDir, "ttyUSB0")); target != "/elsewhere/ttyUSB0" {
		t.Fatal("a foreign link was touched")
	}
	if got := g.nodePath("ttyACM0"); got != filepath.Join(linkDir, "ttyACM0") {
		t.Fatalf("status path %q", got)
	}

	g.linkNodes(nil)
	if _, err := os.Lstat(filepath.Join(linkDir, "ttyACM0")); !os.IsNotExist(err) {
		t.Fatal("link kept after detach")
	}
}

func TestLinkBusExposesUSBNodesForLibusb(t *testing.T) {
	devDir, linkDir := t.TempDir(), t.TempDir()
	g := &Guest{cfg: config.Guest{DevDir: devDir, TTYLinkDir: linkDir}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	g.linkBus()
	g.linkBus() // idempotent
	if target, err := os.Readlink(filepath.Join(linkDir, "bus", "usb")); err != nil || target != filepath.Join(devDir, "bus", "usb") {
		t.Fatalf("bus link: %q %v", target, err)
	}
	if got := g.nodePath("bus/usb/001/002"); got != filepath.Join(linkDir, "bus/usb/001/002") {
		t.Fatalf("raw USB node path %q", got)
	}
}
