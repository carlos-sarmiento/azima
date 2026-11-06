// Command azima lends USB devices from a USB/IP host to agent workbenches.
//
//	azima host   --config FILE | --config-url URL --config-token-file FILE
//	azima guest  --config FILE | --config-url URL --config-token-file FILE
//	azima status [--run-dir DIR]
//	azima workbench [command...]   (also installed as `workbench`)
//	azima version
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/carlos-sarmiento/azima/internal/claims"
	"github.com/carlos-sarmiento/azima/internal/config"
	"github.com/carlos-sarmiento/azima/internal/guest"
	"github.com/carlos-sarmiento/azima/internal/hostapi"
	"github.com/carlos-sarmiento/azima/internal/hostusb"
	"github.com/carlos-sarmiento/azima/internal/mcp"
	"github.com/carlos-sarmiento/azima/internal/nebartva"
)

var version = "dev"

func main() {
	// Installed as a `workbench` link, the binary is the agent's workbench client.
	if filepath.Base(os.Args[0]) == "workbench" {
		if err := runWorkbench(os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		return
	}
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: azima host|guest|status|workbench|version [flags]")
		os.Exit(2)
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "host":
		err = runHost(ctx, os.Args[2:], log)
	case "guest":
		err = runGuest(ctx, os.Args[2:], log)
	case "status":
		err = runStatus(os.Args[2:])
	case "workbench":
		err = runWorkbench(os.Args[2:])
	case "version":
		fmt.Println(version)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		log.Error("azima", "error", err)
		os.Exit(1)
	}
}

func sourceFlags(fs *flag.FlagSet) (*config.Source, *string) {
	s := &config.Source{}
	fs.StringVar(&s.File, "config", os.Getenv("AZIMA_CONFIG"), "config file (mode 0600) [AZIMA_CONFIG]")
	fs.StringVar(&s.URL, "config-url", os.Getenv("AZIMA_CONFIG_URL"), "Kalip URL for the config [AZIMA_CONFIG_URL]")
	fs.StringVar(&s.TokenFile, "config-token-file", os.Getenv("AZIMA_CONFIG_TOKEN_FILE"), "file holding the Kalip bearer token [AZIMA_CONFIG_TOKEN_FILE]")
	root := fs.String("sysfs-root", "/", "root for /sys paths (tests)")
	return s, root
}

func runHost(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("host", flag.ExitOnError)
	src, root := sourceFlags(fs)
	fs.Parse(args)
	cfg, err := config.LoadHost(ctx, *src)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	sysfs := hostusb.Sysfs{Root: *root, Deny: cfg.USB.Deny, Ports: cfg.USB.Ports}
	ports := make([]string, 0, len(cfg.USB.Ports))
	for name := range cfg.USB.Ports {
		ports = append(ports, name)
	}
	sort.Strings(ports)
	inventory := &hostusb.Cache{Sysfs: sysfs}
	if _, err := inventory.Refresh(); err != nil {
		return fmt.Errorf("usb inventory: %w", err)
	}
	auth, err := nebartva.New(nebartva.Config{AuthorityURL: cfg.Nebartva.AuthorityURL, ServiceToken: cfg.Nebartva.ServiceToken, ValidationToken: cfg.Nebartva.ValidationToken, Timeout: cfg.NebartvaTimeout()})
	if err != nil {
		return err
	}
	// AZIMA_DEBUG_LISTEN adds a loopback-only MCP endpoint that skips Nebartva
	// for hands-on testing (reach it with docker exec). The public endpoint
	// keeps requiring Nebartva either way.
	debugListen := os.Getenv("AZIMA_DEBUG_LISTEN")
	var grants claims.Grants = auth
	if debugListen != "" {
		host, _, err := net.SplitHostPort(debugListen)
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("AZIMA_DEBUG_LISTEN %q must be a loopback address", debugListen)
		}
		grants = debugGrants{auth}
	}
	manager, err := claims.New(filepath.Join(cfg.StateDir, "claims.json"), ports, sysfs, grants, inventory, log)
	if err != nil {
		return err
	}
	workbenches := hostapi.Workbenches{Tokens: cfg.WorkbenchTokens()}

	go watchInventory(ctx, inventory, manager, log)
	go manager.Run(ctx)

	mux := http.NewServeMux()
	mux.Handle("POST /mcp", &mcp.Server{Auth: auth, Inventory: inventory, Claims: manager, Ports: ports, Version: version, Log: log})
	mux.Handle("GET /v1/workbench/state", hostapi.StateHandler(workbenches, manager))
	registerNebartvaCallbacks(mux, auth.ValidateHandler(func(port string) (string, bool) {
		if _, ok := cfg.USB.Ports[port]; !ok {
			return "", false
		}
		var plugged []string
		for _, d := range inventory.Devices() {
			if d.Port == port {
				plugged = append(plugged, d.Label())
			}
		}
		if len(plugged) == 0 {
			return "nothing", true
		}
		sort.Strings(plugged)
		return strings.Join(plugged, "; "), true
	}), auth.RevocationHandler(manager.Revoked))
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "ok", "service": "azima", "version": version})
	})
	httpServer := newHTTPServer(cfg.Listen.HTTP, mux)
	usbipLn, err := net.Listen("tcp", cfg.Listen.USBIP)
	if err != nil {
		return err
	}
	importer := &hostapi.Importer{Workbenches: workbenches, Claims: manager, Kernel: sysfs, Log: log}
	errc := make(chan error, 3)
	go func() { errc <- httpServer.ListenAndServe() }()
	go func() { errc <- importer.Serve(usbipLn) }()
	if debugListen != "" {
		debugMux := http.NewServeMux()
		debugMux.Handle("POST /mcp", &mcp.Server{Auth: mcp.DebugAuth{Log: log}, Inventory: inventory, Claims: manager, Ports: ports, Version: version, Log: log})
		debugServer := &http.Server{Addr: debugListen, Handler: debugMux, ReadHeaderTimeout: 10 * time.Second}
		go func() { errc <- debugServer.ListenAndServe() }()
		defer debugServer.Close()
		log.Warn("debug MCP listener enabled: calls there skip Nebartva", "listen", debugListen)
	}
	log.Info("azima host started", "version", version, "http", cfg.Listen.HTTP, "usbip", cfg.Listen.USBIP, "devices", len(inventory.Devices()))
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	usbipLn.Close()
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	httpServer.Shutdown(shutdown)
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

// registerNebartvaCallbacks serves Nebartva's grant validation callback and
// revocation push at the standard well-known paths and at the original
// /nebartva/ paths, which stay until Nebartva's registration moves.
func registerNebartvaCallbacks(mux *http.ServeMux, validate, revocations http.Handler) {
	for _, prefix := range []string{"/.well-known/nebartva", "/nebartva"} {
		mux.Handle("POST "+prefix+"/validate", validate)
		mux.Handle("POST "+prefix+"/revocations", revocations)
	}
}

// newHTTPServer keeps net/http's default 1 MiB header limit, so a relayed
// Nebartva-Request attestation of 32 KiB or more fits.
func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 10 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second}
}

// debugGrants reports the debug listener's invented grants as active and
// asks Nebartva about every other grant.
type debugGrants struct{ claims.Grants }

func (g debugGrants) GrantActive(ctx context.Context, grantID string) (bool, error) {
	if strings.HasPrefix(grantID, mcp.DebugGrantPrefix) {
		return true, nil
	}
	return g.Grants.GrantActive(ctx, grantID)
}

// watchInventory rescans on USB uevents. If the netlink socket fails the
// watcher falls back to rescanning every few seconds.
func watchInventory(ctx context.Context, inv *hostusb.Cache, m *claims.Manager, log *slog.Logger) {
	events := make(chan struct{}, 1)
	signal := func() {
		select {
		case events <- struct{}{}:
		default:
		}
	}
	go func() {
		for ctx.Err() == nil {
			if err := hostusb.WatchUSB(ctx, signal); err != nil {
				log.Error("uevent watch failed; polling", "error", err)
				for ctx.Err() == nil {
					signal()
					time.Sleep(5 * time.Second)
				}
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-events:
			time.Sleep(200 * time.Millisecond) // coalesce an enumeration burst
			select {
			case <-events:
			default:
			}
			changed, err := inv.Refresh()
			if err != nil {
				log.Error("usb inventory", "error", err)
				continue
			}
			if changed {
				m.Changed()
			}
		}
	}
}

func runGuest(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("guest", flag.ExitOnError)
	src, root := sourceFlags(fs)
	devDir := fs.String("dev-dir", "", "device node directory; overrides dev_dir (the workbench image mounts devtmpfs here)")
	linkDir := fs.String("tty-link-dir", "", "directory for tty symlinks; overrides tty_link_dir (the workbench uses /dev)")
	fs.Parse(args)
	cfg, err := config.LoadGuest(ctx, *src)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if *devDir != "" {
		cfg.DevDir = *devDir
	}
	if *linkDir != "" {
		cfg.TTYLinkDir = *linkDir
	}
	g, err := guest.New(cfg, *root, log)
	if err != nil {
		return err
	}
	log.Info("azima guest started", "version", version, "api", cfg.APIURL, "usbip", cfg.USBIPAddress)
	return g.Run(ctx)
}

func runStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	runDir := fs.String("run-dir", "/run/azima", "guest run directory")
	asJSON := fs.Bool("json", false, "print raw JSON")
	fs.Parse(args)
	b, err := os.ReadFile(filepath.Join(*runDir, "status.json"))
	if err != nil {
		return fmt.Errorf("no Azima status (is the guest service running?): %w", err)
	}
	if *asJSON {
		os.Stdout.Write(b)
		return nil
	}
	var s struct {
		Attachments []struct {
			Port     string   `json:"port"`
			DeviceID string   `json:"device_id"`
			State    string   `json:"state"`
			TTYs     []string `json:"ttys"`
			Nodes    []string `json:"nodes"`
		} `json:"attachments"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if len(s.Attachments) == 0 {
		fmt.Println("No ports attached. Use the Azima MCP tools list_ports and attach_port.")
		return nil
	}
	fmt.Printf("%-12s %-10s %-32s %s\n", "PORT", "STATE", "DEVICE", "DEVICE NODES")
	for _, a := range s.Attachments {
		tty := strings.Join(a.Nodes, " ")
		if tty == "" {
			tty = "-"
		}
		device := a.DeviceID
		if device == "" {
			device = "-"
		}
		fmt.Printf("%-12s %-10s %-32s %s\n", a.Port, a.State, device, tty)
	}
	return nil
}
