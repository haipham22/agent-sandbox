// Command sandboxd is the single binary inside the agent-sandbox container.
// It supervises an inner dockerd that only listens on a private unix socket,
// fronts it with an mTLS policy proxy on SANDBOX_API_PORT, and serves the
// owner's web UI on SANDBOX_UI_PORT.
//
// Subcommands:
//
//	serve (default)   supervise dockerd, run the proxy and the UI
//	connect           print the command an agent machine should run
//	rotate            replace the CA, server and client certificates
//	status            show what is in the certificate store
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/haipham22/agent-sandbox/internal/connect"
	"github.com/haipham22/agent-sandbox/internal/enroll"
	"github.com/haipham22/agent-sandbox/internal/pki"
	"github.com/haipham22/agent-sandbox/internal/policy"
	"github.com/haipham22/agent-sandbox/internal/proxy"
	"github.com/haipham22/agent-sandbox/internal/supervisor"
	"github.com/haipham22/agent-sandbox/internal/ui"
)

const usage = `sandboxd — a private Docker daemon for AI agents

Usage:

  sandboxd [serve]    supervise the inner dockerd, run the mTLS policy proxy
                      and the web UI
  sandboxd connect    print the direct-embed command an agent machine should
                      run (contains the private key; the UI's default flow is
                      a one-time enrollment token instead)
                      [--format=shell|powershell|agent|all] [--host-ip=X]
  sandboxd rotate     replace the CA, server and client certificates
                      [--host-ip=X]
  sandboxd status     show the certificate store

Every flag has an environment variable of the same name
(SANDBOX_NAME, SANDBOX_HOST_IP, SANDBOX_PORT_RANGE, SANDBOX_API_PORT,
SANDBOX_ENROLL_PORT, SANDBOX_UI_PORT, SANDBOX_DATA_DIR, SANDBOX_DOCKER_ROOT,
SANDBOX_INNER_SOCKET, SANDBOX_DOCKERD_BIN); see deployment/.env.example.
`

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "serve":
		serve()
	case "connect":
		connectCmd()
	case "rotate":
		rotateCmd()
	case "status":
		statusCmd()
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "sandboxd: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
}

// --- configuration ---

type config struct {
	name        string
	hostIP      string
	portMin     int
	portMax     int
	apiPort     int
	enrollPort  int
	uiPort      int
	dataDir     string
	dockerRoot  string
	innerSocket string
	dockerdBin  string
}

func loadConfig() (config, error) {
	c := config{
		name:        envStr("SANDBOX_NAME", "sandbox"),
		hostIP:      strings.TrimSpace(os.Getenv("SANDBOX_HOST_IP")),
		apiPort:     2376,
		uiPort:      8080,
		dataDir:     envStr("SANDBOX_DATA_DIR", "/var/lib/agent-sandbox"),
		dockerRoot:  envStr("SANDBOX_DOCKER_ROOT", "/var/lib/docker"),
		innerSocket: envStr("SANDBOX_INNER_SOCKET", "/run/inner/docker.sock"),
		dockerdBin:  envStr("SANDBOX_DOCKERD_BIN", "dockerd"),
	}
	var err error
	if c.apiPort, err = envInt("SANDBOX_API_PORT", 2376); err != nil {
		return c, err
	}
	if c.uiPort, err = envInt("SANDBOX_UI_PORT", 8080); err != nil {
		return c, err
	}
	if c.enrollPort, err = envInt("SANDBOX_ENROLL_PORT", 2377); err != nil {
		return c, err
	}
	if c.portMin, c.portMax, err = parsePortRange(envStr("SANDBOX_PORT_RANGE", "39300-39399")); err != nil {
		return c, err
	}
	if c.name == "" {
		return c, errors.New("SANDBOX_NAME must not be empty")
	}
	return c, nil
}

func envStr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) (int, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s=%q is not an integer", key, v)
	}
	return n, nil
}

// parsePortRange parses "39300-39399".
func parsePortRange(s string) (int, int, error) {
	loStr, hiStr, ok := strings.Cut(s, "-")
	if !ok {
		return 0, 0, fmt.Errorf("%s=%q is not a range like 39300-39399", "SANDBOX_PORT_RANGE", s)
	}
	lo, err := strconv.Atoi(strings.TrimSpace(loStr))
	if err != nil {
		return 0, 0, fmt.Errorf("SANDBOX_PORT_RANGE=%q: %w", s, err)
	}
	hi, err := strconv.Atoi(strings.TrimSpace(hiStr))
	if err != nil {
		return 0, 0, fmt.Errorf("SANDBOX_PORT_RANGE=%q: %w", s, err)
	}
	if lo < 1 || hi > 65535 || lo > hi {
		return 0, 0, fmt.Errorf("SANDBOX_PORT_RANGE=%q is not a valid port range", s)
	}
	return lo, hi, nil
}

// --- serve ---

func serve() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("sandboxd: %v", err)
	}
	log.Printf("sandboxd: starting sandbox %q (api :%d, ui :%d, data %s, dockerd %s via %s)",
		cfg.name, cfg.apiPort, cfg.uiPort, cfg.dataDir, cfg.dockerdBin, cfg.innerSocket)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store := pki.NewStore(cfg.dataDir)
	if err := store.Ensure(cfg.hostIP); err != nil {
		log.Fatalf("sandboxd: certificates: %v", err)
	}

	// The inner dockerd. Its stdout/stderr pass straight through so `docker
	// logs` on the sandbox container shows what the daemon is doing.
	sup, err := supervisor.Start(ctx, supervisor.Options{
		DockerdBin:  cfg.dockerdBin,
		InnerSocket: cfg.innerSocket,
		DockerRoot:  cfg.dockerRoot,
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
	})
	if err != nil {
		log.Fatalf("sandboxd: dockerd: %v", err)
	}
	log.Printf("sandboxd: dockerd ready on %s", sup.Socket())

	// Hot cert reload: `sandboxd rotate` (often run inside the same container)
	// rewrites the pem files; pick the new set up within 5 seconds without
	// dropping the API listener.
	go func() {
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				changed, err := store.ReloadIfChanged()
				if err != nil {
					log.Printf("sandboxd: certificate reload failed: %v", err)
					continue
				}
				if changed {
					log.Printf("sandboxd: certificates reloaded (rotated by another process)")
				}
			}
		}
	}()

	// mTLS policy proxy.
	px := proxy.New(proxy.Options{
		InnerSocket: cfg.innerSocket,
		Policy:      policy.Config{PortMin: cfg.portMin, PortMax: cfg.portMax},
		LogOutput:   os.Stdout,
	})
	api := &http.Server{Handler: px}
	apiLn, err := net.Listen("tcp", fmt.Sprintf(":%d", cfg.apiPort))
	if err != nil {
		log.Fatalf("sandboxd: listen :%d: %v", cfg.apiPort, err)
	}
	apiLn = tls.NewListener(apiLn, store.TLSConfig())
	go func() {
		log.Printf("sandboxd: policy proxy listening on :%d (mTLS)", cfg.apiPort)
		if err := api.Serve(apiLn); !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("sandboxd: policy proxy: %v", err)
		}
	}()

	// Enrollment listener: TLS with the same server certificate chain, no
	// client certificate required — the one-time bearer token authenticates.
	// It serves exactly POST /enroll and never touches the inner socket.
	tokens := enroll.NewTokenStore(enroll.DefaultTokenTTL)
	enrollSrv := &http.Server{Handler: enroll.Handler(enroll.Options{
		Store:  store,
		Tokens: tokens,
	})}
	enrollLn, err := net.Listen("tcp", fmt.Sprintf(":%d", cfg.enrollPort))
	if err != nil {
		log.Fatalf("sandboxd: listen :%d: %v", cfg.enrollPort, err)
	}
	enrollLn = tls.NewListener(enrollLn, store.EnrollTLSConfig())
	go func() {
		log.Printf("sandboxd: enrollment listener on :%d (TLS, one-time tokens)", cfg.enrollPort)
		if err := enrollSrv.Serve(enrollLn); !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("sandboxd: enrollment listener: %v", err)
		}
	}()

	// Owner UI, plain HTTP; the container publishes it on 127.0.0.1 only.
	uiSrv := &http.Server{Handler: ui.Handler(ui.Options{
		Name:              cfg.name,
		HostIP:            cfg.hostIP,
		Port:              cfg.apiPort,
		EnrollPort:        cfg.enrollPort,
		PortMin:           cfg.portMin,
		PortMax:           cfg.portMax,
		Store:             store,
		InnerSocket:       cfg.innerSocket,
		DenyLog:           px.DenyLog,
		RecentConnections: px.RecentConnections,
		Tokens:            tokens,
	})}
	uiLn, err := net.Listen("tcp", fmt.Sprintf(":%d", cfg.uiPort))
	if err != nil {
		log.Fatalf("sandboxd: listen :%d: %v", cfg.uiPort, err)
	}
	go func() {
		log.Printf("sandboxd: web UI listening on :%d", cfg.uiPort)
		if err := uiSrv.Serve(uiLn); !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("sandboxd: web UI: %v", err)
		}
	}()

	// When dockerd dies we die with it (non-zero), so the container restart
	// policy brings the sandbox back. When we are signalled, dockerd gets a
	// SIGTERM and we exit 0.
	supErr := sup.Wait()
	if ctx.Err() != nil {
		log.Printf("sandboxd: signal received, dockerd stopped (%v) — bye", supErr)
		os.Exit(0)
	}
	log.Fatalf("sandboxd: dockerd exited unexpectedly: %v", supErr)
}

// --- connect ---

func connectCmd() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("sandboxd: %v", err)
	}
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	format := fs.String("format", string(connect.FormatShell), "output format: shell, powershell, agent or all")
	hostIP := fs.String("host-ip", "", "LAN IP to put in the command (overrides SANDBOX_HOST_IP)")
	// FlagSet with ExitOnError prints and exits on bad flags; the error return
	// is redundant here.
	_ = fs.Parse(os.Args[2:])

	f, err := connect.ParseFormat(*format)
	if err != nil {
		log.Fatalf("sandboxd: %v", err)
	}
	host := *hostIP
	if host == "" {
		host = cfg.hostIP
	}
	if host == "" {
		host = "127.0.0.1"
	}

	store := pki.NewStore(cfg.dataDir)
	if err := store.Load(); err != nil {
		log.Fatalf("sandboxd: no certificates to hand out (run `sandboxd serve` first): %v", err)
	}
	ca, cert, key, err := store.ClientPEMs()
	if err != nil {
		log.Fatalf("sandboxd: %v", err)
	}
	out, err := connect.Params{
		Name:       cfg.name,
		Host:       host,
		Port:       cfg.apiPort,
		PortRange:  fmt.Sprintf("%d-%d", cfg.portMin, cfg.portMax),
		CACert:     ca,
		ClientCert: cert,
		ClientKey:  key,
	}.Render(f)
	if err != nil {
		log.Fatalf("sandboxd: %v", err)
	}
	fmt.Println(out)
}

// --- rotate ---

func rotateCmd() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("sandboxd: %v", err)
	}
	fs := flag.NewFlagSet("rotate", flag.ExitOnError)
	hostIP := fs.String("host-ip", "", "LAN IP for the new server cert (overrides SANDBOX_HOST_IP)")
	// FlagSet with ExitOnError prints and exits on bad flags; the error return
	// is redundant here.
	_ = fs.Parse(os.Args[2:])
	host := *hostIP
	if host == "" {
		host = cfg.hostIP
	}

	store := pki.NewStore(cfg.dataDir)
	if err := store.Rotate(host); err != nil {
		log.Fatalf("sandboxd: rotate failed: %v", err)
	}
	info, err := store.Status(host)
	if err != nil {
		log.Fatalf("sandboxd: %v", err)
	}
	fmt.Printf("sandboxd: rotated the certificate set in %s\n", cfg.dataDir)
	fmt.Printf("  new CA:      sha256 %s\n", info.CAFingerprint)
	fmt.Printf("  server SANs: %s\n", strings.Join(info.ServerSANs, ", "))
	fmt.Printf("  client cert: CN=%s, valid until %s\n", info.ClientCN, info.ClientNotAfter.Format("2006-01-02"))
	fmt.Println("  every connection command issued before this moment has stopped working;")
	fmt.Println("  a running sandboxd picks the new set up within 5 seconds — re-run `sandboxd connect` and re-share the command.")
}

// --- status ---

func statusCmd() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("sandboxd: %v", err)
	}
	host := flagHostIP(os.Args[2:])
	if host == "" {
		host = cfg.hostIP
	}
	store := pki.NewStore(cfg.dataDir)
	info, err := store.Status(host)
	if err != nil {
		var missing *pki.MissingFilesError
		if errors.As(err, &missing) {
			log.Fatalf("sandboxd: no certificate set in %s yet (%v) — run `sandboxd serve` once", cfg.dataDir, err)
		}
		log.Fatalf("sandboxd: %v", err)
	}
	out, err := json.MarshalIndent(map[string]any{
		"name":       cfg.name,
		"dataDir":    cfg.dataDir,
		"hostIP":     host,
		"apiPort":    cfg.apiPort,
		"uiPort":     cfg.uiPort,
		"portRange":  fmt.Sprintf("%d-%d", cfg.portMin, cfg.portMax),
		"dockerRoot": cfg.dockerRoot,
		"certificates": map[string]any{
			"caFingerprint":  info.CAFingerprint,
			"caNotAfter":     info.CANotAfter,
			"serverNotAfter": info.ServerNotAfter,
			"serverSANs":     info.ServerSANs,
			"clientCN":       info.ClientCN,
			"clientNotAfter": info.ClientNotAfter,
			"coversHostIP":   info.CoversHostIP,
		},
	}, "", "  ")
	if err != nil {
		log.Fatalf("sandboxd: %v", err)
	}
	fmt.Println(string(out))
	if !info.CoversHostIP {
		fmt.Printf("NOTE: the server cert does not cover %q yet — run `sandboxd serve` with SANDBOX_HOST_IP=%s or `sandboxd rotate --host-ip=%s`.\n",
			host, host, host)
	}
}

func flagHostIP(args []string) string {
	fs := flag.NewFlagSet("host-ip", flag.ContinueOnError)
	hostIP := fs.String("host-ip", "", "")
	fs.SetOutput(io.Discard)
	_ = fs.Parse(args)
	return *hostIP
}
