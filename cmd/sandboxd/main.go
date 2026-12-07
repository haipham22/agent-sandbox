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
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/haipham22/govern/graceful"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/haipham22/agent-sandbox/internal/connect"
	"github.com/haipham22/agent-sandbox/internal/enroll"
	"github.com/haipham22/agent-sandbox/internal/mcpserver"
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
SANDBOX_ENROLL_PORT, SANDBOX_MCP_PORT, SANDBOX_UI_PORT, SANDBOX_DATA_DIR,
SANDBOX_DOCKER_ROOT, SANDBOX_INNER_SOCKET, SANDBOX_DOCKERD_BIN,
SANDBOX_LOG_LEVEL); see deployment/.env.example.
`

// version is set at link time (-ldflags "-X main.version=...").
var version = "dev"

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
	mcpPort     int
	uiPort      int
	logLevel    string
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
		logLevel:    envStr("SANDBOX_LOG_LEVEL", "info"),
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
	if c.mcpPort, err = envInt("SANDBOX_MCP_PORT", 2378); err != nil {
		return c, err
	}
	if c.portMin, c.portMax, err = parsePortRange(envStr("SANDBOX_PORT_RANGE", "29300-29399")); err != nil {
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

// parsePortRange parses "29300-29399".
func parsePortRange(s string) (int, int, error) {
	loStr, hiStr, ok := strings.Cut(s, "-")
	if !ok {
		return 0, 0, fmt.Errorf("%s=%q is not a range like 29300-29399", "SANDBOX_PORT_RANGE", s)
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

// shutdownTimeout bounds a graceful stop (open MCP/API requests, dockerd).
const shutdownTimeout = 20 * time.Second

func serve() {
	cfg, err := loadConfig()
	if err != nil {
		fatalf("%v", err)
	}
	logger := newLogger(cfg.logLevel)
	defer func() { _ = logger.Sync() }()
	logger.Infow("starting sandbox", "name", cfg.name, "api", cfg.apiPort, "enroll", cfg.enrollPort,
		"mcp", cfg.mcpPort, "ui", cfg.uiPort, "data", cfg.dataDir)

	// The manager owns every long-running piece: SIGINT/SIGTERM or the first
	// failure cancels its context, each piece stops on ctx.Done(), and the
	// process exits 0 on a signal, 1 on a failure (the container restart
	// policy brings the sandbox back).
	m := graceful.NewManager(context.Background(), graceful.WithLogger(logger))
	ctx := m.Context()

	store := pki.NewStore(cfg.dataDir)
	if err := store.Ensure(cfg.hostIP); err != nil {
		logger.Fatalw("certificates", "error", err)
	}

	// The inner dockerd; its stdout/stderr pass straight through so `docker
	// logs` on the sandbox container shows what the daemon is doing. It gets a
	// SIGTERM when ctx is canceled.
	sup, err := supervisor.Start(ctx, supervisor.Options{
		DockerdBin:  cfg.dockerdBin,
		InnerSocket: cfg.innerSocket,
		DockerRoot:  cfg.dockerRoot,
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
	})
	if err != nil {
		logger.Fatalw("start dockerd", "error", err)
	}
	logger.Infow("dockerd ready", "socket", sup.Socket())
	m.Go(func(ctx context.Context) error {
		err := sup.Wait()
		if ctx.Err() != nil {
			return nil // we asked it to stop
		}
		return fmt.Errorf("dockerd exited unexpectedly: %w", err)
	})

	// Hot cert reload: `sandboxd rotate` (often run inside the same container)
	// rewrites the pem files; pick the new set up within 5 seconds.
	m.Go(func(ctx context.Context) error {
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-tick.C:
				changed, err := store.ReloadIfChanged()
				if err != nil {
					logger.Warnw("certificate reload failed", "error", err)
					continue
				}
				if changed {
					logger.Infow("certificates reloaded (rotated by another process)")
				}
			}
		}
	})

	// mTLS policy proxy — the only way into the inner daemon, for the docker
	// CLI over the network and for the MCP server in-process.
	px := proxy.New(proxy.Options{
		InnerSocket: cfg.innerSocket,
		Policy:      policy.Config{PortMin: cfg.portMin, PortMax: cfg.portMax},
		LogOutput:   os.Stdout,
	})
	serveHTTP(m, logger, "policy proxy (mTLS)", cfg.apiPort, store.TLSConfig(), px)

	// One-time tokens, shared by the enrollment listener (docker context
	// path) and the MCP server (session unlock).
	tokens := enroll.NewTokenStore(enroll.DefaultTokenTTL)

	// Enrollment: TLS with the same server chain, no client certificate —
	// the bearer token authenticates. Serves exactly POST /enroll.
	serveHTTP(m, logger, "enrollment (TLS)", cfg.enrollPort, store.EnrollTLSConfig(),
		enroll.Handler(enroll.Options{Store: store, Tokens: tokens, Logger: logger}))

	// MCP over plain HTTP on the LAN (owner's choice: the agent machine
	// installs nothing). Sessions unlock with a one-time token; every tool
	// call is replayed through the policy proxy above.
	mcp := mcpserver.New(mcpserver.Options{
		Name:    cfg.name,
		Version: version,
		Tokens:  tokens,
		Docker:  px,
		APIPort: cfg.apiPort,
		CertDir: cfg.dataDir,
		HostIP: func() string {
			if ip := store.HostIP(); ip != "" {
				return ip
			}
			return "127.0.0.1"
		},
		PortMin: cfg.portMin,
		PortMax: cfg.portMax,
		Logger:  logger,
	})
	mcpMux := http.NewServeMux()
	mcpMux.Handle("/mcp", mcp)
	serveHTTP(m, logger, "MCP (HTTP)", cfg.mcpPort, nil, mcpMux)

	// Owner UI, plain HTTP; the container publishes it on 127.0.0.1 only.
	serveHTTP(m, logger, "web UI", cfg.uiPort, nil, ui.Handler(ui.Options{
		Name:              cfg.name,
		HostIP:            cfg.hostIP,
		HostIPCandidates:  ui.ParseHostIPCandidates(os.Getenv("SANDBOX_HOST_IP_CANDIDATES")),
		Port:              cfg.apiPort,
		EnrollPort:        cfg.enrollPort,
		MCPPort:           cfg.mcpPort,
		PortMin:           cfg.portMin,
		PortMax:           cfg.portMax,
		Store:             store,
		InnerSocket:       cfg.innerSocket,
		DenyLog:           px.DenyLog,
		RecentConnections: px.RecentConnections,
		Tokens:            tokens,
		MCP:               mcp,
		Logger:            logger,
	}))

	graceful.ExitOnSignal(m, shutdownTimeout)
}

// serveHTTP runs one listener under the manager: it serves until the
// manager's context ends, then shuts the server down within shutdownTimeout.
// A listener that cannot bind or dies is a failure that stops the sandbox.
func serveHTTP(m *graceful.Manager, logger *zap.SugaredLogger, name string, port int, tlsCfg *tls.Config, h http.Handler) {
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		logger.Fatalw("listen", "listener", name, "port", port, "error", err)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 30 * time.Second}
	logger.Infow("listening", "listener", name, "port", port)
	m.Go(func(ctx context.Context) error {
		errCh := make(chan error, 1)
		go func() { errCh <- srv.Serve(ln) }()
		select {
		case err := <-errCh:
			return fmt.Errorf("%s: %w", name, err)
		case <-ctx.Done():
			sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
			defer cancel()
			_ = srv.Shutdown(sctx)
			return nil
		}
	})
}

// newLogger is the one logger of serve: zap underneath, JSON lines on stdout
// in log/slog's shape — "time" (RFC3339Nano), "level" (DEBUG/INFO/WARN/
// ERROR), "msg", then the key/value pairs — so the output reads like any slog
// service. An unknown level falls back to info.
func newLogger(level string) *zap.SugaredLogger {
	lvl := zapcore.InfoLevel
	_ = lvl.UnmarshalText([]byte(level))
	enc := zapcore.NewJSONEncoder(zapcore.EncoderConfig{
		TimeKey:        "time",
		LevelKey:       "level",
		MessageKey:     "msg",
		StacktraceKey:  "stacktrace",
		NameKey:        zapcore.OmitKey,
		CallerKey:      zapcore.OmitKey,
		FunctionKey:    zapcore.OmitKey,
		LineEnding:     zapcore.DefaultLineEnding,
		EncodeTime:     zapcore.RFC3339NanoTimeEncoder,
		EncodeLevel:    zapcore.CapitalLevelEncoder,
		EncodeDuration: zapcore.StringDurationEncoder,
	})
	return zap.New(zapcore.NewCore(enc, zapcore.Lock(os.Stdout), lvl)).Sugar()
}

// fatalf reports a CLI error on stderr and exits 1.
func fatalf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "sandboxd: "+format+"\n", a...)
	os.Exit(1)
}

// --- connect ---

func connectCmd() {
	cfg, err := loadConfig()
	if err != nil {
		fatalf("%v", err)
	}
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	format := fs.String("format", string(connect.FormatShell), "output format: shell, powershell, agent or all")
	hostIP := fs.String("host-ip", "", "LAN IP to put in the command (overrides SANDBOX_HOST_IP)")
	// FlagSet with ExitOnError prints and exits on bad flags; the error return
	// is redundant here.
	_ = fs.Parse(os.Args[2:])

	f, err := connect.ParseFormat(*format)
	if err != nil {
		fatalf("%v", err)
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
		fatalf("no certificates to hand out (run `sandboxd serve` first): %v", err)
	}
	ca, cert, key, err := store.ClientPEMs()
	if err != nil {
		fatalf("%v", err)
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
		fatalf("%v", err)
	}
	fmt.Println(out)
}

// --- rotate ---

func rotateCmd() {
	cfg, err := loadConfig()
	if err != nil {
		fatalf("%v", err)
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
		fatalf("rotate failed: %v", err)
	}
	info, err := store.Status(host)
	if err != nil {
		fatalf("%v", err)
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
		fatalf("%v", err)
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
			fatalf("no certificate set in %s yet (%v) — run `sandboxd serve` once", cfg.dataDir, err)
		}
		fatalf("%v", err)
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
		fatalf("%v", err)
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
