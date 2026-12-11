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
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/haipham22/govern/graceful"
	govlog "github.com/haipham22/govern/log"
	"github.com/spf13/cobra"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/haipham22/agent-sandbox/internal/enroll"
	"github.com/haipham22/agent-sandbox/internal/mcpserver"
	"github.com/haipham22/agent-sandbox/internal/pki"
	"github.com/haipham22/agent-sandbox/internal/policy"
	"github.com/haipham22/agent-sandbox/internal/proxy"
	"github.com/haipham22/agent-sandbox/internal/supervisor"
	"github.com/haipham22/agent-sandbox/internal/ui"
)

// version is set at link time (-ldflags "-X main.version=...").

func newServeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "supervise the inner dockerd, run the policy proxy, MCP server and owner page",
		RunE: func(*cobra.Command, []string) error {
			serve()
			return nil
		},
	}
}

// --- serve ---

// shutdownTimeout bounds a graceful stop (open MCP/API requests, dockerd).
const shutdownTimeout = 20 * time.Second

func serve() {
	cfg, err := loadConfig()
	if err != nil {
		fatalf("%v", err)
	}
	logger := newLogger(cfg.LogLevel)
	defer func() { _ = logger.Sync() }()
	logger.Infow("starting sandbox", "name", cfg.Name, "api", cfg.APIPort, "enroll", cfg.EnrollPort,
		"mcp", cfg.MCPPort, "ui", cfg.UIPort, "data", cfg.DataDir)

	// The manager owns every long-running piece: SIGINT/SIGTERM or the first
	// failure cancels its context, each piece stops on ctx.Done(), and the
	// process exits 0 on a signal, 1 on a failure (the container restart
	// policy brings the sandbox back).
	m := graceful.NewManager(context.Background(), graceful.WithLogger(logger))
	ctx := m.Context()

	if cfg.AllowKVM {
		if _, err := os.Stat("/dev/kvm"); err != nil {
			logger.Warnw("KVM passthrough is on but /dev/kvm is missing here; containers asking for it will fail to start", "error", err)
		} else {
			logger.Infow("KVM passthrough on: inner containers may map /dev/kvm")
		}
	}

	store := pki.NewStore(cfg.DataDir)
	if err := store.Ensure(cfg.HostIP); err != nil {
		logger.Fatalw("certificates", "error", err)
	}

	// The inner dockerd; its stdout/stderr pass straight through so `docker
	// logs` on the sandbox container shows what the daemon is doing. It gets a
	// SIGTERM when ctx is canceled.
	sup, err := supervisor.Start(ctx, supervisor.Options{
		DockerdBin:  cfg.DockerdBin,
		InnerSocket: cfg.InnerSocket,
		DockerRoot:  cfg.DockerRoot,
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
		InnerSocket: cfg.InnerSocket,
		Policy:      policy.Config{PortMin: cfg.PortMin, PortMax: cfg.PortMax, AllowKVM: cfg.AllowKVM},
		LogOutput:   os.Stdout,
	})
	serveHTTP(m, logger, "policy proxy (mTLS)", cfg.APIPort, store.TLSConfig(), px)

	// One-time tokens (enrollment + quick MCP unlock) and long-lived access
	// tokens (hashed, persisted in the state volume so restarts keep the
	// team's access intact).
	tokens := enroll.NewTokenStore(enroll.DefaultTokenTTL)
	persistentTokens := enroll.NewPersistentStore(cfg.DataDir)

	// Enrollment: TLS with the same server chain, no client certificate —
	// the bearer token authenticates. Serves exactly POST /enroll.
	serveHTTP(m, logger, "enrollment (TLS)", cfg.EnrollPort, store.EnrollTLSConfig(),
		enroll.Handler(enroll.Options{Store: store, Tokens: tokens, Logger: logger}))

	// MCP over plain HTTP on the LAN (owner's choice: the agent machine
	// installs nothing). Sessions unlock with a one-time token; every tool
	// call is replayed through the policy proxy above.
	mcp := mcpserver.New(mcpserver.Options{
		Name:       cfg.Name,
		Version:    version,
		Tokens:     tokens,
		Persistent: persistentTokens,
		Docker:     px,
		APIPort:    cfg.APIPort,
		CertDir:    cfg.DataDir,
		HostIP: func() string {
			if ip := store.HostIP(); ip != "" {
				return ip
			}
			return "127.0.0.1"
		},
		PortMin: cfg.PortMin,
		PortMax: cfg.PortMax,
		Logger:  logger,
	})
	mcpMux := http.NewServeMux()
	mcpMux.Handle("/mcp", mcp)
	serveHTTP(m, logger, "MCP (HTTP)", cfg.MCPPort, nil, mcpMux)

	// Owner UI, plain HTTP; the container publishes it on 127.0.0.1 only.
	serveHTTP(m, logger, "web UI", cfg.UIPort, nil, ui.Handler(ui.Options{
		Name:              cfg.Name,
		HostIP:            cfg.HostIP,
		HostIPCandidates:  ui.ParseHostIPCandidates(os.Getenv("SANDBOX_HOST_IP_CANDIDATES")),
		Port:              cfg.APIPort,
		EnrollPort:        cfg.EnrollPort,
		MCPPort:           cfg.MCPPort,
		PortMin:           cfg.PortMin,
		PortMax:           cfg.PortMax,
		Store:             store,
		InnerSocket:       cfg.InnerSocket,
		DenyLog:           px.DenyLog,
		RecentConnections: px.RecentConnections,
		Tokens:            tokens,
		Persistent:        persistentTokens,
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

// newLogger is the one logger of serve: govern/log (zap) with JSON lines on
// stdout in log/slog's shape — "time" (RFC3339Nano), "level" (DEBUG/INFO/
// WARN/ERROR), "msg", then the key/value pairs — so the output reads like any
// slog service. An unknown level falls back to info.
func newLogger(level string) *zap.SugaredLogger {
	return govlog.New(
		govlog.WithEncoding("json"),
		govlog.WithLevelString(level),
		govlog.WithTimeFormat(time.RFC3339Nano),
		govlog.WithTimeKey("time"),
		govlog.WithLevelKey("level"),
		govlog.WithMessageKey("msg"),
		govlog.WithNameKey(zapcore.OmitKey),
		govlog.WithCallerKey(zapcore.OmitKey),
		govlog.WithStacktraceKey("stacktrace"),
	)
}

// fatalf reports a CLI error on stderr and exits 1.
func fatalf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "sandboxd: "+format+"\n", a...)
	os.Exit(1)
}
