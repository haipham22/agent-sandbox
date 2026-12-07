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
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

// version is set at link time (-ldflags "-X main.version=...").

var version = "dev"

func main() {
	root := &cobra.Command{
		Use:           "sandboxd",
		Short:         "a private, policy-gated Docker daemon for AI agents",
		SilenceUsage:  true, // usage is for syntax errors, not runtime failures
		SilenceErrors: true,
		RunE: func(*cobra.Command, []string) error { // bare `sandboxd` = serve
			serve()
			return nil
		},
	}
	root.AddCommand(newServeCmd(), newConnectCmd(), newRotateCmd(), newStatusCmd())
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "sandboxd:", err)
		os.Exit(1)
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
