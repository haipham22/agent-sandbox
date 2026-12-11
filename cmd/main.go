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

	govconf "github.com/haipham22/govern/config"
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

// sandboxConfig is loaded flat from the environment with govern/config:
// a field's variable name is its mapstructure tag uppercased (SANDBOX_*
// variables), defaults live in `default:"..."` tags, and invalid values
// come back as errors instead of being silently ignored.
type config struct {
	Name        string `mapstructure:"sandbox_name" default:"sandbox"`
	HostIP      string `mapstructure:"sandbox_host_ip"`
	APIPort     int    `mapstructure:"sandbox_api_port" default:"2376"`
	EnrollPort  int    `mapstructure:"sandbox_enroll_port" default:"2377"`
	MCPPort     int    `mapstructure:"sandbox_mcp_port" default:"2378"`
	UIPort      int    `mapstructure:"sandbox_ui_port" default:"8080"`
	PortMin     int    `mapstructure:"-"`
	PortMax     int    `mapstructure:"-"`
	PortRange   string `mapstructure:"sandbox_port_range" default:"29300-29399"`
	LogLevel    string `mapstructure:"sandbox_log_level" default:"info"`
	DataDir     string `mapstructure:"sandbox_data_dir" default:"/var/lib/agent-sandbox"`
	DockerRoot  string `mapstructure:"sandbox_docker_root" default:"/var/lib/docker"`
	InnerSocket string `mapstructure:"sandbox_inner_socket" default:"/run/inner/docker.sock"`
	DockerdBin  string `mapstructure:"sandbox_dockerd_bin" default:"dockerd"`
	AllowKVM    bool   `mapstructure:"sandbox_allow_kvm" default:"false"`
}

func loadConfig() (*config, error) {
	cfg, err := govconf.LoadFlat[config]()
	if err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		return nil, errors.New("SANDBOX_NAME must not be empty")
	}
	if cfg.PortMin, cfg.PortMax, err = parsePortRange(cfg.PortRange); err != nil {
		return nil, err
	}
	cfg.HostIP = strings.TrimSpace(cfg.HostIP)
	return cfg, nil
}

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
