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
	"fmt"

	"github.com/spf13/cobra"

	"github.com/haipham22/agent-sandbox/internal/connect"
	"github.com/haipham22/agent-sandbox/internal/pki"
)

// version is set at link time (-ldflags "-X main.version=...").

func newConnectCmd() *cobra.Command {
	var format, hostIP string
	cmd := &cobra.Command{
		Use:   "connect",
		Short: "print the direct-embed connection command (contains the private key; prefer the owner page's one-time token flow)",
		RunE: func(*cobra.Command, []string) error {
			connectCmd(format, hostIP)
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", string(connect.FormatShell), "shell, powershell, agent or all")
	cmd.Flags().StringVar(&hostIP, "host-ip", "", "LAN IP to put in the command (overrides SANDBOX_HOST_IP)")
	return cmd
}

// --- connect ---

func connectCmd(formatFlag, hostIPFlag string) {
	cfg, err := loadConfig()
	if err != nil {
		fatalf("%v", err)
	}
	f, err := connect.ParseFormat(formatFlag)
	if err != nil {
		fatalf("%v", err)
	}
	host := hostIPFlag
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
