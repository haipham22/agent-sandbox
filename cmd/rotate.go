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
	"strings"

	"github.com/spf13/cobra"

	"github.com/haipham22/agent-sandbox/internal/pki"
)

// version is set at link time (-ldflags "-X main.version=...").

func newRotateCmd() *cobra.Command {
	var hostIP string
	cmd := &cobra.Command{
		Use:   "rotate",
		Short: "replace the CA, server and client certificates — every issued connection stops working",
		RunE: func(*cobra.Command, []string) error {
			rotateCmd(hostIP)
			return nil
		},
	}
	cmd.Flags().StringVar(&hostIP, "host-ip", "", "LAN IP for the new server cert (overrides SANDBOX_HOST_IP)")
	return cmd
}

// --- rotate ---

func rotateCmd(hostIPFlag string) {
	cfg, err := loadConfig()
	if err != nil {
		fatalf("%v", err)
	}
	host := hostIPFlag
	if host == "" {
		host = cfg.HostIP
	}

	store := pki.NewStore(cfg.DataDir)
	if err := store.Rotate(host); err != nil {
		fatalf("rotate failed: %v", err)
	}
	info, err := store.Status(host)
	if err != nil {
		fatalf("%v", err)
	}
	fmt.Printf("sandboxd: rotated the certificate set in %s\n", cfg.DataDir)
	fmt.Printf("  new CA:      sha256 %s\n", info.CAFingerprint)
	fmt.Printf("  server SANs: %s\n", strings.Join(info.ServerSANs, ", "))
	fmt.Printf("  client cert: CN=%s, valid until %s\n", info.ClientCN, info.ClientNotAfter.Format("2006-01-02"))
	fmt.Println("  every connection command issued before this moment has stopped working;")
	fmt.Println("  a running sandboxd picks the new set up within 5 seconds — re-run `sandboxd connect` and re-share the command.")
}
