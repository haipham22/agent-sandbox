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
	"encoding/json"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/haipham22/agent-sandbox/internal/pki"
)

// version is set at link time (-ldflags "-X main.version=...").

func newStatusCmd() *cobra.Command {
	var hostIP string
	cmd := &cobra.Command{
		Use:   "status",
		Short: "show the certificate store",
		RunE: func(*cobra.Command, []string) error {
			statusCmd(hostIP)
			return nil
		},
	}
	cmd.Flags().StringVar(&hostIP, "host-ip", "", "report whether the server cert covers this IP")
	return cmd
}

// flagHostIPValue reads a --host-ip string flag off a command's flag set.

// --- status ---

func statusCmd(hostIPFlag string) {
	cfg, err := loadConfig()
	if err != nil {
		fatalf("%v", err)
	}
	host := hostIPFlag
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
