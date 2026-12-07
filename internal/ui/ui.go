// Package ui serves the owner's web UI. Milestone M1 ships a working
// placeholder: a /status endpoint and a small page. The data plumbing
// (dockerd liveness) is real so M2 only has to add rendering.
package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"time"
)

// Options configures the UI handler.
type Options struct {
	Name string
	// InnerSocket is polled for dockerd liveness.
	InnerSocket string
}

type statusPayload struct {
	Name      string `json:"name"`
	DockerdUp bool   `json:"dockerdUp"`
	Time      string `json:"time"`
}

// Handler builds the UI handler.
func Handler(opts Options) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		st := statusPayload{
			Name:      opts.Name,
			DockerdUp: pingDockerd(opts.InnerSocket),
			Time:      time.Now().UTC().Format(time.RFC3339),
		}
		w.Header().Set("Content-Type", "application/json")
		// A gone client cannot be told about the encode failure either.
		_ = json.NewEncoder(w).Encode(st)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, pageHTML, opts.Name, pingDockerd(opts.InnerSocket))
	})
	return mux
}

const pageHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>agent-sandbox</title></head>
<body>
<h1>agent-sandbox: %[1]s</h1>
<p>Inner dockerd: %[2]v. Run <code>sandboxd connect</code> on the host to
print the connection command for the agent machine. The full web UI (copy
buttons, rotate, cleanup, block log) arrives in milestone M2.</p>
</body></html>
`

// pingDockerd checks dockerd liveness over the inner unix socket.
func pingDockerd(socket string) bool {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}
	req, err := http.NewRequest(http.MethodGet, "http://docker/_ping", nil)
	if err != nil {
		return false
	}
	client := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
