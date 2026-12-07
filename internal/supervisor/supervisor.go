// Package supervisor starts the inner dockerd as a child process, waits until
// it answers /_ping on its unix socket, and reports its death. sandboxd is the
// babysitter, not the resurrector: when dockerd dies, Wait() returns an error
// and sandboxd exits non-zero so the container's restart policy brings the
// whole sandbox back up.
package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	// DefaultReadinessTimeout is how long Start waits for /_ping to answer.
	DefaultReadinessTimeout = 90 * time.Second
	// DefaultPollInterval is the /_ping polling cadence.
	DefaultPollInterval = 300 * time.Millisecond
	// DefaultWaitDelay bounds how long dockerd may take to honour SIGTERM
	// before it is killed.
	DefaultWaitDelay = 15 * time.Second
)

// Options configures one supervised dockerd.
type Options struct {
	DockerdBin  string
	InnerSocket string
	DockerRoot  string
	ExtraArgs   []string

	Stdout io.Writer
	Stderr io.Writer

	ReadinessTimeout time.Duration
	PollInterval     time.Duration
	WaitDelay        time.Duration
}

// Handle is one running dockerd child.
type Handle struct {
	cmd    *exec.Cmd
	socket string
	cancel context.CancelFunc
	waitCh chan error
}

// Socket is the unix socket the supervised dockerd listens on.
func (h *Handle) Socket() string { return h.socket }

// Wait returns the result of the child's wait: an error (typically
// *exec.ExitError) when dockerd dies, nil after a clean exit 0.
func (h *Handle) Wait() error {
	return <-h.waitCh
}

// Start launches dockerd and blocks until its /_ping endpoint answers, or the
// deadline expires, or the child dies. Cancelling ctx (or Stop) sends dockerd
// a SIGTERM; after WaitDelay it is killed.
func Start(ctx context.Context, opts Options) (*Handle, error) {
	if opts.DockerdBin == "" || opts.InnerSocket == "" || opts.DockerRoot == "" {
		return nil, errors.New("agent-sandbox/supervisor: dockerd binary, inner socket and data root are required")
	}
	if opts.ReadinessTimeout <= 0 {
		opts.ReadinessTimeout = DefaultReadinessTimeout
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = DefaultPollInterval
	}
	if opts.WaitDelay <= 0 {
		opts.WaitDelay = DefaultWaitDelay
	}

	// dockerd binds the socket path but does not create its parent directory;
	// a stale socket from a crashed run would make it bind a numbered
	// duplicate instead of the path we proxy.
	if err := os.MkdirAll(filepath.Dir(opts.InnerSocket), 0o755); err != nil {
		return nil, fmt.Errorf("agent-sandbox/supervisor: create socket dir: %w", err)
	}
	if err := removeStaleSocket(opts.InnerSocket); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(ctx)
	args := append([]string{
		"--host=unix://" + opts.InnerSocket,
		"--data-root=" + opts.DockerRoot,
	}, opts.ExtraArgs...)
	cmd := exec.CommandContext(ctx, opts.DockerdBin, args...)
	cmd.Cancel = func() error {
		// Signal errors (e.g. the process already died) are not interesting;
		// Wait will report the real exit status either way.
		_ = cmd.Process.Signal(syscall.SIGTERM)
		return nil
	}
	cmd.WaitDelay = opts.WaitDelay
	if opts.Stdout != nil {
		cmd.Stdout = opts.Stdout
	}
	if opts.Stderr != nil {
		cmd.Stderr = opts.Stderr
	}

	if err := cmd.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("agent-sandbox/supervisor: starting %s: %w", opts.DockerdBin, err)
	}

	h := &Handle{cmd: cmd, socket: opts.InnerSocket, cancel: cancel, waitCh: make(chan error, 1)}
	go func() { h.waitCh <- cmd.Wait() }()

	if err := awaitReady(ctx, h.waitCh, opts); err != nil {
		cancel() // SIGTERM the child; the wait goroutine reaps it in the background
		return nil, err
	}
	return h, nil
}

// Stop asks dockerd to terminate (SIGTERM, then kill after WaitDelay) and
// returns its exit status. The deliberate context cancellation is not an
// error: a requested stop is a clean stop.
func (h *Handle) Stop() error {
	if h.cmd.ProcessState != nil {
		return nil
	}
	h.cancel()
	err := h.Wait()
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func removeStaleSocket(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("agent-sandbox/supervisor: %s exists and is not a socket", path)
	}
	return os.Remove(path)
}

// awaitReady polls GET /_ping over the inner unix socket until dockerd
// answers, the deadline passes, or the child dies.
func awaitReady(ctx context.Context, waitCh <-chan error, opts Options) error {
	deadline := time.Now().Add(opts.ReadinessTimeout)
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", opts.InnerSocket)
			},
		},
	}
	tick := time.NewTicker(opts.PollInterval)
	defer tick.Stop()
	for {
		select {
		case err := <-waitCh:
			if err == nil {
				err = errors.New("dockerd exited cleanly before becoming ready")
			}
			return fmt.Errorf("agent-sandbox/supervisor: dockerd died during startup: %w", err)
		case <-tick.C:
			if ping(client) {
				return nil
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("agent-sandbox/supervisor: dockerd not ready after %s on %s",
					opts.ReadinessTimeout, opts.InnerSocket)
			}
		case <-ctx.Done():
			return fmt.Errorf("agent-sandbox/supervisor: cancelled while waiting for dockerd: %w", ctx.Err())
		}
	}
}

func ping(client *http.Client) bool {
	req, err := http.NewRequest(http.MethodGet, "http://docker/_ping", nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// HostArg renders the --host value for a unix socket path (used by tests and
// by the proxy's upstream dialer).
func HostArg(socket string) string {
	return "unix://" + strings.TrimPrefix(socket, "unix://")
}
