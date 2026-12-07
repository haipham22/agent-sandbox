// supervisor_test.go exercises Start/Stop against a fake dockerd: the test
// binary re-executes itself as a helper process that listens on the inner
// unix socket, answers /_ping, and exits on SIGTERM.
package supervisor

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const helperEnv = "GO_SANDBOX_FAKE_DOCKERD"

func TestMain(m *testing.M) {
	if os.Getenv(helperEnv) == "1" {
		runFakeDockerd()
		return
	}
	os.Exit(m.Run())
}

// runFakeDockerd stands in for dockerd: it binds the socket passed via
// --host=unix://…, serves /_ping, and exits cleanly on SIGTERM.
func runFakeDockerd() {
	var socket string
	for _, a := range os.Args {
		if strings.HasPrefix(a, "--host=unix://") {
			socket = strings.TrimPrefix(a, "--host=unix://")
		}
	}
	if socket == "" {
		os.Exit(2)
	}
	if os.Getenv("FAKE_DOCKERD_NO_PING") == "1" {
		time.Sleep(10 * time.Second) // never ready
		os.Exit(0)
	}
	ln, err := net.Listen("unix", socket)
	if err != nil {
		os.Exit(3)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/_ping", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("OK"))
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()

	if os.Getenv("FAKE_DOCKERD_EXIT_AFTER_READY") == "1" {
		// Stay up long enough for the parent's first readiness poll, then
		// exit 0 — the "dockerd died" scenario.
		time.Sleep(time.Second)
		_ = srv.Close()
		os.Exit(0)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig
	os.Exit(0)
}

func fakeOptions(t *testing.T, extraEnv string) Options {
	t.Helper()
	t.Setenv(helperEnv, "1")
	if extraEnv != "" {
		kv := strings.SplitN(extraEnv, "=", 2)
		t.Setenv(kv[0], kv[1])
	}
	return Options{
		DockerdBin:       os.Args[0],
		InnerSocket:      filepath.Join(t.TempDir(), "docker.sock"),
		DockerRoot:       t.TempDir(),
		ReadinessTimeout: 10 * time.Second,
	}
}

func TestStartWaitsForReadinessThenStops(t *testing.T) {
	h, err := Start(context.Background(), fakeOptions(t, ""))
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if h.Socket() == "" {
		t.Fatal("handle has no socket")
	}
	// Stop sends SIGTERM; the fake dockerd exits 0.
	done := make(chan error, 1)
	go func() { done <- h.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Stop: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Stop hung")
	}
}

func TestWaitReturnsWhenChildExits(t *testing.T) {
	h, err := Start(context.Background(), fakeOptions(t, "FAKE_DOCKERD_EXIT_AFTER_READY=1"))
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := h.Wait(); err != nil {
		t.Fatalf("Wait after clean child exit = %v, want nil", err)
	}
}

func TestStartTimesOutWhenDockerdNeverReady(t *testing.T) {
	opts := fakeOptions(t, "FAKE_DOCKERD_NO_PING=1")
	opts.ReadinessTimeout = 500 * time.Millisecond
	if _, err := Start(context.Background(), opts); err == nil {
		t.Fatal("Start must fail when /_ping never answers")
	} else if !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("error %q does not mention readiness", err)
	}
}

func TestChildDeathDuringStartupFailsStart(t *testing.T) {
	// A binary that exits immediately: /bin/true.
	opts := fakeOptions(t, "")
	t.Setenv(helperEnv, "")
	opts.DockerdBin = "/bin/true"
	opts.ReadinessTimeout = 5 * time.Second
	if _, err := Start(context.Background(), opts); err == nil {
		t.Fatal("Start must fail when dockerd dies during startup")
	} else if !strings.Contains(err.Error(), "died during startup") {
		t.Fatalf("error %q does not mention the death", err)
	}
}

func TestStartRejectsMissingOptions(t *testing.T) {
	if _, err := Start(context.Background(), Options{}); err == nil {
		t.Fatal("Start without options must fail")
	}
}

func TestStaleSocketRemoved(t *testing.T) {
	opts := fakeOptions(t, "")
	// A leftover socket from a crashed run.
	ln, err := net.Listen("unix", opts.InnerSocket)
	if err != nil {
		t.Fatalf("stale listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	h, err := Start(context.Background(), opts)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if h.Socket() != opts.InnerSocket {
		t.Fatal("wrong socket")
	}
	_ = h.Stop()
}
