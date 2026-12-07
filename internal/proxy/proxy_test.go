package proxy

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/haipham22/agent-sandbox/internal/pki"
	"github.com/haipham22/agent-sandbox/internal/policy"
)

// upstreamOn brings up a stand-in inner dockerd on a unix socket and returns
// the socket path plus a hook recording what reached it.
func upstreamOn(t *testing.T) (string, *atomic.Int64, *atomic.Value) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var hits atomic.Int64
	var lastBody atomic.Value // string
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		lastBody.Store(string(b))
		hits.Add(1)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, "upstream saw "+r.Method+" "+r.URL.RequestURI())
	})
	go func() { _ = http.Serve(ln, mux) }() // server lives for the test's duration
	t.Cleanup(func() { _ = ln.Close() })
	return sock, &hits, &lastBody
}

func proxyOn(sock string) *Server {
	return New(Options{InnerSocket: sock, Policy: policy.DefaultConfig()})
}

func createReq(t *testing.T, host string, body map[string]any) *http.Request {
	t.Helper()
	b, _ := json.Marshal(body)
	r, err := http.NewRequest(http.MethodPost, "http://docker/containers/create", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	return r
}

func TestDenyReturns403JSON(t *testing.T) {
	sock, hits, _ := upstreamOn(t)
	srv := proxyOn(sock)

	r := createReq(t, "docker", map[string]any{
		"Image":      "nginx",
		"HostConfig": map[string]any{"Privileged": true},
	})
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
	var resp struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("body is not JSON: %v (%q)", err, w.Body.String())
	}
	if !strings.Contains(resp.Message, "agent-sandbox:") ||
		!strings.Contains(resp.Message, "privileged") {
		t.Errorf("message %q does not explain the denial", resp.Message)
	}
	if hits.Load() != 0 {
		t.Error("denied request must not reach the inner dockerd")
	}
}

func TestAllowPassesThrough(t *testing.T) {
	sock, hits, lastBody := upstreamOn(t)
	srv := proxyOn(sock)

	r := createReq(t, "docker", map[string]any{
		"Image": "nginx",
		"HostConfig": map[string]any{
			"PortBindings": map[string]any{"80/tcp": []any{map[string]string{"HostPort": "29300"}}},
		},
	})
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)

	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201: %s", w.Code, w.Body.String())
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1", hits.Load())
	}
	if got, _ := lastBody.Load().(string); !strings.Contains(got, "29300") {
		t.Errorf("upstream body %q lost the replayed JSON", got)
	}
}

func TestBuildBodyStreamsUntouched(t *testing.T) {
	sock, hits, lastBody := upstreamOn(t)
	srv := proxyOn(sock)

	// A build context larger than MaxBody must still stream: /build is
	// checked on query only, never buffered.
	payload := bytes.Repeat([]byte("a"), 2<<20)
	r, _ := http.NewRequest(http.MethodPost, "http://docker/build?t=demo", bytes.NewReader(payload))
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)

	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	if got, _ := lastBody.Load().(string); len(got) != len(payload) {
		t.Errorf("upstream got %d bytes, want %d — build context was truncated or buffered", len(got), len(payload))
	}
	_ = hits
}

func TestOversizeCreateBodyRejected(t *testing.T) {
	sock, hits, _ := upstreamOn(t)
	srv := New(Options{InnerSocket: sock, Policy: policy.Config{
		PortMin: 29300, PortMax: 29399, MaxBody: 64,
	}})
	r := createReq(t, "docker", map[string]any{
		"Image":      strings.Repeat("x", 200),
		"HostConfig": map[string]any{},
	})
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("oversize body status = %d, want 403", w.Code)
	}
	if hits.Load() != 0 {
		t.Error("oversize request must not reach upstream")
	}
}

func TestVersionedPathIsNormalized(t *testing.T) {
	sock, hits, _ := upstreamOn(t)
	srv := proxyOn(sock)
	r := createReq(t, "docker", map[string]any{
		"Image":      "nginx",
		"HostConfig": map[string]any{"Privileged": true},
	})
	r.URL.Path = "/v1.47/containers/create"
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for versioned privileged create", w.Code)
	}
	if hits.Load() != 0 {
		t.Error("versioned deny must not reach upstream")
	}
}

// --- mTLS end to end, including a rotation hot swap ---

type mtlsFixture struct {
	url     string
	store   *pki.Store
	caPEM   []byte
	certPEM []byte
	keyPEM  []byte
}

func startMTLS(t *testing.T) *mtlsFixture {
	t.Helper()
	sock, _, _ := upstreamOn(t)
	store := pki.NewStore(filepath.Join(t.TempDir(), "pki"))
	if err := store.Ensure("127.0.0.1"); err != nil {
		t.Fatalf("pki Ensure: %v", err)
	}

	srv := proxyOn(sock)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(ln, store.TLSConfig())
	httpSrv := &http.Server{Handler: srv, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = httpSrv.Serve(tlsLn) }() // server lives for the test's duration
	t.Cleanup(func() { _ = ln.Close() })

	ca, cert, key, err := store.ClientPEMs()
	if err != nil {
		t.Fatalf("ClientPEMs: %v", err)
	}
	return &mtlsFixture{
		url:     "https://" + ln.Addr().String(),
		store:   store,
		caPEM:   ca,
		certPEM: cert,
		keyPEM:  key,
	}
}

// clientFor builds an http.Client presenting the given client cert, trusting
// the given CA — exactly what a docker context does.
func clientFor(t *testing.T, caPEM, certPEM, keyPEM []byte) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("cannot parse CA pem")
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("client key pair: %v", err)
	}
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:      pool,
				Certificates: []tls.Certificate{pair},
				ServerName:   "localhost",
				MinVersion:   tls.VersionTLS13,
			},
		},
	}
}

func doCreate(f *mtlsFixture, client *http.Client, privileged bool) (int, string) {
	body := map[string]any{
		"Image": "nginx",
		"HostConfig": map[string]any{
			"Privileged": privileged,
		},
	}
	b, _ := json.Marshal(body)
	resp, err := client.Post(f.url+"/containers/create", "application/json", bytes.NewReader(b))
	if err != nil {
		return -1, "transport error: " + err.Error()
	}
	out, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, string(out)
}

func TestMTLSRoundTrip(t *testing.T) {
	f := startMTLS(t)
	client := clientFor(t, f.caPEM, f.certPEM, f.keyPEM)

	code, body := doCreate(f, client, false)
	if code != http.StatusCreated {
		t.Fatalf("allowed create: status %d body %s", code, body)
	}

	// The proxy still answers through the pki's per-handshake config; a
	// privileged create is denied with the 403 JSON contract.
	code, body = doCreate(f, client, true)
	if code != http.StatusForbidden || !strings.Contains(body, "privileged") {
		t.Fatalf("privileged create: status %d body %s", code, body)
	}
}

func TestMTLSRotationHotSwap(t *testing.T) {
	f := startMTLS(t)
	oldClient := clientFor(t, f.caPEM, f.certPEM, f.keyPEM)

	// Rotate in-process: the running TLS listener must pick the new CA up via
	// GetConfigForClient, without restarting the server.
	if err := f.store.Rotate("127.0.0.1"); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	ca, cert, key, err := f.store.ClientPEMs()
	if err != nil {
		t.Fatalf("ClientPEMs after rotate: %v", err)
	}

	// The old cert no longer chains to the new CA → handshake fails.
	code, body := doCreate(f, oldClient, false)
	if code == http.StatusCreated {
		t.Fatalf("old client cert still accepted after rotate: status %d body %s", code, body)
	}

	// The new cert works against the same running server.
	newClient := clientFor(t, ca, cert, key)
	code, body = doCreate(f, newClient, false)
	if code != http.StatusCreated {
		t.Fatalf("new client cert rejected: status %d body %s", code, body)
	}
}

func TestMTLSRequiresClientCert(t *testing.T) {
	f := startMTLS(t)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(f.caPEM) {
		t.Fatal("cannot parse CA pem")
	}
	bare := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS13},
	}}
	code, _ := doCreate(f, bare, false)
	if code == http.StatusCreated {
		t.Fatal("request without a client certificate must be refused")
	}
}
