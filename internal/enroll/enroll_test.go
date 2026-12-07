package enroll

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/haipham22/agent-sandbox/internal/pki"
	"github.com/haipham22/agent-sandbox/internal/policy"
	"github.com/haipham22/agent-sandbox/internal/proxy"
)

// fixture: one pki store shared by the TLS enrollment listener and the real
// mTLS policy proxy — exactly the sandbox wiring.
type fixture struct {
	store     *pki.Store
	tokens    *Store
	handler   http.Handler
	caPEM     []byte
	enrollURL string
	proxyURL  string
}

func newFixture(t *testing.T, tokenTTL time.Duration) *fixture {
	t.Helper()
	log.SetOutput(io.Discard)
	store := pki.NewStore(filepath.Join(t.TempDir(), "pki"))
	if err := store.Ensure("127.0.0.1"); err != nil {
		t.Fatalf("pki Ensure: %v", err)
	}
	tokens := NewTokenStore(tokenTTL)

	// The enrollment listener over TLS; curl talks to this address.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("enroll listen: %v", err)
	}
	enrollSrv := &http.Server{Handler: Handler(Options{Store: store, Tokens: tokens})}
	go func() { _ = enrollSrv.Serve(tls.NewListener(ln, store.EnrollTLSConfig())) }()
	t.Cleanup(func() { _ = ln.Close() })

	// The real policy proxy on the same certificate set, in front of a
	// minimal stand-in inner dockerd.
	sock := filepath.Join(t.TempDir(), "docker.sock")
	inner, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("inner listen: %v", err)
	}
	innerMux := http.NewServeMux()
	innerMux.HandleFunc("/containers/create", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"Id":"x"}`)
	})
	go func() { _ = http.Serve(inner, innerMux) }()
	t.Cleanup(func() { _ = inner.Close() })

	px := proxy.New(proxy.Options{InnerSocket: sock, Policy: policy.DefaultConfig()})
	apiLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	apiSrv := &http.Server{Handler: px}
	go func() { _ = apiSrv.Serve(tls.NewListener(apiLn, store.TLSConfig())) }()
	t.Cleanup(func() { _ = apiLn.Close() })

	ca, _, _, err := store.ClientPEMs()
	if err != nil {
		t.Fatalf("ClientPEMs: %v", err)
	}
	return &fixture{
		store:     store,
		tokens:    tokens,
		handler:   Handler(Options{Store: store, Tokens: tokens}),
		caPEM:     ca,
		enrollURL: "https://" + ln.Addr().String(),
		proxyURL:  "https://" + apiLnAddr(apiLn),
	}
}

func apiLnAddr(ln net.Listener) string { return ln.Addr().String() }

// postEnroll posts to the TLS enrollment endpoint with an optional token.
func postEnroll(t *testing.T, f *fixture, url, token string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := clientTrusting(t, f.caPEM).Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	return resp
}

// clientTrusting trusts only the sandbox CA — what a docker context does.
func clientTrusting(t *testing.T, caPEM []byte) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("cannot parse CA pem")
	}
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}}
}

// --- endpoint behaviour ---

func TestWrongOrMissingTokenRejected(t *testing.T) {
	f := newFixture(t, DefaultTokenTTL)

	for name, token := range map[string]string{
		"missing": "",
		"wrong":   "deadbeef",
		"garbage": "Bearer-less string",
	} {
		resp := postEnroll(t, f, f.enrollURL+"/enroll", token)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s token: status %d, want 403 (%s)", name, resp.StatusCode, body)
		}
	}
	// A "Bearer"-less header is also a 403.
	req, _ := http.NewRequest(http.MethodPost, f.enrollURL+"/enroll", nil)
	req.Header.Set("Authorization", "Basic abc")
	resp, err := clientTrusting(t, f.caPEM).Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("basic auth header: status %d, want 403", resp.StatusCode)
	}
}

func TestValidTokenYieldsWorkingCertPair(t *testing.T) {
	f := newFixture(t, DefaultTokenTTL)

	token, err := f.tokens.New("")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	resp := postEnroll(t, f, f.enrollURL+"/enroll", token)
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}

	certPEM, keyPEM := untar(t, body)
	client := clientWithPair(t, f.caPEM, certPEM, keyPEM)

	// The enrolled pair authenticates against the real mTLS proxy.
	createBody := bytes.NewBufferString(`{"Image":"nginx"}`)
	apiResp, err := client.Post(f.proxyURL+"/containers/create", "application/json", createBody)
	if err != nil {
		t.Fatalf("proxy call: %v", err)
	}
	_ = apiResp.Body.Close()
	if apiResp.StatusCode != http.StatusCreated {
		t.Errorf("proxy status %d, want 201", apiResp.StatusCode)
	}

	// And the pair is short-lived: ~24h, not the 5-year default.
	cert, err := certFromPEM(certPEM)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	life := cert.NotAfter.Sub(cert.NotBefore)
	if life < 23*time.Hour || life > 25*time.Hour {
		t.Errorf("enrolled cert lifetime = %v, want ~24h", life)
	}
}

func TestTokenReuseRejected(t *testing.T) {
	f := newFixture(t, DefaultTokenTTL)
	token, err := f.tokens.New("")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	first := postEnroll(t, f, f.enrollURL+"/enroll", token)
	_ = first.Body.Close()
	if first.StatusCode != http.StatusOK {
		t.Fatalf("first use: status %d", first.StatusCode)
	}
	second := postEnroll(t, f, f.enrollURL+"/enroll", token)
	_ = second.Body.Close()
	if second.StatusCode != http.StatusForbidden {
		t.Errorf("reused token: status %d, want 403", second.StatusCode)
	}
}

func TestExpiredTokenRejected(t *testing.T) {
	f := newFixture(t, time.Millisecond) // tokens die immediately
	token, err := f.tokens.New("")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	resp := postEnroll(t, f, f.enrollURL+"/enroll", token)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("expired token: status %d, want 403", resp.StatusCode)
	}
}

func TestLabelBecomesCertCN(t *testing.T) {
	f := newFixture(t, DefaultTokenTTL)

	token, err := f.tokens.New("proj-1")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	resp := postEnroll(t, f, f.enrollURL+"/enroll", token)
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	certPEM, _ := untar(t, body)
	cert, err := certFromPEM(certPEM)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	if cert.Subject.CommonName != "agent-proj-1" {
		t.Errorf("CN = %q, want agent-proj-1", cert.Subject.CommonName)
	}
}

func TestOnlyEnrollPathExists(t *testing.T) {
	f := newFixture(t, DefaultTokenTTL)

	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/enroll"},
		{http.MethodPost, "/other"},
		{http.MethodGet, "/containers/json"},
		{http.MethodPost, "/enroll/extra"},
	} {
		req, _ := http.NewRequest(tc.method, f.enrollURL+tc.path, nil)
		resp, err := clientTrusting(t, f.caPEM).Do(req)
		if err != nil {
			t.Fatalf("do %s %s: %v", tc.method, tc.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s %s: status %d, want 404", tc.method, tc.path, resp.StatusCode)
		}
	}
}

// --- helpers ---

func untar(t *testing.T, body []byte) (certPEM, keyPEM []byte) {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("gzip: %v", err)
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar: %v", err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read %s: %v", hdr.Name, err)
		}
		switch hdr.Name {
		case "cert.pem":
			certPEM = data
		case "key.pem":
			keyPEM = data
		}
	}
	if certPEM == nil || keyPEM == nil {
		t.Fatal("tar archive misses cert.pem or key.pem")
	}
	return certPEM, keyPEM
}

func clientWithPair(t *testing.T, caPEM, certPEM, keyPEM []byte) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("cannot parse CA pem")
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("key pair: %v", err)
	}
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs: pool, Certificates: []tls.Certificate{pair},
			ServerName: "localhost", MinVersion: tls.VersionTLS13,
		},
	}}
}

func certFromPEM(certPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("no CERTIFICATE block")
	}
	return x509.ParseCertificate(block.Bytes)
}
