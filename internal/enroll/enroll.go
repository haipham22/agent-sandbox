// Package enroll implements one-time token enrollment: the owner hands out a
// command containing only the public CA certificate and a short-lived bearer
// token; the agent machine exchanges the token over TLS (no client cert
// needed) for a tar.gz holding a short-lived client certificate and key. The
// listener serves exactly one path, POST /enroll, and never touches the inner
// docker socket — the policy proxy stays the only way into the daemon.
package enroll

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/haipham22/agent-sandbox/internal/pki"
)

const (
	// DefaultTokenTTL is how long a token stays valid.
	DefaultTokenTTL = 5 * time.Minute
	// DefaultCertTTL is how long an enrolled client certificate stays valid.
	DefaultCertTTL = 24 * time.Hour
	// tokenBytes is the entropy of one token (32 bytes → 64 hex chars).
	tokenBytes = 32
	// enrollPath is the only path the listener serves.
	enrollPath = "/enroll"
)

// Options configures the enrollment handler.
type Options struct {
	Store  *pki.Store
	Tokens *Store
	// TokenTTL and CertTTL default to 5 minutes and 24 hours.
	TokenTTL time.Duration
	CertTTL  time.Duration
	// Logger defaults to a no-op logger.
	Logger *zap.SugaredLogger
}

// Store keeps the live enrollment tokens in memory. Tokens are single use:
// Consume marks the first matching request and every later one fails.
type Store struct {
	mu    sync.Mutex
	ttl   time.Duration
	tokns map[string]*tokenEntry
}

type tokenEntry struct {
	expires time.Time
	used    bool
	// label is the optional project tag the owner attached at creation; it
	// becomes the CN suffix (agent-<label>) of the issued certificate.
	label string
}

// NewTokenStore returns an empty token store with the given TTL.
func NewTokenStore(ttl time.Duration) *Store {
	if ttl <= 0 {
		ttl = DefaultTokenTTL
	}
	return &Store{ttl: ttl, tokns: make(map[string]*tokenEntry)}
}

// New mints one token for the given (possibly empty) project label: 32 bytes
// from crypto/rand, hex encoded.
func (s *Store) New(label string) (string, error) {
	raw := make([]byte, tokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("agent-sandbox/enroll: %w", err)
	}
	token := hex.EncodeToString(raw)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(time.Now())
	s.tokns[token] = &tokenEntry{expires: time.Now().Add(s.ttl), label: label}
	return token, nil
}

// Consume reports whether token is live, atomically marking it used: the
// first matching request wins, every later one loses. It returns the label
// the token was created with. Comparison is constant-time per entry so
// timing does not leak the token.
func (s *Store) Consume(token string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.pruneLocked(now)
	for known, e := range s.tokns {
		if e.used || now.After(e.expires) {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(known), []byte(token)) == 1 {
			e.used = true
			return e.label, true
		}
	}
	return "", false
}

// RevokeAll invalidates every outstanding token. Revocation calls it: a
// leaked but not yet used command must not enroll against the fresh CA.
func (s *Store) RevokeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.tokns)
}

// pruneLocked drops expired entries; used ones stay until expiry so their
// reuse keeps answering 403 instead of looking unknown.
func (s *Store) pruneLocked(now time.Time) {
	for k, e := range s.tokns {
		if now.After(e.expires) {
			delete(s.tokns, k)
		}
	}
}

// handler serves POST /enroll and nothing else.
type handler struct {
	store   *pki.Store
	tokens  *Store
	certTTL time.Duration
	log     *zap.SugaredLogger
}

// Handler builds the enrollment HTTP handler.
func Handler(opts Options) http.Handler {
	certTTL := opts.CertTTL
	if certTTL <= 0 {
		certTTL = DefaultCertTTL
	}
	logger := opts.Logger
	if logger == nil {
		logger = zap.NewNop().Sugar()
	}
	return &handler{store: opts.Store, tokens: opts.Tokens, certTTL: certTTL, log: logger}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Exactly one route: anything else is a 404, whatever the method.
	if r.URL.Path != enrollPath || r.Method != http.MethodPost {
		writeJSON(w, http.StatusNotFound, "not found")
		return
	}
	// Drain and cap whatever body accompanies the request.
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 4096))

	label, ok := h.consume(r.Header.Get("Authorization"))
	if !ok {
		writeJSON(w, http.StatusForbidden,
			"enrollment token missing, invalid, expired or already used — ask for a fresh command")
		return
	}
	cn := "agent"
	if label != "" {
		cn = "agent-" + label
	}
	certPEM, keyPEM, err := h.store.IssueClientCert(h.certTTL, cn)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, "cannot issue the client certificate")
		return
	}
	body, err := tarGz(certPEM, keyPEM)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, "cannot pack the client certificate")
		return
	}
	// The token itself is never logged.
	h.log.Infow("issued an enrollment client certificate", "cn", cn, "ttl", h.certTTL.String())
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("Content-Disposition", `attachment; filename="agent-sandbox-certs.tgz"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}

// consume checks the "Authorization: Bearer <token>" header and returns the
// token's project label.
func (h *handler) consume(header string) (string, bool) {
	const prefix = "Bearer "
	if len(header) <= len(prefix) || header[:len(prefix)] != prefix {
		return "", false
	}
	return h.tokens.Consume(header[len(prefix):])
}

// tarGz packs cert.pem and key.pem into a gzipped tar stream.
func tarGz(certPEM, keyPEM []byte) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	now := time.Now()
	files := []struct {
		name string
		data []byte
	}{
		{"cert.pem", certPEM},
		{"key.pem", keyPEM},
	}
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name: f.name, Mode: 0o600, Size: int64(len(f.data)), ModTime: now,
			Format: tar.FormatPAX,
		}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(f.data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeJSON(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": "agent-sandbox: " + message})
}
