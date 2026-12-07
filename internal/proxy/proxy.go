// Package proxy fronts the inner dockerd: an mTLS server (client cert
// required) that runs every request through policy.Check before reversing it
// onto the inner unix socket. JSON bodies of the dangerous endpoints
// (create/update/exec/volume create) are buffered and inspected, then replayed
// to upstream; everything else — build contexts, attach/exec/logs streams,
// events — is streamed untouched. httputil.ReverseProxy handles the Upgrade
// handshake for attach and exec streams.
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/haipham22/agent-sandbox/internal/policy"
)

// Options configures the proxy handler.
type Options struct {
	InnerSocket string
	Policy      policy.Config
	// LogOutput receives one JSON line per request; nil disables logging.
	LogOutput io.Writer
}

// Server is the mTLS policy proxy. Mount it behind a tls.Listener; the TLS
// configuration comes from the pki store so rotations are picked up hot.
type Server struct {
	policy policy.Config
	rp     *httputil.ReverseProxy
	logMu  sync.Mutex
	logOut io.Writer
	denyMu sync.Mutex
	denies []DenyEntry
	connMu sync.Mutex
	conns  map[string]*Connection
}

// New builds a proxy Server.
func New(opts Options) *Server {
	s := &Server{policy: opts.Policy, logOut: opts.LogOutput, conns: make(map[string]*Connection)}
	if s.policy.PortMin == 0 || s.policy.MaxBody <= 0 {
		def := policy.DefaultConfig()
		if s.policy.PortMin == 0 {
			s.policy.PortMin, s.policy.PortMax = def.PortMin, def.PortMax
		}
		if s.policy.MaxBody <= 0 {
			s.policy.MaxBody = def.MaxBody
		}
	}
	s.rp = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(&url.URL{Scheme: "http", Host: "docker"})
			pr.Out.Host = ""
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", opts.InnerSocket)
			},
		},
		FlushInterval: 100 * time.Millisecond,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			writeJSON(w, http.StatusBadGateway,
				"agent-sandbox: the inner Docker daemon is not reachable — the sandbox is restarting")
			s.logEntry(r, "error", err.Error(), "", 502)
		},
	}
	return s
}

// ServeHTTP applies the policy, then reverses the request to the inner
// dockerd.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Who is talking to us: allowed and denied requests both count.
	s.recordConn(r)

	path := policy.NormalizePath(r.URL.Path)

	var body []byte
	if inspectsBody(r.Method, path) {
		var err error
		var denyReason string
		body, denyReason, err = readBody(r, s.policy.MaxBody)
		if err != nil || denyReason != "" {
			reason := "the request body could not be inspected"
			if denyReason != "" {
				reason = denyReason
			}
			writeJSON(w, http.StatusForbidden, "agent-sandbox: "+reason)
			s.logEntry(r, "deny", reason, "", 403)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}

	decision := s.policy.Check(r.Method, path, r.URL.Query(), body)
	if decision.Deny {
		writeJSON(w, http.StatusForbidden, decision.Reason)
		s.logEntry(r, "deny", decision.Reason, imageFromBody(body), 403)
		return
	}

	rec := &statusRecorder{ResponseWriter: w}
	s.rp.ServeHTTP(rec, r)
	s.logEntry(r, "allow", "", imageFromBody(body), rec.status)
}

// inspectsBody reports whether this endpoint's JSON body is one policy needs
// to read. Everything else (notably POST /build with its tar stream) is
// forwarded untouched.
func inspectsBody(method, path string) bool {
	if method != http.MethodPost {
		return false
	}
	switch path {
	case "/containers/create", "/volumes/create":
		return true
	}
	return isContainersSubresource(path, "update") || isContainersSubresource(path, "exec")
}

func isContainersSubresource(path, name string) bool {
	if !strings.HasPrefix(path, "/containers/") {
		return false
	}
	_, rest, _ := strings.Cut(path[len("/containers/"):], "/")
	return rest == name
}

func readBody(r *http.Request, max int) ([]byte, string, error) {
	if r.ContentLength > int64(max) {
		return nil, fmt.Sprintf("the request body is larger than the inspected limit (%d bytes)",
			max), nil
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, int64(max)+1))
	if err != nil {
		return nil, "", err
	}
	if len(data) > max {
		return nil, fmt.Sprintf("the request body is larger than the inspected limit (%d bytes)",
			max), nil
	}
	return data, "", nil
}

func imageFromBody(body []byte) string {
	var probe struct {
		Image string `json:"Image"`
	}
	if json.Unmarshal(body, &probe) == nil {
		return probe.Image
	}
	return ""
}

func writeJSON(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	// If the client is gone there is nothing left to report the error to.
	_ = json.NewEncoder(w).Encode(map[string]string{"message": message})
}

// logEntry writes one JSON line: time, method, path, client CN, decision, and
// for denies the reason; for create/update the image. Build args and env are
// never logged.
func (s *Server) logEntry(r *http.Request, decision, reason, image string, status int) {
	if decision == "deny" {
		s.recordDeny(DenyEntry{
			Time:   time.Now().UTC(),
			Method: r.Method,
			Path:   r.URL.Path,
			CN:     clientCN(r),
			Reason: reason,
			Image:  image,
		})
	}
	if s.logOut == nil {
		return
	}
	level := "INFO"
	if decision != "allow" {
		level = "WARN" // denies and upstream errors stand out
	}
	e := logLine{
		Time:     time.Now().UTC().Format(time.RFC3339Nano),
		Level:    level,
		Msg:      "api request",
		Method:   r.Method,
		Path:     r.URL.Path,
		CN:       clientCN(r),
		Decision: decision,
		Reason:   reason,
		Image:    image,
		Status:   status,
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	s.logMu.Lock()
	defer s.logMu.Unlock()
	// An access-log sink that cannot take the line is not worth failing (or
	// denying) the request over.
	_, _ = s.logOut.Write(append(b, '\n'))
}

// logLine has the same shape as every other sandboxd log line (log/slog's
// JSON layout: time, level, msg, then fields).
type logLine struct {
	Time     string `json:"time"`
	Level    string `json:"level"`
	Msg      string `json:"msg"`
	Method   string `json:"method"`
	Path     string `json:"path"`
	CN       string `json:"cn,omitempty"`
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
	Image    string `json:"image,omitempty"`
	Status   int    `json:"status,omitempty"`
}

// cnKey carries the identity of an in-process caller (the MCP server), which
// has no TLS peer certificate of its own.
type cnKey struct{}

// WithClientCN marks a request built in-process (by the MCP server) with the
// identity it acts for, so policy logs, the deny log and the connection log
// attribute it like a TLS client.
func WithClientCN(ctx context.Context, cn string) context.Context {
	return context.WithValue(ctx, cnKey{}, cn)
}

func clientCN(r *http.Request) string {
	if cn, ok := r.Context().Value(cnKey{}).(string); ok {
		return cn
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	return r.TLS.PeerCertificates[0].Subject.CommonName
}

// statusRecorder captures the upstream status for the access log without
// interfering with hijacked upgrade connections or streamed responses.
type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (s *statusRecorder) WriteHeader(code int) {
	if !s.wroteHeader {
		s.status = code
		s.wroteHeader = true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if !s.wroteHeader {
		s.WriteHeader(http.StatusOK)
	}
	return s.ResponseWriter.Write(b)
}

// Flush forwards to the underlying flusher so logs -f and events stream.
func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack lets ReverseProxy take over the connection for attach/exec streams.
func (s *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := s.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("agent-sandbox/proxy: response writer does not support hijacking")
	}
	return h.Hijack()
}
