// Package mcpserver serves the sandbox as an MCP server over Streamable HTTP,
// so an agent machine only plugs in a URL (claude mcp add --transport http)
// and runs nothing locally. Only the subset an MCP client needs is
// implemented, with the standard library: initialize, ping, tools/list,
// tools/call, session ids, DELETE to end a session.
//
// Security model: the listener is plain HTTP on the LAN (the owner's choice:
// the agent machine installs no CA). A session starts locked and is unlocked
// by a one-time token — sent as "Authorization: Bearer" at initialize or
// passed to the connect tool. Every Docker call a tool makes is a request
// replayed in-process through the mTLS policy proxy's handler, so the same
// policy, deny log and connection log apply as for the docker CLI.
package mcpserver

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/haipham22/agent-sandbox/internal/enroll"
)

const (
	// DefaultIdleTTL ends a session nobody used for this long.
	DefaultIdleTTL = 12 * time.Hour
	// DefaultMaxTTL caps a session's life, like an enrolled certificate.
	DefaultMaxTTL = 24 * time.Hour
	// maxRequestBody bounds one JSON-RPC message (build_image carries files).
	maxRequestBody = 16 << 20

	sessionHeader = "Mcp-Session-Id"
	latestVersion = "2025-06-18"
)

var supportedVersions = map[string]bool{"2025-06-18": true, "2025-03-26": true, "2024-11-05": true}

// Options configures the MCP server.
type Options struct {
	// Name is the sandbox name (the MCP server name agents see).
	Name string
	// Version is reported in serverInfo.
	Version string
	// Tokens is the one-time token store shared with the enrollment flow.
	Tokens *enroll.Store
	// Persistent holds the long-lived access tokens (checked first); nil in
	// older setups.
	Persistent *enroll.PersistentStore
	// Docker is the policy proxy's handler; tools replay Docker Engine API
	// requests through it in-process.
	Docker http.Handler
	// HostIP returns the LAN IP published apps are reachable at.
	HostIP func() string
	// APIPort is the mTLS policy proxy port (compose is run inside the
	// container against it, with the sandbox's own client certificate).
	APIPort int
	// CertDir holds the sandbox's ca/client pem files for compose.
	CertDir string
	// PortMin/PortMax is the host port range containers may publish.
	PortMin, PortMax int
	// IdleTTL and MaxTTL default to DefaultIdleTTL and DefaultMaxTTL.
	IdleTTL, MaxTTL time.Duration
	// Logger defaults to a no-op logger.
	Logger *zap.SugaredLogger
}

// Server is the MCP HTTP handler. Mount it at /mcp.
type Server struct {
	opts     Options
	sessions *sessionStore
	tools    []tool
}

// New builds the MCP server.
func New(opts Options) *Server {
	if opts.IdleTTL <= 0 {
		opts.IdleTTL = DefaultIdleTTL
	}
	if opts.MaxTTL <= 0 {
		opts.MaxTTL = DefaultMaxTTL
	}
	if opts.Logger == nil {
		opts.Logger = zap.NewNop().Sugar()
	}
	if opts.HostIP == nil {
		opts.HostIP = func() string { return "127.0.0.1" }
	}
	s := &Server{opts: opts, sessions: newSessionStore(opts.IdleTTL, opts.MaxTTL)}
	s.tools = s.toolset()
	return s
}

// RevokeAll ends every MCP session. The owner's revoke calls it together with
// the token store's RevokeAll.
func (s *Server) RevokeAll() { s.sessions.revokeAll() }

// authenticate resolves a presented token to a project label: long-lived
// access tokens first, then a one-time enrollment token.
func (s *Server) authenticate(token string) (string, bool) {
	if s.opts.Persistent != nil {
		if label, ok := s.opts.Persistent.Authenticate(token); ok {
			return label, true
		}
	}
	if s.opts.Tokens != nil {
		return s.opts.Tokens.Consume(token)
	}
	return "", false
}

// RevokeByLabel ends the sessions of one project — its access token was
// revoked individually.
func (s *Server) RevokeByLabel(label string) { s.sessions.revokeByLabel(label) }

// ActiveSessions counts unlocked sessions (for the status panel).
func (s *Server) ActiveSessions() int { return s.sessions.unlockedCount() }

// SessionsByLabel counts active unlocked sessions per project label.
func (s *Server) SessionsByLabel() map[string]int { return s.sessions.byLabel() }

// ServeHTTP implements the Streamable HTTP transport (JSON responses only).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Browsers send Origin; MCP clients do not. Refusing it shuts out DNS
	// rebinding from a web page on the owner's LAN.
	if r.Header.Get("Origin") != "" {
		httpError(w, http.StatusForbidden, "browser requests are not accepted")
		return
	}
	switch r.Method {
	case http.MethodPost:
		s.post(w, r)
	case http.MethodDelete:
		if id := r.Header.Get(sessionHeader); id != "" {
			s.sessions.remove(id)
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		// No server-initiated stream: GET is not offered.
		w.Header().Set("Allow", "POST, DELETE")
		httpError(w, http.StatusMethodNotAllowed, "use POST")
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (s *Server) post(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
	if err != nil || len(body) > maxRequestBody {
		httpError(w, http.StatusRequestEntityTooLarge, "request too large or unreadable")
		return
	}
	trimmed := bytes.TrimSpace(body)
	batch := len(trimmed) > 0 && trimmed[0] == '['
	var reqs []rpcRequest
	if batch {
		err = json.Unmarshal(trimmed, &reqs)
	} else {
		var one rpcRequest
		err = json.Unmarshal(trimmed, &one)
		reqs = []rpcRequest{one}
	}
	if err != nil || len(reqs) == 0 {
		writeJSON(w, http.StatusBadRequest, rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"),
			Error: &rpcError{Code: -32700, Message: "parse error"}})
		return
	}

	var sess *session
	for _, rq := range reqs {
		if rq.Method == "initialize" {
			sess, err = s.initSession(r)
			if err != nil {
				httpError(w, http.StatusInternalServerError, "cannot create a session")
				return
			}
			w.Header().Set(sessionHeader, sess.id)
		}
	}
	if sess == nil {
		id := r.Header.Get(sessionHeader)
		if id == "" {
			httpError(w, http.StatusBadRequest, "missing "+sessionHeader+": send initialize first")
			return
		}
		if sess = s.sessions.get(id); sess == nil {
			// Unknown, expired or revoked: the client must re-initialize.
			httpError(w, http.StatusNotFound, "session expired or revoked — reconnect with a fresh token")
			return
		}
	}

	var out []rpcResponse
	for _, rq := range reqs {
		if len(rq.ID) == 0 { // notification: no response
			continue
		}
		out = append(out, s.dispatch(r, sess, rq))
	}
	switch {
	case len(out) == 0:
		w.WriteHeader(http.StatusAccepted)
	case batch:
		writeJSON(w, http.StatusOK, out)
	default:
		writeJSON(w, http.StatusOK, out[0])
	}
}

// initSession creates a session; a Bearer token in the request unlocks it
// right away (the .mcp.json path). A stale token leaves it locked with a hint
// instead of failing the connection, so pasting a token still works.
func (s *Server) initSession(r *http.Request) (*session, error) {
	sess, err := s.sessions.create(clientIP(r))
	if err != nil {
		return nil, err
	}
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && strings.TrimSpace(tok) != "" {
		if label, ok := s.authenticate(strings.TrimSpace(tok)); ok {
			s.sessions.update(sess, func(x *session) { x.unlocked, x.label = true, label })
			s.opts.Logger.Infow("mcp session unlocked", "via", "authorization header", "cn", sess.cn(), "remote", sess.remote)
		} else {
			s.sessions.update(sess, func(x *session) {
				x.authHint = "the token in your MCP configuration's Authorization header is invalid, expired or already used"
			})
		}
	}
	return sess, nil
}

func (s *Server) dispatch(r *http.Request, sess *session, rq rpcRequest) rpcResponse {
	resp := rpcResponse{JSONRPC: "2.0", ID: rq.ID}
	switch rq.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(rq.Params, &p)
		v := p.ProtocolVersion
		if !supportedVersions[v] {
			v = latestVersion
		}
		resp.Result = map[string]any{
			"protocolVersion": v,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "agent-sandbox", "title": "agent-sandbox (" + s.opts.Name + ")", "version": s.opts.Version},
			"instructions":    s.instructions(),
		}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		list := make([]map[string]any, 0, len(s.tools))
		for _, t := range s.tools {
			list = append(list, map[string]any{"name": t.name, "description": t.description, "inputSchema": t.schema})
		}
		resp.Result = map[string]any{"tools": list}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(rq.Params, &p); err != nil {
			resp.Error = &rpcError{Code: -32602, Message: "invalid params"}
			break
		}
		resp.Result = s.callTool(r, sess, p.Name, p.Arguments)
	default:
		resp.Error = &rpcError{Code: -32601, Message: "method not found: " + rq.Method}
	}
	return resp
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func httpError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"message": "agent-sandbox: " + msg})
}
