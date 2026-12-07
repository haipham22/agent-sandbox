// Package ui serves the owner's web UI: one static page (vanilla htmx +
// Alpine.js + Tailwind, all vendored and embedded) backed by small
// server-rendered HTML fragment endpoints. The UI is the owner's local page —
// it talks to the inner dockerd unix socket directly, without the policy
// proxy, and it can manage the certificate set:
//
//	GET  /                  the page (static/ via go:embed)
//	GET  /api/status        status fragment (dockerd, host IP, counts, disk, denies)
//	GET  /api/connect       connection command fragment (format=agent|shell|powershell)
//	POST /api/hostip        validate + set the host IP, reissue the server cert
//	POST /api/revoke        rotate the certificate set; old commands stop working
//	POST /api/clean         prune containers/networks/images/volumes inside
//	GET  /api/denylog       the proxy's recent deny entries as table rows
//
// Success responses are HTML fragments swapped by htmx (an update to
// /api/hostip, /api/revoke and /api/clean also carries an out-of-band status
// refresh and an HX-Trigger event so the open connect tab reloads); errors are
// JSON {"message": ...} which the page shows via the htmx:responseError hook.
// The UI has no login: it is meant to be published on 127.0.0.1 only.
package ui

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"io/fs"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/haipham22/agent-sandbox/internal/connect"
	"github.com/haipham22/agent-sandbox/internal/enroll"
	"github.com/haipham22/agent-sandbox/internal/pki"
	"github.com/haipham22/agent-sandbox/internal/proxy"
)

//go:embed static
var staticFiles embed.FS

//go:embed templates
var templateFiles embed.FS

// Options configures the UI handler.
type Options struct {
	Name    string
	HostIP  string // initial LAN IP (SANDBOX_HOST_IP); the UI can change it
	Port    int    // mTLS API port the connect commands point at
	PortMin int
	PortMax int

	// Store is the certificate store: the UI reissues the server cert when the
	// owner changes the host IP and rotates the whole set on revoke. serve has
	// already Ensure()d it before the UI starts.
	Store *pki.Store

	// InnerSocket is the inner dockerd unix socket the UI talks to directly.
	InnerSocket string

	// DenyLog returns the proxy's recent deny entries, newest first.
	DenyLog func() []proxy.DenyEntry

	// RecentConnections returns the proxy's recent API clients, most recently
	// active first.
	RecentConnections func() []proxy.Connection

	// Tokens mints the one-time enrollment tokens the default connect
	// command carries. Nil disables the token flow (and the button).
	Tokens *enroll.Store

	// EnrollPort is the TLS enrollment port the token command exchanges the
	// token on.
	EnrollPort int

	// MCPPort is the port of the MCP server the agent machine plugs in.
	MCPPort int

	// HostIPCandidates are the LAN IPs the host is connected on (detected by
	// the launcher on the host — the container cannot see them), offered as
	// one-click choices next to the host-IP field.
	HostIPCandidates []HostIPCandidate

	// MCP ends every MCP session on revoke and answers session counts. Nil
	// when the MCP server is off.
	MCP interface {
		RevokeAll()
		RevokeByLabel(label string)
		SessionsByLabel() map[string]int
	}

	// Persistent holds the long-lived access tokens (hashed on disk). Nil
	// disables the Access-tokens section.
	Persistent *enroll.PersistentStore

	// Logger defaults to a no-op logger.
	Logger *zap.SugaredLogger
}

// HostIPCandidate is one LAN address of the host and the interface it is on.
type HostIPCandidate struct {
	IP        string
	Interface string
}

// ParseHostIPCandidates reads "ip=interface,ip=interface" (as the launcher
// writes SANDBOX_HOST_IP_CANDIDATES); invalid IPs are dropped.
func ParseHostIPCandidates(s string) []HostIPCandidate {
	var out []HostIPCandidate
	for _, part := range strings.Split(s, ",") {
		ip, iface, _ := strings.Cut(strings.TrimSpace(part), "=")
		if parsed := net.ParseIP(strings.TrimSpace(ip)); parsed != nil {
			out = append(out, HostIPCandidate{IP: parsed.String(), Interface: strings.TrimSpace(iface)})
		}
	}
	return out
}

// hostIPChoice is one button of the host-IP picker.
type hostIPChoice struct {
	IP        string
	Interface string
	Current   bool
}

// handler serves the static page and the fragment endpoints.
type handler struct {
	opts    Options
	tpl     *template.Template
	ip      atomic.Pointer[string]
	docker  *dockerClient
	cleanMu sync.Mutex // prunes are not concurrency-safe: one at a time
}

// Handler builds the UI handler.
func Handler(opts Options) http.Handler {
	if opts.Logger == nil {
		opts.Logger = zap.NewNop().Sugar()
	}
	h := &handler{
		opts:   opts,
		tpl:    template.Must(template.ParseFS(templateFiles, "templates/*.tmpl")),
		docker: newDockerClient(opts.InnerSocket),
	}

	// Seed the host IP: env first, else the first non-loopback SAN still in
	// the server cert, so a UI-set IP survives container restarts.
	initIP := opts.HostIP
	if initIP == "" {
		initIP = opts.Store.HostIP()
	}
	h.ip.Store(&initIP)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", h.index)
	mux.HandleFunc("GET /api/status", h.status)
	mux.HandleFunc("GET /api/connect", h.connectCmd)
	mux.HandleFunc("POST /api/hostip", h.hostIP)
	mux.HandleFunc("POST /api/connect/token", h.connectToken)
	mux.HandleFunc("POST /api/revoke", h.revoke)
	mux.HandleFunc("POST /api/clean", h.clean)
	mux.HandleFunc("GET /api/denylog", h.denylog)
	mux.HandleFunc("GET /api/connections", h.connections)
	mux.HandleFunc("GET /api/hostips", h.hostIPChoices)
	mux.HandleFunc("GET /api/containers", h.containers)
	mux.HandleFunc("POST /api/containers/{id}/{action}", h.containerAction)
	mux.HandleFunc("DELETE /api/containers/{id}", h.containerRemove)
	mux.HandleFunc("GET /api/containers/{id}/logs", h.containerLogs)
	mux.HandleFunc("GET /api/containers/{id}/stats", h.containerStats)
	mux.HandleFunc("GET /api/tokens", h.tokensList)
	mux.HandleFunc("POST /api/tokens", h.tokenCreate)
	mux.HandleFunc("DELETE /api/tokens", h.tokenRevoke)
	// app.js and the vendored libraries live under /static/; anything else is
	// a 404.
	mux.Handle("/static/", http.StripPrefix("/static/",
		http.FileServerFS(mustSubFS(staticFiles, "static"))))
	return guard(mux, opts.Logger)
}

// index serves the embedded single page.
func (h *handler) index(w http.ResponseWriter, r *http.Request) {
	data, err := fs.ReadFile(mustSubFS(staticFiles, "static"), "index.html")
	if err != nil {
		// The //go:embed path is compile-time fixed; a miss here is a bug.
		panic("agent-sandbox/ui: embedded index.html missing: " + err.Error())
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

// mustSubFS unwraps an embedded subdirectory.
func mustSubFS(fsys embed.FS, dir string) fs.FS {
	sub, err := fs.Sub(fsys, dir)
	if err != nil {
		// A //go:embed path is fixed at compile time; reaching here means the
		// program was assembled wrong, not that a request failed.
		panic("agent-sandbox/ui: embedded " + dir + "/ missing: " + err.Error())
	}
	return sub
}

// render writes one template as an htmx fragment.
func (h *handler) render(w http.ResponseWriter, code int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	// A reader that vanished mid-swap cannot be told about the write error.
	_ = h.tpl.ExecuteTemplate(w, name, data)
}

// fail answers with the JSON error shape the page's htmx:responseError hook
// displays next to the action that failed.
func fail(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": "agent-sandbox: " + message})
}

// fmtBytes renders a byte count the way `docker system df` readers expect.
func fmtBytes(n int64) string {
	if n < 1024 {
		return strconv.FormatInt(n, 10) + " B"
	}
	div, exp := int64(1024), 0
	for x := n / 1024; x >= 1024; x /= 1024 {
		div *= 1024
		exp++
	}
	units := "KMGTPE"
	return strconv.FormatFloat(float64(n)/float64(div), 'f', 1, 64) + " " + units[exp:exp+1] + "B"
}

// --- views ---

type statusView struct {
	DockerdUp      bool
	HostIP         string
	CoversHostIP   bool
	Containers     int
	Images         int
	DiskTotal      string
	DiskImages     string
	DiskContainers string
	DiskVolumes    string
	Denied         int
	IPMismatch     bool
	SuggestedIP    string
}

type msgView struct {
	Key string
	Err bool
	// Parameters the page's dictionary substitutes into the message.
	IP, Size, C, I, V, N, Name string
}

type denyRow struct {
	Time   string
	Method string
	CN     string
	Path   string
	Image  string
	Reason string
}

// connRow is one recent API client in the connections fragment.
type connRow struct {
	CN       string
	Remote   string
	First    string
	Last     string
	Requests int64
}

// mcpView backs the MCP fragment: the single setup command (fetch certs +
// register with Claude Code), the mcpServers JSON for file-configured
// clients, and the agent prompt carrying the same token.
type mcpView struct {
	Token  string // pasted into the session (connect tool)
	Setup  string // one-time `claude mcp add --transport http …`
	Config string // .mcp.json entry with the token in the Authorization header
	Prompt string
}

// tokenView backs a shell/PowerShell token fragment: the command to run and
// the agent prompt wrapping it, both carrying the same one-time token.
type tokenView struct {
	Cmd    string
	Prompt string
}

// oobData is the combined answer to a mutating action: the action's own
// message plus an out-of-band refresh of the status card.
type oobData struct {
	Msg    msgView
	Status statusView
}

// --- endpoints ---

func (h *handler) status(w http.ResponseWriter, r *http.Request) {
	ip := h.hostIPValue()
	info, err := h.opts.Store.Status(ip)
	if err != nil {
		h.opts.Logger.Errorw("read certificate status", "error", err)
		fail(w, http.StatusInternalServerError, "cannot read the certificate store")
		return
	}

	st := h.docker.status(r.Context())
	denied := 0
	if h.opts.DenyLog != nil {
		denied = len(h.opts.DenyLog())
	}

	var total int64
	if st.Up {
		total = st.Usage.ImageBytes + st.Usage.ContainerBytes + st.Usage.VolumeBytes
	}
	view := statusView{
		DockerdUp:      st.Up,
		HostIP:         ip,
		CoversHostIP:   info.CoversHostIP,
		Containers:     st.Containers,
		Images:         st.Images,
		DiskTotal:      fmtBytes(total),
		DiskImages:     fmtBytes(st.Usage.ImageBytes),
		DiskContainers: fmtBytes(st.Usage.ContainerBytes),
		DiskVolumes:    fmtBytes(st.Usage.VolumeBytes),
		Denied:         denied,
		IPMismatch:     !info.CoversHostIP && ip != "",
		SuggestedIP:    h.suggestion(r.Context()),
	}
	h.render(w, http.StatusOK, "status", view)
}

// --- API: access tokens (long-lived, per project) ---

// tokenRow is one row of the access-token table.
type tokenRow struct {
	Label      string
	Prefix     string
	ExpiresAt  string // RFC3339, empty when the token never expires
	Forever    bool
	Expired    bool
	Revoked    bool   // always false: revoked rows are pruned from the list
	LastUsedAt string // RFC3339, empty when never used
	Used       bool
	Sessions   int
}

// sessionsFor counts active MCP sessions for a label via the MCP controller.
func (h *handler) sessionsFor(label string) int {
	if h.opts.MCP == nil {
		return 0
	}
	return h.opts.MCP.SessionsByLabel()["mcp-"+label]
}

func (h *handler) tokensList(w http.ResponseWriter, _ *http.Request) {
	h.render(w, http.StatusOK, "tokens", h.tokenRows())
}

// tokenCreate mints a long-lived access token: the full token is returned
// exactly once, everything on disk afterwards is a hash.
func (h *handler) tokenCreate(w http.ResponseWriter, r *http.Request) {
	if h.opts.Persistent == nil {
		fail(w, http.StatusServiceUnavailable, "persistent tokens are not available in this setup")
		return
	}
	var body struct {
		Label   string `json:"label"`
		Expires string `json:"expires"` // 1w | 1m | 3m | 1y | forever | YYYY-MM-DD
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		fail(w, http.StatusBadRequest, `send {"label": "web", "expires": "1m"} as JSON`)
		return
	}
	label := strings.TrimSpace(body.Label)
	if label == "" {
		fail(w, http.StatusBadRequest, "a project label is required")
		return
	}
	if !labelPattern.MatchString(label) {
		fail(w, http.StatusBadRequest, "label must be letters, digits or dashes, at most 32 characters")
		return
	}
	var lifetime time.Duration
	switch body.Expires {
	case "forever":
		lifetime = 0
	case "", "1w", "1m", "3m", "1y":
		lifetime, _ = enroll.LifetimeFor(body.Expires)
	default: // a custom date
		until, err := parseExpiry(body.Expires)
		if err != nil {
			fail(w, http.StatusBadRequest, "expires must be 1w, 1m, 3m, 1y, forever, a YYYY-MM-DD date or an RFC3339 time")
			return
		}
		if !until.After(time.Now()) {
			fail(w, http.StatusBadRequest, "the expiry date is in the past")
			return
		}
		lifetime = time.Until(until)
	}
	token, err := h.opts.Persistent.NewPersistent(label, lifetime)
	if err != nil {
		h.opts.Logger.Errorw("mint persistent token", "error", err)
		fail(w, http.StatusInternalServerError, "cannot mint the access token")
		return
	}
	// A new token for an existing label replaces the old one (rotation after
	// a leak): sessions opened with the old token must end too.
	if h.opts.MCP != nil {
		h.opts.MCP.RevokeByLabel(label)
	}
	ip := h.hostIPValue()
	if ip == "" {
		ip = "127.0.0.1"
	}
	params := connect.Params{Name: h.opts.Name, Host: ip, Port: h.opts.Port,
		MCPPort: h.opts.MCPPort, Label: label, Token: token}
	setup := params.MCPAddCommandWithToken()
	var until string
	if lifetime > 0 {
		until = time.Now().Add(lifetime).Format(time.RFC3339)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"token":     token,
		"label":     label,
		"expiresAt": until,
		"setup":     setup,
		"config":    params.MCPConfigJSON(),
		"url":       params.MCPURL(),
	})
}

func (h *handler) tokenRevoke(w http.ResponseWriter, r *http.Request) {
	label := strings.TrimSpace(r.URL.Query().Get("label"))
	if label == "" {
		fail(w, http.StatusBadRequest, "label is required")
		return
	}
	if h.opts.Persistent == nil {
		fail(w, http.StatusServiceUnavailable, "persistent tokens are not available in this setup")
		return
	}
	changed := h.opts.Persistent.Revoke(label)
	if h.opts.MCP != nil {
		h.opts.MCP.RevokeByLabel(label)
	}
	h.opts.Logger.Infow("revoked an access token", "label", label, "existed", changed)
	h.render(w, http.StatusOK, "tokens", h.tokenRows())
}

func (h *handler) tokenRows() []tokenRow {
	rows := []tokenRow{}
	if h.opts.Persistent == nil {
		return rows
	}
	for _, e := range h.opts.Persistent.List() {
		rows = append(rows, tokenRow{
			Label: e.Label, Prefix: e.Prefix, ExpiresAt: rfc3339(e.ExpiresAt),
			Forever: e.ExpiresAt.IsZero(), Expired: e.Expired,
			LastUsedAt: rfc3339(e.LastUsedAt), Used: !e.LastUsedAt.IsZero(),
			Sessions: h.sessionsFor(e.Label),
		})
	}
	return rows
}

// parseExpiry reads a custom expiry. The owner page sends an RFC3339 instant
// (the end of the chosen day in the owner's own time zone); the CLI may send a
// bare YYYY-MM-DD, which means "usable through that whole day" in the
// sandbox's time zone — not its first second.
func parseExpiry(v string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	day, err := time.ParseInLocation("2006-01-02", v, time.Local)
	if err != nil {
		return time.Time{}, err
	}
	return day.AddDate(0, 0, 1).Add(-time.Second), nil
}

// rfc3339 renders t for a <time datetime> attribute the browser can parse;
// the zero time becomes "". Formatting also drops Go's monotonic reading,
// which time.Time's default String() would print ("m=+2592062.77").
func rfc3339(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// --- API: connect ---

func (h *handler) connectCmd(w http.ResponseWriter, r *http.Request) {
	format, err := connect.ParseFormat(r.URL.Query().Get("format"))
	if err != nil || format == connect.FormatAll || format == connect.FormatMCP {
		// "all" is a CLI-only bundle; mcp is a token-flow-only fragment. The
		// advanced direct-embed section covers agent/shell/powershell.
		fail(w, http.StatusBadRequest, "advanced format must be agent, shell or powershell")
		return
	}
	ca, cert, key, err := h.opts.Store.ClientPEMs()
	if err != nil {
		h.opts.Logger.Errorw("read client certificates", "error", err)
		fail(w, http.StatusInternalServerError, "certificate store is not loaded")
		return
	}
	ip := h.hostIPValue()
	if ip == "" {
		ip = "127.0.0.1"
	}
	cmd, err := connect.Params{
		Name:       h.opts.Name,
		Host:       ip,
		Port:       h.opts.Port,
		PortRange:  fmtRange(h.opts.PortMin, h.opts.PortMax),
		CACert:     ca,
		ClientCert: cert,
		ClientKey:  key,
	}.Render(format)
	if err != nil {
		h.opts.Logger.Errorw("render connect command", "format", string(format), "error", err)
		fail(w, http.StatusInternalServerError, "cannot render the command")
		return
	}
	h.render(w, http.StatusOK, "connect", cmd)
}

// --- API: connect (one-time token flow, the default) ---

// connectToken mints a one-time enrollment token and renders the matching
// content: CA certificate plus token, no private key material. The agent
// machine exchanges the token for a short-lived certificate at the enrollment
// listener within the TTL. An optional label (letters/digits/dash, max 32)
// names the issued certificate's CN (agent-<label>) so tenants on a shared
// machine stay distinguishable. Format mcp renders the two-step MCP fragment
// (bootstrap command + mcpServers JSON) instead of a single command.
func (h *handler) connectToken(w http.ResponseWriter, r *http.Request) {
	format, err := connect.ParseFormat(r.URL.Query().Get("format"))
	if err != nil || format == connect.FormatAll {
		fail(w, http.StatusBadRequest, "format must be mcp, agent, shell or powershell")
		return
	}
	label, err := sanitizeLabel(r.URL.Query().Get("label"))
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if h.opts.Tokens == nil {
		fail(w, http.StatusServiceUnavailable, "the token flow is not available in this build")
		return
	}
	token, err := h.opts.Tokens.New(label)
	if err != nil {
		h.opts.Logger.Errorw("mint one-time token", "error", err)
		fail(w, http.StatusInternalServerError, "cannot mint an enrollment token")
		return
	}
	if label != "" {
		h.opts.Logger.Infow("minted a one-time token", "format", string(format), "label", label)
	} else {
		h.opts.Logger.Infow("minted a one-time token", "format", string(format))
	}
	ca, _, _, err := h.opts.Store.ClientPEMs()
	if err != nil {
		h.opts.Logger.Errorw("read CA certificate", "error", err)
		fail(w, http.StatusInternalServerError, "certificate store is not loaded")
		return
	}
	ip := h.hostIPValue()
	if ip == "" {
		ip = "127.0.0.1"
	}
	params := connect.Params{
		Name:       h.opts.Name,
		Host:       ip,
		Port:       h.opts.Port,
		PortRange:  fmtRange(h.opts.PortMin, h.opts.PortMax),
		EnrollPort: h.opts.EnrollPort,
		MCPPort:    h.opts.MCPPort,
		Token:      token,
		Label:      label,
		CACert:     ca,
	}
	prompt, err := params.TokenPrompt(format)
	if err != nil {
		h.opts.Logger.Errorw("render agent prompt", "format", string(format), "error", err)
		fail(w, http.StatusInternalServerError, "cannot render the command")
		return
	}
	if format == connect.FormatMCP {
		view := mcpView{
			Token:  token,
			Setup:  params.MCPAddCommand(),
			Config: params.MCPConfigJSON(),
			Prompt: prompt,
		}
		// The npx launcher asks for JSON to print its banner.
		if strings.Contains(r.Header.Get("Accept"), "application/json") {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"token": view.Token, "setup": view.Setup, "mcpJson": view.Config,
				"prompt": view.Prompt, "url": params.MCPURL(),
			})
			return
		}
		h.render(w, http.StatusOK, "mcp", view)
		return
	}
	cmd, err := params.RenderToken(format)
	if err != nil {
		h.opts.Logger.Errorw("render connect command", "format", string(format), "error", err)
		fail(w, http.StatusInternalServerError, "cannot render the command")
		return
	}
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]string{"command": cmd, "prompt": prompt})
		return
	}
	h.render(w, http.StatusOK, "token", tokenView{Cmd: cmd, Prompt: prompt})
}

// labelPattern is what a project label may contain: letters, digits and
// dashes, at most 32 characters, empty allowed.
var labelPattern = regexp.MustCompile(`^[A-Za-z0-9-]{0,32}$`)

func sanitizeLabel(raw string) (string, error) {
	label := strings.TrimSpace(raw)
	if !labelPattern.MatchString(label) {
		return "", errors.New("label must be letters, digits or dashes, at most 32 characters")
	}
	return label, nil
}

// --- API: host IP ---

// hostIP updates the LAN IP the sandbox is reachable at. It validates the
// input and asks the pki store to cover the new IP: with the same CA still in
// place only the server certificate is reissued, so previously handed-out
// client certificates keep working. The answer is a message fragment plus an
// out-of-band status refresh.
func (h *handler) hostIP(w http.ResponseWriter, r *http.Request) {
	// The page's form posts form-encoded (htmx); scripts may send JSON.
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var raw string
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var body struct {
			IP string `json:"ip"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			fail(w, http.StatusBadRequest, `send {"ip": "1.2.3.4"} as JSON`)
			return
		}
		raw = body.IP
	} else {
		if err := r.ParseForm(); err != nil {
			fail(w, http.StatusBadRequest, "unreadable form")
			return
		}
		raw = r.PostFormValue("ip")
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		fail(w, http.StatusBadRequest, "enter or pick an IP address")
		return
	}
	parsed := net.ParseIP(raw)
	if parsed == nil {
		fail(w, http.StatusBadRequest, strconv.Quote(raw)+" is not a valid IP address")
		return
	}
	ip := parsed.String()
	if err := h.opts.Store.Ensure(ip); err != nil {
		h.opts.Logger.Errorw("reissue server certificate", "ip", ip, "error", err)
		fail(w, http.StatusInternalServerError, "cannot reissue the server certificate")
		return
	}
	h.ip.Store(&ip)

	// The connect tab's format lives on the client; nudge it to reload.
	w.Header().Set("HX-Trigger", `{"sandbox-refresh": true}`)
	h.render(w, http.StatusOK, "oobResponse", oobData{
		Msg:    msgView{Key: "connect.saved"},
		Status: h.statusViewFor(),
	})
}

// --- API: revoke ---

// revoke rotates the certificate authority (and the server and client certs
// with it). Every connection command issued before this call stops working at
// its next handshake; the running proxy picks the new set up within five
// seconds, and the UI's own connect output already reflects the new client
// certificate on its next refresh.
func (h *handler) revoke(w http.ResponseWriter, r *http.Request) {
	// Kill outstanding enrollment tokens first (fail-safe even if the rotate
	// below fails): an unused token from a leaked command would otherwise
	// still enroll — and against the fresh CA.
	if h.opts.Tokens != nil {
		h.opts.Tokens.RevokeAll()
	}
	// MCP sessions hold no certificate, so rotating the CA does not end them:
	// cut them explicitly.
	if h.opts.MCP != nil {
		h.opts.MCP.RevokeAll()
	}
	if err := h.opts.Store.Rotate(h.hostIPValue()); err != nil {
		h.opts.Logger.Errorw("rotate certificates", "error", err)
		fail(w, http.StatusInternalServerError, "cannot rotate the certificates")
		return
	}
	w.Header().Set("HX-Trigger", `{"sandbox-refresh": true}`)
	h.render(w, http.StatusOK, "oobResponse", oobData{
		Msg:    msgView{Key: "revoke.done"},
		Status: h.statusViewFor(),
	})
}

// --- API: clean ---

// clean prunes everything inside the sandbox — the API equivalent of
// `docker system prune -af --volumes`. It never touches the sandbox's own
// state (/var/lib/agent-sandbox) or the host machine.
func (h *handler) clean(w http.ResponseWriter, r *http.Request) {
	if !h.cleanMu.TryLock() {
		fail(w, http.StatusConflict,
			"a cleanup is already running — give it a moment, the status card updates when it finishes")
		return
	}
	defer h.cleanMu.Unlock()
	res, err := h.docker.prune(r.Context())
	if err != nil {
		h.opts.Logger.Errorw("prune sandbox", "error", err)
		fail(w, http.StatusBadGateway,
			"the inner Docker daemon refused the cleanup — is it running?")
		return
	}
	h.render(w, http.StatusOK, "oobResponse", oobData{
		Msg: msgView{
			Key:  "clean.done",
			Size: fmtBytes(res.ContainerBytes + res.ImageBytes + res.VolumeBytes),
			C:    strconv.Itoa(res.ContainersDeleted),
			I:    strconv.Itoa(res.ImagesDeleted),
			V:    strconv.Itoa(res.VolumesDeleted),
			N:    strconv.Itoa(res.NetworksDeleted),
		},
		Status: h.statusViewFor(),
	})
}

// --- API: deny log ---

func (h *handler) denylog(w http.ResponseWriter, r *http.Request) {
	entries := []proxy.DenyEntry{}
	if h.opts.DenyLog != nil {
		entries = h.opts.DenyLog()
	}
	rows := make([]denyRow, 0, len(entries))
	for _, e := range entries {
		rows = append(rows, denyRow{
			Time:   e.Time.UTC().Format(time.RFC3339),
			Method: e.Method,
			CN:     e.CN,
			Path:   e.Path,
			Image:  e.Image,
			Reason: e.Reason,
		})
	}
	h.render(w, http.StatusOK, "denylog", rows)
}

// --- API: recent connections ---

// connections lists the API clients the proxy has seen recently, most
// recently active first.
func (h *handler) connections(w http.ResponseWriter, r *http.Request) {
	conns := []proxy.Connection{}
	if h.opts.RecentConnections != nil {
		conns = h.opts.RecentConnections()
	}
	rows := make([]connRow, 0, len(conns))
	for _, c := range conns {
		rows = append(rows, connRow{
			CN:       c.CN,
			Remote:   c.Remote,
			First:    c.FirstSeen.UTC().Format(time.RFC3339),
			Last:     c.LastSeen.UTC().Format(time.RFC3339),
			Requests: c.Requests,
		})
	}
	h.render(w, http.StatusOK, "connections", rows)
}

// --- helpers ---

// statusViewFor gathers everything the status fragment shows. Errors from the
// inner dockerd degrade to a "not responding" view — the poll retries anyway.
func (h *handler) statusViewFor() statusView {
	ip := h.hostIPValue()
	view := statusView{HostIP: ip}
	if info, err := h.opts.Store.Status(ip); err == nil {
		view.CoversHostIP = info.CoversHostIP
		view.IPMismatch = !info.CoversHostIP && ip != ""
	} else {
		h.opts.Logger.Errorw("read certificate status", "error", err)
	}
	st := h.docker.status(context.Background())
	view.DockerdUp = st.Up
	view.Containers = st.Containers
	view.Images = st.Images
	view.DiskTotal = fmtBytes(st.Usage.ImageBytes + st.Usage.ContainerBytes + st.Usage.VolumeBytes)
	view.DiskImages = fmtBytes(st.Usage.ImageBytes)
	view.DiskContainers = fmtBytes(st.Usage.ContainerBytes)
	view.DiskVolumes = fmtBytes(st.Usage.VolumeBytes)
	if h.opts.DenyLog != nil {
		view.Denied = len(h.opts.DenyLog())
	}
	return view
}

func (h *handler) hostIPValue() string {
	return *h.ip.Load()
}

// hostIPChoices renders the one-click host-IP buttons: every LAN IP the
// launcher detected, plus the IP in use if the owner typed a custom one. The
// one in use is marked; the page fills the field with it.
func (h *handler) hostIPChoices(w http.ResponseWriter, _ *http.Request) {
	current := h.hostIPValue()
	var choices []hostIPChoice
	seen := false
	for _, c := range h.opts.HostIPCandidates {
		choices = append(choices, hostIPChoice{IP: c.IP, Interface: c.Interface, Current: c.IP == current})
		seen = seen || c.IP == current
	}
	if current != "" && !seen {
		choices = append(choices, hostIPChoice{IP: current, Current: true})
	}
	h.render(w, http.StatusOK, "hostips", map[string]any{"Choices": choices, "Current": current})
}

// suggestion is the host.docker.internal hint, shown only when the launcher
// did not hand over the host's real LAN IPs: that gateway address is the
// container's view and usually unreachable from other machines.
func (h *handler) suggestion(ctx context.Context) string {
	if len(h.opts.HostIPCandidates) > 0 {
		return ""
	}
	return suggestHostIP(ctx)
}

// suggestHostIP asks the container's resolver for host.docker.internal: on
// Docker Desktop it resolves to an IP that reaches the host, which is a good
// guess for the LAN IP the agent needs.
func suggestHostIP(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, "host.docker.internal")
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		ip := net.ParseIP(a)
		if ip == nil || ip.IsLoopback() {
			continue
		}
		return ip.String()
	}
	return ""
}

func fmtRange(lo, hi int) string {
	return strconv.Itoa(lo) + "-" + strconv.Itoa(hi)
}
