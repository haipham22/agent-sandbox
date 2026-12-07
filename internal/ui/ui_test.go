package ui

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/haipham22/agent-sandbox/internal/enroll"
	"github.com/haipham22/agent-sandbox/internal/pki"
	"github.com/haipham22/agent-sandbox/internal/proxy"
)

// recorder notes every request that reached the fake dockerd.
type recorder struct {
	mu    sync.Mutex
	paths []string
}

func (r *recorder) add(path string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.paths = append(r.paths, path)
}

func (r *recorder) got() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.paths...)
}

// fakeDockerd stands in for the inner daemon on a unix socket. It answers the
// endpoints the UI reads and records what arrived, so tests can assert the
// prune calls really happened.
func fakeDockerd(t *testing.T) (string, *recorder) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	rec := &recorder{}

	write := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/_ping", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "OK")
	})
	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, r *http.Request) {
		rec.add("/containers/json?all=" + r.URL.Query().Get("all"))
		write(w, `[{"Id":"a","Names":["/alpha"],"Image":"nginx:alpine","State":"running",`+
			`"Status":"Up 3 minutes","Created":1765000000,`+
			`"Ports":[{"IP":"0.0.0.0","PublicPort":29310,"PrivatePort":80,"Type":"tcp"}]},`+
			`{"Id":"b","Names":["/beta"],"Image":"redis:7-alpine","State":"exited",`+
			`"Status":"Exited (0) 2 minutes ago","Created":1765000100}]`)
	})
	mux.HandleFunc("POST /containers/{id}/{action}", func(w http.ResponseWriter, r *http.Request) {
		id, action := r.PathValue("id"), r.PathValue("action")
		rec.add("POST /containers/" + id + "/" + action + " " + r.URL.RawQuery)
		if id == "three04" {
			w.WriteHeader(http.StatusNotModified) // docker: already in the wanted state
			return
		}
		if id == "gone" {
			w.WriteHeader(http.StatusNotFound) // docker: no such container
			write(w, `{"message":"no such container"}`)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /containers/{id}/logs", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		rec.add("GET /containers/" + id + "/logs tail=" + r.URL.Query().Get("tail"))
		if id == "gone" {
			w.WriteHeader(http.StatusNotFound)
			write(w, `{"message":"no such container"}`)
			return
		}
		if id == "tty" { // TTY containers write raw bytes, no frames
			_, _ = io.WriteString(w, "plain tty output\n<b>escaped?</b>")
			return
		}
		frame := func(stream byte, payload string) []byte {
			b := []byte{stream, 0, 0, 0, 0, 0, 0, byte(len(payload))}
			return append(b, payload...)
		}
		body := frame(1, "out line\n")
		body = append(body, frame(2, "err line\n")...)
		_, _ = w.Write(body)
	})
	mux.HandleFunc("GET /containers/{id}/stats", func(w http.ResponseWriter, r *http.Request) {
		rec.add("GET /containers/" + r.PathValue("id") + "/stats " + r.URL.RawQuery)
		if r.PathValue("id") == "gone" {
			w.WriteHeader(http.StatusNotFound)
			write(w, `{"message":"no such container"}`)
			return
		}
		write(w, `{"cpu_stats":{"cpu_usage":{"total_usage":140},"system_cpu_usage":6000,"online_cpus":2},`+
			`"precpu_stats":{"cpu_usage":{"total_usage":100},"system_cpu_usage":5000},`+
			`"memory_stats":{"usage":300,"limit":400,"stats":{"inactive_file":100,"cache":0}}}`)
	})
	mux.HandleFunc("/images/json", func(w http.ResponseWriter, r *http.Request) {
		rec.add("/images/json")
		write(w, `[{"Id":"i1"},{"Id":"i2"},{"Id":"i3"}]`)
	})
	mux.HandleFunc("/system/df", func(w http.ResponseWriter, r *http.Request) {
		rec.add("/system/df")
		write(w, `{"LayersSize":1,"Images":[{"Size":100},{"Size":200}],`+
			`"Containers":[{"SizeRootFs":10},{"SizeRootFs":20},{"SizeRootFs":30}],`+
			`"Volumes":[{"UsageData":{"Size":5}},{"UsageData":null},{}]}`)
	})
	mux.HandleFunc("DELETE /containers/{id}", func(w http.ResponseWriter, r *http.Request) {
		rec.add("DELETE /containers/" + r.PathValue("id") + " force=" + r.URL.Query().Get("force") + " v=" + r.URL.Query().Get("v"))
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /containers/prune", func(w http.ResponseWriter, r *http.Request) {
		rec.add("/containers/prune")
		// Everything was force-removed just before: nothing left to prune.
		write(w, `{"ContainersDeleted":0,"SpaceReclaimed":100}`)
	})
	mux.HandleFunc("/networks/prune", func(w http.ResponseWriter, r *http.Request) {
		rec.add("/networks/prune")
		write(w, `{"NetworksDeleted":["n1","n2"]}`)
	})
	mux.HandleFunc("/images/prune", func(w http.ResponseWriter, r *http.Request) {
		rec.add("/images/prune " + r.URL.RawQuery)
		write(w, `{"ImagesDeleted":[{"Deleted":"i1"},{"Untagged":"i2"}],"SpaceReclaimed":2000}`)
	})
	mux.HandleFunc("/volumes/prune", func(w http.ResponseWriter, r *http.Request) {
		rec.add("/volumes/prune")
		write(w, `{"VolumesDeleted":["v1"],"SpaceReclaimed":300}`)
	})
	go func() { _ = http.Serve(ln, mux) }() // lives for the test's duration
	return sock, rec
}

// fixture bundles a handler, its store, the enrollment token store and the
// fake dockerd recorder.
type fixture struct {
	handler    http.Handler
	store      *pki.Store
	tokens     *enroll.Store
	persistent *enroll.PersistentStore
	rec        *recorder
	mcp        *fakeMCP
}

// fakeMCP counts revoke calls and fakes per-label session counts.
type fakeMCP struct {
	revoked  int
	byLabel  map[string]int
	lastKick string
}

func (m *fakeMCP) RevokeAll() { m.revoked++ }

func (m *fakeMCP) RevokeByLabel(label string) { m.revoked++; m.lastKick = label }

func (m *fakeMCP) SessionsByLabel() map[string]int {
	if m.byLabel == nil {
		m.byLabel = map[string]int{"web-admin": 2, "mcp-qa": 2}
	}
	return m.byLabel
}

func newFixture(t *testing.T, sock string, rec *recorder) *fixture {
	t.Helper()
	store := pki.NewStore(filepath.Join(t.TempDir(), "pki"))
	if err := store.Ensure("127.0.0.1"); err != nil {
		t.Fatalf("pki Ensure: %v", err)
	}
	tokens := enroll.NewTokenStore(0)
	persistent := enroll.NewPersistentStore(filepath.Join(t.TempDir(), "tokens"))
	mcp := &fakeMCP{}
	denyLog := func() []proxy.DenyEntry {
		return []proxy.DenyEntry{
			{Method: "POST", Path: "/containers/create", Reason: "agent-sandbox: privileged is not allowed", Image: "nginx"},
			{Method: "GET", Path: "/swarm/init"},
		}
	}
	h := Handler(Options{
		Name:        "sandbox",
		HostIP:      "127.0.0.1",
		Port:        2376,
		EnrollPort:  2377,
		PortMin:     29300,
		PortMax:     29399,
		Store:       store,
		InnerSocket: sock,
		DenyLog:     denyLog,
		Tokens:      tokens,
		Persistent:  persistent,
		MCPPort:     2378,
		MCP:         mcp,
	})
	return &fixture{handler: h, store: store, tokens: tokens, rec: rec, mcp: mcp, persistent: persistent}
}

// get issues a GET against the handler and returns the recorder.
func (f *fixture) get(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, localReq(http.MethodGet, path, nil))
	return w
}

// post issues a POST with a JSON body against the handler.
func (f *fixture) post(t *testing.T, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	req := localReq(http.MethodPost, path, strings.NewReader(body))
	if strings.HasPrefix(body, "{") {
		req.Header.Set("Content-Type", "application/json")
	}
	f.handler.ServeHTTP(w, req)
	return w
}

func TestHostIPCandidatesPicker(t *testing.T) {
	got := ParseHostIPCandidates(" 192.168.1.20=en0, bogus=x ,10.0.0.5=wlan0,")
	if len(got) != 2 || got[0] != (HostIPCandidate{IP: "192.168.1.20", Interface: "en0"}) || got[1].IP != "10.0.0.5" {
		t.Fatalf("ParseHostIPCandidates = %+v", got)
	}

	sock, _ := fakeDockerd(t)
	store := pki.NewStore(filepath.Join(t.TempDir(), "pki"))
	if err := store.Ensure("10.0.0.5"); err != nil {
		t.Fatal(err)
	}
	h := Handler(Options{Name: "sandbox", HostIP: "10.0.0.5", Port: 2376, PortMin: 29300, PortMax: 29399,
		Store: store, InnerSocket: sock, HostIPCandidates: got})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, localReq(http.MethodGet, "/api/hostips", nil))
	body := w.Body.String()
	for _, want := range []string{
		`data-pick-ip="192.168.1.20" aria-pressed="false"`,
		`data-pick-ip="10.0.0.5" aria-pressed="true"`,
		"wlan0",
		`data-current-ip="10.0.0.5"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("host-IP picker missing %q in:\n%s", want, body)
		}
	}
	// With real LAN IPs at hand, the misleading host.docker.internal hint goes.
	w = httptest.NewRecorder()
	h.ServeHTTP(w, localReq(http.MethodGet, "/api/status", nil))
	if strings.Contains(w.Body.String(), "data-use-ip") {
		t.Error("status must not offer the host.docker.internal hint when LAN IPs are known")
	}
}

// TestHostIPFromThePageForm posts exactly what the page's htmx form sends
// (form-encoded "ip=..."), not JSON.
func TestHostIPFromThePageForm(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)
	req := localReq(http.MethodPost, "/api/hostip", strings.NewReader("ip=10.4.5.6"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("form post: status %d: %s", w.Code, w.Body.String())
	}
	if info, err := f.store.Status("10.4.5.6"); err != nil || !info.CoversHostIP {
		t.Errorf("server cert must cover the IP saved from the form (err=%v)", err)
	}
	empty := localReq(http.MethodPost, "/api/hostip", strings.NewReader("ip="))
	empty.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	f.handler.ServeHTTP(w, empty)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "pick an IP") {
		t.Errorf("empty form: status %d %s", w.Code, w.Body.String())
	}
}

// clientPEMs fetches the client material for comparisons across rotations.
func (f *fixture) clientPEMs(t *testing.T) (string, string) {
	t.Helper()
	ca, cert, _, err := f.store.ClientPEMs()
	if err != nil {
		t.Fatalf("ClientPEMs: %v", err)
	}
	return string(ca), string(cert)
}

// --- status ---

func TestStatusFragment(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)

	w := f.get(t, "/api/status")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	ct := w.Header().Get("Content-Type")
	if !strings.HasPrefix(ct, "text/html") {
		t.Errorf("content type = %q, want text/html fragment", ct)
	}
	body := w.Body.String()
	for _, want := range []string{
		`data-msg-key="status.up"`,
		`text-emerald-700`,
		`127.0.0.1`,
		// containers 2, images 3, disk 100+200+10+20+30+5 = 365 B
		`>2</dd>`,
		`>3</dd>`,
		`>365 B</dd>`,
		`>2</dd>`, // two denied entries
	} {
		if !strings.Contains(body, want) {
			t.Errorf("status fragment missing %q in:\n%s", want, body)
		}
	}
	if strings.Contains(body, `data-msg-key="status.ipMismatch"`) {
		t.Error("127.0.0.1 is covered; the mismatch hint must be absent")
	}
}

func TestStatusWhenDockerdDown(t *testing.T) {
	_, rec := fakeDockerd(t)
	f := newFixture(t, filepath.Join(t.TempDir(), "missing.sock"), rec)

	w := f.get(t, "/api/status")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{
		`data-msg-key="status.down"`,
		`text-red-600`,
		`>0</dd>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("down-status fragment missing %q in:\n%s", want, body)
		}
	}
}

func TestStatusMismatchHintWhenCertLacksIP(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)
	// A handler whose seeded IP is not in the server cert SANs.
	store := f.store
	h := Handler(Options{
		Name: "sandbox", HostIP: "10.9.9.9", Port: 2376,
		PortMin: 29300, PortMax: 29399,
		Store: store, InnerSocket: sock,
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, localReq(http.MethodGet, "/api/status", nil))
	if !strings.Contains(w.Body.String(), `data-msg-key="status.ipMismatch"`) {
		t.Errorf("mismatch hint missing for uncovered IP:\n%s", w.Body.String())
	}
}

// --- connect ---

func TestConnectFragments(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)

	ca, cert := f.clientPEMs(t)
	wantHost := "tcp://127.0.0.1:2376"
	for _, tc := range []struct {
		format string
		needle string
	}{{"agent", "docker --context sandbox"},
		{"shell", wantHost},
		{"powershell", "docker context create sandbox"}} {
		w := f.get(t, "/api/connect?format="+tc.format)
		if w.Code != http.StatusOK {
			t.Fatalf("connect %s: status %d", tc.format, w.Code)
		}
		if !strings.Contains(w.Body.String(), tc.needle) {
			t.Errorf("format %s: missing %q", tc.format, tc.needle)
		}
	}
	// The shell command embeds the base64 client material.
	w := f.get(t, "/api/connect?format=shell")
	if !strings.Contains(w.Body.String(), b64prefix(ca)) || !strings.Contains(w.Body.String(), b64prefix(cert)) {
		t.Error("shell command does not embed the current client material")
	}
	for _, bad := range []string{"all", "bogus"} {
		if w := f.get(t, "/api/connect?format="+bad); w.Code != http.StatusBadRequest {
			t.Errorf("format %q: status %d, want 400", bad, w.Code)
		}
	}
}

func b64prefix(pem string) string {
	// A distinctive slice of the pem's base64, long enough to be unambiguous.
	raw := base64Of([]byte(pem))
	return raw[10:60]
}

// --- host IP ---

func TestHostIPValidationAndReissue(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)
	caBefore, certBefore := f.clientPEMs(t)

	// Invalid input is rejected and changes nothing.
	if w := f.post(t, "/api/hostip", `{"ip": "not-an-ip"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid ip: status %d, want 400", w.Code)
	}
	if w := f.post(t, "/api/hostip", `garbage`); w.Code != http.StatusBadRequest {
		t.Fatalf("garbage body: status %d, want 400", w.Code)
	}
	info, err := f.store.Status("10.1.2.3")
	if err != nil {
		t.Fatalf("store status: %v", err)
	}
	if info.CoversHostIP {
		t.Fatal("a rejected request must not touch the certificate set")
	}

	// A valid IP reissues ONLY the server cert.
	w := f.post(t, "/api/hostip", `{"ip": "10.1.2.3"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("valid ip: status %d: %s", w.Code, w.Body.String())
	}
	for _, want := range []string{
		`data-msg-key="connect.saved"`,
		`hx-swap-oob="innerHTML:#status-body"`,
	} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("hostip response missing %q", want)
		}
	}
	if got := w.Header().Get("HX-Trigger"); !strings.Contains(got, "sandbox-refresh") {
		t.Errorf("HX-Trigger = %q, want the sandbox-refresh event", got)
	}

	info, err = f.store.Status("10.1.2.3")
	if err != nil {
		t.Fatalf("store status: %v", err)
	}
	if !info.CoversHostIP {
		t.Error("server cert does not cover the new IP after /api/hostip")
	}
	caAfter, certAfter := f.clientPEMs(t)
	if caAfter != caBefore {
		t.Error("the CA must survive a host-IP change")
	}
	if certAfter != certBefore {
		t.Error("the client cert must survive a host-IP change")
	}

	// The connect output now points at the new IP.
	w = f.get(t, "/api/connect?format=shell")
	if !strings.Contains(w.Body.String(), "tcp://10.1.2.3:2376") {
		t.Errorf("connect output not updated to the new IP:\n%s", w.Body.String())
	}
}

// --- revoke ---

// TestRevokeKillsPendingTokens: a command that leaked but was not run yet must
// stop working the moment the owner revokes — otherwise its token would
// enroll a certificate signed by the fresh CA.
func TestRevokeKillsPendingTokens(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)
	w := f.post(t, "/api/connect/token?format=shell", "")
	tok := tokenRe.FindStringSubmatch(w.Body.String())
	if tok == nil {
		t.Fatal("no token minted")
	}
	if w := f.post(t, "/api/revoke", ""); w.Code != http.StatusOK {
		t.Fatalf("revoke: status %d", w.Code)
	}
	if _, ok := f.tokens.Consume(tok[1]); ok {
		t.Error("a token minted before revoke must be dead after it")
	}
}

func TestRevokeRotates(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)
	caBefore, _ := f.clientPEMs(t)

	w := f.post(t, "/api/revoke", "")
	if w.Code != http.StatusOK {
		t.Fatalf("revoke: status %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Header().Get("HX-Trigger"), "sandbox-refresh") {
		t.Error("revoke must ask the page to reload the connect command")
	}
	if !strings.Contains(w.Body.String(), `data-msg-key="revoke.done"`) {
		t.Error("revoke response missing its message")
	}
	caAfter, certAfter := f.clientPEMs(t)
	if caAfter == caBefore {
		t.Error("revoke did not rotate the CA")
	}
	if certAfter == "" {
		t.Error("client cert missing after rotate")
	}
	info, err := f.store.Status("127.0.0.1")
	if err != nil || !info.CoversHostIP {
		t.Errorf("new server cert must still cover the host IP (err=%v)", err)
	}
}

// --- clean ---

func TestCleanPrunesEverything(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)

	w := f.post(t, "/api/clean", "")
	if w.Code != http.StatusOK {
		t.Fatalf("clean: status %d: %s", w.Code, w.Body.String())
	}

	got := rec.got()
	// Every container — running ones included — is force-removed first (a
	// bare system prune leaves running containers), then the prune sequence
	// of `docker system prune -af --volumes`.
	wantOrder := []string{"DELETE /containers/a force=1 v=1", "DELETE /containers/b force=1 v=1",
		"/containers/prune", "/networks/prune", "/images/prune", "/volumes/prune"}
	pos := 0
	for _, want := range wantOrder {
		found := false
		for ; pos < len(got); pos++ {
			if strings.HasPrefix(got[pos], want) {
				found = true
				pos++
				break
			}
		}
		if !found {
			t.Fatalf("prune call %q missing or out of order in %v", want, got)
		}
	}
	for _, p := range got {
		if strings.HasPrefix(p, "/images/prune") && !strings.Contains(p, "dangling") {
			t.Errorf("images/prune without the dangling=false filter: %q", p)
		}
	}

	body := w.Body.String()
	for _, want := range []string{
		`data-msg-key="clean.done"`,
		`data-c="2"`,
		`data-i="2"`,
		`data-v="1"`,
		`data-n="2"`,
		`data-size="2.3 KB"`, // 100 + 2000 + 300 = 2400 bytes
		`hx-swap-oob="innerHTML:#status-body"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("clean response missing %q in:\n%s", want, body)
		}
	}
}

// --- deny log ---

func TestDenyLogFragment(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)

	w := f.get(t, "/api/denylog")
	if w.Code != http.StatusOK {
		t.Fatalf("denylog: status %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{
		"<tr",
		"/containers/create",
		"nginx",
		"/swarm/init",
		"<time datetime=",
		"agent-sandbox: privileged is not allowed",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("denylog fragment missing %q in:\n%s", want, body)
		}
	}
	// Newest first.
	if strings.Index(body, "/containers/create") > strings.Index(body, "/swarm/init") {
		t.Error("denylog entries are not newest first")
	}
}

// --- recent connections ---

func TestConnectionsFragment(t *testing.T) {
	sock, rec := fakeDockerd(t)
	store := pki.NewStore(filepath.Join(t.TempDir(), "pki"))
	if err := store.Ensure("127.0.0.1"); err != nil {
		t.Fatalf("pki Ensure: %v", err)
	}
	now := time.Now().UTC()
	h := Handler(Options{
		Name: "sandbox", HostIP: "127.0.0.1", Port: 2376,
		PortMin: 29300, PortMax: 29399,
		Store: store, InnerSocket: sock,
		RecentConnections: func() []proxy.Connection {
			return []proxy.Connection{
				{CN: "agent", Remote: "192.168.1.50:51234", FirstSeen: now.Add(-time.Hour), LastSeen: now, Requests: 42},
				{CN: "agent", Remote: "10.0.0.9:51000", FirstSeen: now.Add(-2 * time.Hour), LastSeen: now.Add(-time.Minute), Requests: 7},
			}
		},
	})
	f := &fixture{handler: h, store: store, rec: rec}

	w := f.get(t, "/api/connections")
	if w.Code != http.StatusOK {
		t.Fatalf("connections: status %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{
		"<tr",
		"agent",
		"192.168.1.50:51234",
		"10.0.0.9:51000",
		">42</td>",
		">7</td>",
		"<time datetime=",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("connections fragment missing %q in:\n%s", want, body)
		}
	}
	// Newest first.
	if strings.Index(body, "192.168.1.50:51234") > strings.Index(body, "10.0.0.9:51000") {
		t.Error("connections are not newest first")
	}
}

func TestConnectionsFragmentEmpty(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)
	w := f.get(t, "/api/connections")
	if w.Code != http.StatusOK {
		t.Fatalf("connections: status %d", w.Code)
	}
	if strings.Contains(w.Body.String(), "<tr") {
		t.Errorf("no connections expected, got:\n%s", w.Body.String())
	}
}

// --- connect token flow ---

var tokenRe = regexp.MustCompile(`Bearer ([0-9a-f]{64})`)

func TestConnectTokenFragmentHasNoPrivateKey(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)
	ca, clientCert := f.clientPEMs(t)

	w := f.post(t, "/api/connect/token?format=shell", "")
	if w.Code != http.StatusOK {
		t.Fatalf("token connect: status %d: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, b64prefix(ca)) {
		t.Error("token command misses the CA base64")
	}
	if !strings.Contains(body, ":2377/enroll") {
		t.Error("token command does not point at the enrollment port")
	}
	if !tokenRe.MatchString(body) {
		t.Fatalf("token command misses a 32-byte hex token:\n%s", body)
	}
	for _, banned := range []string{"PRIVATE KEY", "BEGIN CERTIFICATE", b64prefix(clientCert)} {
		if strings.Contains(body, banned) {
			t.Errorf("token command leaks client material (%q)", banned)
		}
	}
}

func TestConnectTokenIsSingleUseViaEnroll(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)

	// Two renders give two different tokens.
	w1 := f.post(t, "/api/connect/token?format=shell", "")
	w2 := f.post(t, "/api/connect/token?format=shell", "")
	tok1 := tokenRe.FindStringSubmatch(w1.Body.String())
	tok2 := tokenRe.FindStringSubmatch(w2.Body.String())
	if tok1 == nil || tok2 == nil {
		t.Fatal("no token in the rendered commands")
	}
	if tok1[1] == tok2[1] {
		t.Error("two renders produced the same token")
	}

	// The first token enrolls exactly once against a real enroll handler.
	enrollSrv := httptest.NewServer(enroll.Handler(enroll.Options{Store: f.store, Tokens: f.tokens}))
	defer enrollSrv.Close()

	enrollOnce := func(token string) int {
		req, _ := http.NewRequest(http.MethodPost, enrollSrv.URL+"/enroll", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("enroll: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := enrollOnce(tok1[1]); code != http.StatusOK {
		t.Errorf("first enrollment: status %d, want 200", code)
	}
	if code := enrollOnce(tok1[1]); code != http.StatusForbidden {
		t.Errorf("token reuse: status %d, want 403", code)
	}
	if code := enrollOnce(tok2[1]); code != http.StatusOK {
		t.Errorf("second token: status %d, want 200", code)
	}
}

func TestConnectTokenBadFormat(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)
	for _, bad := range []string{"all", "bogus"} {
		if w := f.post(t, "/api/connect/token?format="+bad, ""); w.Code != http.StatusBadRequest {
			t.Errorf("format %q: status %d, want 400", bad, w.Code)
		}
	}
}

func TestConnectTokenLabel(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)

	w := f.post(t, "/api/connect/token?format=shell&label=proj-1", "")
	if w.Code != http.StatusOK {
		t.Fatalf("labeled token connect: status %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "project: proj-1") {
		t.Errorf("labeled command misses the project tag:\n%s", body)
	}
	// The issued cert for that token carries the labeled CN.
	tok := tokenRe.FindStringSubmatch(body)
	if tok == nil {
		t.Fatal("no token in the labeled command")
	}
	if label, ok := f.tokens.Consume(tok[1]); !ok || label != "proj-1" {
		t.Errorf("Consume = %q, %v; want proj-1, true", label, ok)
	}

	// Invalid labels are rejected outright.
	for _, bad := range []string{"sl/ash", "excl!aim", strings.Repeat("x", 33)} {
		if w := f.post(t, "/api/connect/token?format=shell&label="+bad, ""); w.Code != http.StatusBadRequest {
			t.Errorf("label %q: status %d, want 400", bad, w.Code)
		}
	}
	// Empty label stays fine.
	if w := f.post(t, "/api/connect/token?format=shell&label=", ""); w.Code != http.StatusOK {
		t.Errorf("empty label: status %d, want 200", w.Code)
	}
}

func TestConnectMCPFragment(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)
	_, clientCert := f.clientPEMs(t)

	w := f.post(t, "/api/connect/token?format=mcp&label=web", "")
	if w.Code != http.StatusOK {
		t.Fatalf("mcp connect: status %d: %s", w.Code, w.Body.String())
	}
	body := html.UnescapeString(w.Body.String())
	for _, want := range []string{
		`id="mcp-token"`,
		"claude mcp add --transport http sandbox http://127.0.0.1:2378/mcp",
		`"type": "http"`,
		`"url": "http://127.0.0.1:2378/mcp"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("mcp fragment missing %q", want)
		}
	}
	// Nothing private travels in the MCP fragment.
	if strings.Contains(body, "PRIVATE KEY") || strings.Contains(body, b64prefix(clientCert)) {
		t.Error("mcp fragment leaks client material")
	}
	tok := mcpToken(t, body)
	if len(tok) != 64 {
		t.Fatalf("token %q: want 64 hex characters", tok)
	}
	// One token, shown in three places: the token block, the .mcp.json header
	// and the agent prompt — never a second mint.
	if n := strings.Count(body, tok); n != 3 {
		t.Errorf("want the one token 3 times (token, header, prompt), found %d", n)
	}
	if prompt := fragPrompt(t, body); !strings.Contains(prompt, `"connect" tool`) {
		t.Errorf("mcp prompt must name the connect tool:\n%s", prompt)
	}
	if label, ok := f.tokens.Consume(tok); !ok || label != "web" {
		t.Errorf("token must be live and carry the label (got %q, %v)", label, ok)
	}
}

// TestConnectMCPJSONForLauncher: the npx launcher asks for JSON.
func TestConnectMCPJSONForLauncher(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)
	req := localReq(http.MethodPost, "/api/connect/token?format=mcp", nil)
	req.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, req)
	var got map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK {
		t.Fatalf("status %d, body %s (%v)", w.Code, w.Body.String(), err)
	}
	if got["url"] != "http://127.0.0.1:2378/mcp" || len(got["token"]) != 64 ||
		!strings.HasPrefix(got["setup"], "claude mcp add --transport http") || !strings.Contains(got["prompt"], got["token"]) {
		t.Errorf("launcher JSON = %+v", got)
	}
}

// TestRevokeCutsMCPSessions: MCP sessions hold no certificate, so revoke must
// end them explicitly.
func TestRevokeCutsMCPSessions(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)
	if w := f.post(t, "/api/revoke", ""); w.Code != http.StatusOK {
		t.Fatalf("revoke: status %d", w.Code)
	}
	if f.mcp.revoked != 1 {
		t.Errorf("revoke must end every MCP session (RevokeAll calls = %d)", f.mcp.revoked)
	}
}

func TestConnectAdvancedRejectsMCP(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)
	if w := f.get(t, "/api/connect?format=mcp"); w.Code != http.StatusBadRequest {
		t.Errorf("advanced mcp: status %d, want 400", w.Code)
	}
}

// fragCmd extracts the [data-cmd] command of an unescaped shell/PowerShell
// token fragment.
func fragCmd(t *testing.T, body string) string {
	t.Helper()
	const open = "<span data-cmd>"
	start := strings.Index(body, open)
	end := strings.Index(body, "</span>")
	if start < 0 || end < start {
		t.Fatalf("cannot locate [data-cmd] in:\n%s", body)
	}
	return body[start+len(open) : end]
}

// fragPrompt extracts the hidden [data-prompt] agent prompt of an unescaped
// token fragment.
func fragPrompt(t *testing.T, body string) string {
	t.Helper()
	const open = "<textarea hidden data-prompt>"
	start := strings.Index(body, open)
	end := strings.Index(body, "</textarea>")
	if start < 0 || end < start {
		t.Fatalf("cannot locate [data-prompt] in:\n%s", body)
	}
	return body[start+len(open) : end]
}

func TestConnectTokenPromptSharesToken(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)
	for _, tc := range []struct{ format, cmdMark, promptMark string }{
		{"shell", "| tar -xz -C", "Run the shell command at the bottom in bash or zsh"},
		{"powershell", "curl.exe -fsS -X POST", "Run the PowerShell command at the bottom"},
	} {
		w := f.post(t, "/api/connect/token?format="+tc.format, "")
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", tc.format, w.Code, w.Body.String())
		}
		body := html.UnescapeString(w.Body.String())
		cmd, prompt := fragCmd(t, body), fragPrompt(t, body)
		if !strings.Contains(cmd, tc.cmdMark) || !strings.Contains(prompt, tc.promptMark) {
			t.Errorf("%s: command or prompt has the wrong flavour\ncmd:\n%s\nprompt:\n%s", tc.format, cmd, prompt)
		}
		// One generate = one token: the prompt embeds the command verbatim.
		if !strings.Contains(prompt, cmd) {
			t.Errorf("%s: the prompt must embed the exact command (same token)", tc.format)
		}
		if n := len(tokenRe.FindAllString(body, -1)); n != 2 {
			t.Errorf("%s: want the one token twice (command + prompt), found %d occurrences", tc.format, n)
		}
	}
}

// mcpToken extracts the token block from an unescaped mcp fragment.
func mcpToken(t *testing.T, body string) string {
	t.Helper()
	start := strings.Index(body, `id="mcp-token"`)
	end := strings.Index(body, `</pre>`)
	if start < 0 || end < 0 || end < start {
		t.Fatalf("cannot locate the mcp token block in:\n%s", body)
	}
	seg := body[start:end]
	if i := strings.Index(seg, ">"); i >= 0 {
		seg = seg[i+1:]
	}
	return strings.TrimSpace(seg)
}

// --- static assets ---

func TestStaticServed(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)

	w := f.get(t, "/")
	if w.Code != http.StatusOK {
		t.Fatalf("page: status %d", w.Code)
	}
	page := w.Body.String()
	for _, want := range []string{
		"/static/lib/tailwind-4.3.5.browser.js",
		"/static/lib/htmx-4.0.2.min.js",
		"/static/lib/alpine-3.14.9.min.js",
		`hx-get="/api/status"`,
		`hx-post="/api/hostip"`,
		`hx-post="/api/revoke"`,
		`hx-post="/api/clean"`,
		`hx-get="/api/denylog"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page missing %q", want)
		}
	}
	for _, path := range []string{
		"/static/lib/htmx-4.0.2.min.js",
		"/static/lib/alpine-3.14.9.min.js",
		"/static/lib/tailwind-4.3.5.browser.js",
		"/static/app.js",
		"/static/i18n/vi.json",
		"/static/i18n/en.json",
	} {
		if w := f.get(t, path); w.Code != http.StatusOK {
			t.Errorf("%s: status %d", path, w.Code)
		}
	}
	if w := f.get(t, "/static/nope.js"); w.Code != http.StatusNotFound {
		t.Errorf("unknown asset: status %d, want 404", w.Code)
	}
}

// TestI18NDictionaries keeps the translation files honest: every language has
// exactly the keys of vi.json, and every key the page, the fragments or
// app.js reference exists.
func TestI18NDictionaries(t *testing.T) {
	load := func(lang string) map[string]string {
		raw, err := fs.ReadFile(staticFiles, "static/i18n/"+lang+".json")
		if err != nil {
			t.Fatalf("%s.json: %v", lang, err)
		}
		var d map[string]string
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatalf("%s.json is not a flat string map: %v", lang, err)
		}
		return d
	}
	vi := load("vi")
	entries, err := fs.ReadDir(staticFiles, "static/i18n")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		lang := strings.TrimSuffix(e.Name(), ".json")
		d := load(lang)
		for k := range vi {
			if d[k] == "" {
				t.Errorf("%s.json: missing or empty key %q", lang, k)
			}
		}
		for k := range d {
			if _, ok := vi[k]; !ok {
				t.Errorf("%s.json: key %q is not in vi.json", lang, k)
			}
		}
	}

	refRe := regexp.MustCompile(`data-(?:i18n|i18n-placeholder|msg-key)="([a-zA-Z0-9.]+)"|\bt\('([a-zA-Z0-9.]+)'\)`)
	for _, src := range []struct {
		fsys fs.FS
		path string
	}{
		{staticFiles, "static/index.html"},
		{staticFiles, "static/app.js"},
		{templateFiles, "templates/fragments.tmpl"},
	} {
		raw, err := fs.ReadFile(src.fsys, src.path)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range refRe.FindAllStringSubmatch(string(raw), -1) {
			key := m[1] + m[2]
			if _, ok := vi[key]; !ok {
				t.Errorf("%s references i18n key %q, missing from vi.json", src.path, key)
			}
		}
	}
}

// --- misc helpers used above ---

func base64Of(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

// --- access tokens (long-lived) ---

func TestAccessTokenLifecycle(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)

	// Create: full token returned exactly once, JSON with setup + url.
	w := f.post(t, "/api/tokens", `{"label":"qa","expires":"1m"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("create: status %d: %s", w.Code, w.Body.String())
	}
	var created map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatalf("create body: %v", err)
	}
	if len(created["token"]) != 64 || created["label"] != "qa" || created["expiresAt"] == "" ||
		!strings.HasPrefix(created["setup"], "claude mcp add --transport http sandbox") {
		t.Errorf("create response = %+v", created)
	}
	// An access token is meant to be set up once: the command and the
	// .mcp.json snippet both carry it, so the agent machine pastes nothing later.
	if !strings.Contains(created["setup"], `--header "Authorization: Bearer `+created["token"]+`"`) ||
		!strings.Contains(created["config"], `"Authorization": "Bearer `+created["token"]+`"`) {
		t.Errorf("setup/config must carry the access token: %+v", created)
	}
	// The row is listed, masked, with the fake session count.
	list := f.get(t, "/api/tokens")
	body := list.Body.String()
	tokenHash := sha256.Sum256([]byte(created["token"]))
	for _, want := range []string{"qa", hex.EncodeToString(tokenHash[:])[:8], `data-sessions="qa"`, ">2<"} {
		if !strings.Contains(body, want) {
			t.Errorf("token list missing %q in:\n%s", want, body)
		}
	}
	if strings.Contains(body, created["token"]) {
		t.Error("the full token must never reappear in the list")
	}
	// Bad inputs.
	for _, bad := range []string{`{"label":"","expires":"1m"}`, `{"label":"has space","expires":"1m"}`,
		`{"label":"qa","expires":"2w"}`, `{"label":"qa","expires":"2020-01-01"}`, `garbage`} {
		if w := f.post(t, "/api/tokens", bad); w.Code != http.StatusBadRequest {
			t.Errorf("bad create %s: status %d, want 400", bad, w.Code)
		}
	}
	// Revoke: session kick goes to the right label, list drops the row.
	if w := f.get(t, "/api/tokens?label="); w.Code != http.StatusOK {
		t.Errorf("delete without label must still answer 200-empty via GET routing or 400") // GET never reaches DELETE handler
	}
	del := localReq(http.MethodDelete, "/api/tokens?label=qa", nil)
	w = httptest.NewRecorder()
	f.handler.ServeHTTP(w, del)
	if w.Code != http.StatusOK {
		t.Fatalf("revoke: status %d", w.Code)
	}
	if f.mcp.lastKick != "qa" {
		t.Errorf("revoking qa must close the qa sessions (kicked %q)", f.mcp.lastKick)
	}
	if _, ok := f.persistent.Authenticate(created["token"]); ok {
		t.Error("revoked token still authenticates")
	}
	if rows := f.persistent.List(); len(rows) != 0 {
		t.Errorf("revoked token must leave the list, got %+v", rows)
	}
	// Re-creating the same label mints a working replacement.
	w = f.post(t, "/api/tokens", `{"label":"qa","expires":"forever"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("recreate: status %d", w.Code)
	}
	if _, ok := f.persistent.Authenticate(created["token"]); ok {
		t.Error("old token must stay revoked after replacement")
	}
	// Rotating a live label (token leaked) must also end the sessions that
	// were opened with the old token, like the per-token revoke button.
	f.mcp.lastKick = ""
	if w := f.post(t, "/api/tokens", `{"label":"qa","expires":"1w"}`); w.Code != http.StatusOK {
		t.Fatalf("rotate: status %d", w.Code)
	}
	if f.mcp.lastKick != "qa" {
		t.Errorf("rotating qa must close the old qa sessions (kicked %q)", f.mcp.lastKick)
	}
}

// localReq is httptest.NewRequest as a browser on the owner's machine sends
// it: Host localhost:8080 (httptest's default example.com is refused by guard).
func localReq(method, path string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, path, body)
	r.Host = "localhost:8080"
	return r
}

func TestParseExpiryEndOfDay(t *testing.T) {
	// The page sends the end of the chosen day on the owner's clock.
	got, err := parseExpiry("2027-01-15T16:59:59Z")
	if err != nil || !got.Equal(time.Date(2027, 1, 15, 16, 59, 59, 0, time.UTC)) {
		t.Fatalf("RFC3339 = %v, %v", got, err)
	}
	// A bare date (CLI) is usable through that whole day, not its first second.
	got, err = parseExpiry("2027-01-15")
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2027, 1, 15, 23, 59, 59, 0, time.Local); !got.Equal(want) {
		t.Errorf("date = %v, want %v", got, want)
	}
	if _, err := parseExpiry("15/01/2027"); err == nil {
		t.Error("other formats must be refused")
	}
}
