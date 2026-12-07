package ui

import (
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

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
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, r *http.Request) {
		rec.add("/containers/json?all=" + r.URL.Query().Get("all"))
		write(w, `[{"Id":"a"},{"Id":"b"}]`)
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
	mux.HandleFunc("/containers/prune", func(w http.ResponseWriter, r *http.Request) {
		rec.add("/containers/prune")
		write(w, `{"ContainersDeleted":2,"SpaceReclaimed":100}`)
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

// fixture bundles a handler, its store and the fake dockerd recorder.
type fixture struct {
	handler http.Handler
	store   *pki.Store
	rec     *recorder
}

func newFixture(t *testing.T, sock string, rec *recorder) *fixture {
	t.Helper()
	store := pki.NewStore(filepath.Join(t.TempDir(), "pki"))
	if err := store.Ensure("127.0.0.1"); err != nil {
		t.Fatalf("pki Ensure: %v", err)
	}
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
		PortMin:     39300,
		PortMax:     39399,
		Store:       store,
		InnerSocket: sock,
		DenyLog:     denyLog,
	})
	return &fixture{handler: h, store: store, rec: rec}
}

// get issues a GET against the handler and returns the recorder.
func (f *fixture) get(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

// post issues a POST with a JSON body against the handler.
func (f *fixture) post(t *testing.T, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	return w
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
		`text-emerald-600`,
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
		PortMin: 39300, PortMax: 39399,
		Store: store, InnerSocket: sock,
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/status", nil))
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
	// Same order as `docker system prune -af --volumes`.
	wantOrder := []string{"/containers/prune", "/networks/prune", "/images/prune", "/volumes/prune"}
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
		PortMin: 39300, PortMax: 39399,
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
		"/static/lib/htmx-2.0.4.min.js",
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
		"/static/lib/htmx-2.0.4.min.js",
		"/static/lib/alpine-3.14.9.min.js",
		"/static/lib/tailwind-4.3.5.browser.js",
		"/static/app.js",
	} {
		if w := f.get(t, path); w.Code != http.StatusOK {
			t.Errorf("%s: status %d", path, w.Code)
		}
	}
	if w := f.get(t, "/static/nope.js"); w.Code != http.StatusNotFound {
		t.Errorf("unknown asset: status %d, want 404", w.Code)
	}
}

// --- misc helpers used above ---

func base64Of(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}
