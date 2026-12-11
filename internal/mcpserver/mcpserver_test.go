package mcpserver

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/haipham22/agent-sandbox/internal/enroll"
	"github.com/haipham22/agent-sandbox/internal/policy"
	"github.com/haipham22/agent-sandbox/internal/proxy"
)

// fixture: real policy proxy → fake inner dockerd on a unix socket; the MCP
// server is served over real HTTP so RemoteAddr, headers and status codes are
// exercised end to end.
type fixture struct {
	url        string
	tokens     *enroll.Store
	px         *proxy.Server
	mcp        *Server
	lastCreate []byte
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWithPolicy(t, policy.DefaultConfig())
}

func newFixtureWithPolicy(t *testing.T, pol policy.Config) *fixture {
	t.Helper()
	f := &fixture{}
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"Version":"28.5.2","ApiVersion":"1.51"}`)
	})
	mux.HandleFunc("GET /info", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"Containers":1,"ContainersRunning":1,"Images":2,"NCPU":4,"MemTotal":6442450944}`)
	})
	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `[{"Id":"0123456789abcdef","Names":["/web"],"Image":"nginx","State":"running","Status":"Up","Ports":[{"PublicPort":29300,"PrivatePort":80,"Type":"tcp"}]}]`)
	})
	mux.HandleFunc("POST /containers/create", func(w http.ResponseWriter, r *http.Request) {
		f.lastCreate, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"Id":"fedcba9876543210"}`)
	})
	mux.HandleFunc("POST /containers/{id}/start", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	f.tokens = enroll.NewTokenStore(time.Minute)
	f.px = proxy.New(proxy.Options{InnerSocket: sock, Policy: pol})
	f.mcp = New(Options{Name: "sandbox", Version: "test", Tokens: f.tokens, Docker: f.px,
		HostIP: func() string { return "192.168.0.42" }, PortMin: 29300, PortMax: 29399})
	hs := httptest.NewServer(f.mcp)
	t.Cleanup(hs.Close)
	f.url = hs.URL
	return f
}

type reply struct {
	status  int
	session string
	body    map[string]any
}

func (f *fixture) send(t *testing.T, session string, headers map[string]string, msg string) reply {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, f.url, strings.NewReader(msg))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if session != "" {
		req.Header.Set(sessionHeader, session)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	r := reply{status: resp.StatusCode, session: resp.Header.Get(sessionHeader)}
	if len(bytes.TrimSpace(raw)) > 0 {
		_ = json.Unmarshal(raw, &r.body)
	}
	return r
}

func (f *fixture) initialize(t *testing.T, headers map[string]string) string {
	t.Helper()
	r := f.send(t, "", headers, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`)
	if r.status != http.StatusOK || r.session == "" {
		t.Fatalf("initialize: status %d, session %q, body %v", r.status, r.session, r.body)
	}
	return r.session
}

// call invokes a tool and returns its text and isError flag.
func (f *fixture) call(t *testing.T, session, name string, args any) (string, bool) {
	t.Helper()
	params, _ := json.Marshal(map[string]any{"name": name, "arguments": args})
	r := f.send(t, session, nil, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":`+string(params)+`}`)
	if r.status != http.StatusOK {
		t.Fatalf("tools/call %s: status %d %v", name, r.status, r.body)
	}
	res, _ := r.body["result"].(map[string]any)
	var text string
	for _, c := range res["content"].([]any) {
		text += c.(map[string]any)["text"].(string)
	}
	isErr, _ := res["isError"].(bool)
	return text, isErr
}

func mint(t *testing.T, f *fixture, label string) string {
	t.Helper()
	tok, err := f.tokens.New(label)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestInitializeNegotiatesAndIssuesSession(t *testing.T) {
	f := newFixture(t)
	r := f.send(t, "", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	res := r.body["result"].(map[string]any)
	if r.session == "" || res["protocolVersion"] != "2025-03-26" {
		t.Errorf("session %q, version %v", r.session, res["protocolVersion"])
	}
	if !strings.Contains(res["instructions"].(string), "connect") {
		t.Error("instructions must tell the agent to call connect")
	}
	r = f.send(t, "", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}`)
	if v := r.body["result"].(map[string]any)["protocolVersion"]; v != latestVersion {
		t.Errorf("unsupported version answered with %v, want %s", v, latestVersion)
	}
	// tools/list works before unlocking (the agent must see connect).
	list := f.send(t, r.session, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	tools := list.body["result"].(map[string]any)["tools"].([]any)
	if len(tools) < 10 || tools[0].(map[string]any)["name"] != "connect" {
		t.Errorf("tools/list = %d tools, first %v", len(tools), tools[0])
	}
}

func TestSessionIsLockedUntilConnect(t *testing.T) {
	f := newFixture(t)
	s := f.initialize(t, nil)
	if txt, isErr := f.call(t, s, "list_containers", nil); !isErr || !strings.Contains(txt, "connect") {
		t.Fatalf("locked session ran a tool: %q", txt)
	}
	if _, isErr := f.call(t, s, "connect", map[string]string{"token": "nope"}); !isErr {
		t.Fatal("a wrong token must not unlock")
	}
	tok := mint(t, f, "proj")
	if txt, isErr := f.call(t, s, "connect", map[string]string{"token": tok}); isErr || !strings.Contains(txt, "mcp-proj") {
		t.Fatalf("connect: %q", txt)
	}
	if txt, isErr := f.call(t, s, "list_containers", nil); isErr || !strings.Contains(txt, "http://192.168.0.42:29300") {
		t.Errorf("list_containers after connect: %q", txt)
	}
	// One-time: a second session cannot reuse the token.
	s2 := f.initialize(t, nil)
	if _, isErr := f.call(t, s2, "connect", map[string]string{"token": tok}); !isErr {
		t.Error("a used token unlocked a second session")
	}
}

func TestBearerHeaderUnlocksAtInitialize(t *testing.T) {
	f := newFixture(t)
	s := f.initialize(t, map[string]string{"Authorization": "Bearer " + mint(t, f, "")})
	if txt, isErr := f.call(t, s, "status", nil); isErr || !strings.Contains(txt, "Docker 28.5.2") {
		t.Errorf("status with header token: %q", txt)
	}
	// A stale header (yesterday's token in .mcp.json) still connects, locked,
	// and says why — pasting a fresh token keeps working.
	stale := f.initialize(t, map[string]string{"Authorization": "Bearer deadbeef"})
	txt, isErr := f.call(t, stale, "status", nil)
	if !isErr || !strings.Contains(txt, "Authorization header") {
		t.Errorf("stale header: %q", txt)
	}
	if _, isErr := f.call(t, stale, "connect", map[string]string{"token": mint(t, f, "")}); isErr {
		t.Error("connect must still work after a stale header")
	}
}

func TestPolicyAppliesThroughMCP(t *testing.T) {
	f := newFixture(t)
	s := f.initialize(t, map[string]string{"Authorization": "Bearer " + mint(t, f, "web")})
	txt, isErr := f.call(t, s, "run_container", map[string]any{"image": "nginx", "ports": []string{"8081:80"}})
	if !isErr || !strings.Contains(txt, "outside the allowed range 29300-29399") {
		t.Fatalf("out-of-range port: want the policy's reason verbatim, got %q", txt)
	}
	txt, isErr = f.call(t, s, "run_container", map[string]any{"image": "budtmo/docker-android", "kvm": true})
	if !isErr || !strings.Contains(txt, "--allow-kvm") {
		t.Fatalf("kvm without --allow-kvm: want the policy's reason, got %q", txt)
	}
	txt, isErr = f.call(t, s, "run_container", map[string]any{"image": "nginx", "name": "web", "ports": []string{"29300:80"}})
	if isErr || !strings.Contains(txt, "http://192.168.0.42:29300") {
		t.Fatalf("allowed run: %q", txt)
	}
	denies := f.px.DenyLog()
	if len(denies) != 2 || denies[0].CN != "mcp-web" || denies[1].CN != "mcp-web" {
		t.Errorf("deny log must attribute MCP calls to mcp-web: %+v", denies)
	}
	var seen bool
	for _, c := range f.px.RecentConnections() {
		if c.CN == "mcp-web" && c.Remote == "127.0.0.1" {
			seen = true
		}
	}
	if !seen {
		t.Errorf("recent connections must show the MCP client: %+v", f.px.RecentConnections())
	}

	pol := policy.DefaultConfig()
	pol.AllowKVM = true
	fk := newFixtureWithPolicy(t, pol)
	sk := fk.initialize(t, map[string]string{"Authorization": "Bearer " + mint(t, fk, "emu")})
	if txt, isErr := fk.call(t, sk, "run_container", map[string]any{"image": "budtmo/docker-android", "name": "emu", "kvm": true}); isErr {
		t.Fatalf("kvm with --allow-kvm: %q", txt)
	}
	if !bytes.Contains(fk.lastCreate, []byte(`"PathOnHost":"/dev/kvm"`)) {
		t.Errorf("create payload missing /dev/kvm mapping: %s", fk.lastCreate)
	}
}

func TestTransportErrors(t *testing.T) {
	f := newFixture(t)
	if r := f.send(t, "", nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`); r.status != http.StatusBadRequest {
		t.Errorf("no session header: %d, want 400", r.status)
	}
	if r := f.send(t, "unknown", nil, `{"jsonrpc":"2.0","id":2,"method":"ping"}`); r.status != http.StatusNotFound {
		t.Errorf("unknown session: %d, want 404", r.status)
	}
	s := f.initialize(t, nil)
	if r := f.send(t, s, nil, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); r.status != http.StatusAccepted {
		t.Errorf("notification: %d, want 202", r.status)
	}
	if r := f.send(t, s, map[string]string{"Origin": "http://evil.example"}, `{"jsonrpc":"2.0","id":3,"method":"ping"}`); r.status != http.StatusForbidden {
		t.Errorf("browser Origin: %d, want 403", r.status)
	}
	resp, err := http.Get(f.url)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d, want 405", resp.StatusCode)
	}
	del, _ := http.NewRequest(http.MethodDelete, f.url, nil)
	del.Header.Set(sessionHeader, s)
	if resp, err := http.DefaultClient.Do(del); err == nil {
		_ = resp.Body.Close()
	}
	if r := f.send(t, s, nil, `{"jsonrpc":"2.0","id":4,"method":"ping"}`); r.status != http.StatusNotFound {
		t.Errorf("after DELETE: %d, want 404", r.status)
	}
}

func TestRevokeAllEndsSessions(t *testing.T) {
	f := newFixture(t)
	s := f.initialize(t, map[string]string{"Authorization": "Bearer " + mint(t, f, "")})
	if f.mcp.ActiveSessions() != 1 {
		t.Fatalf("active sessions = %d, want 1", f.mcp.ActiveSessions())
	}
	f.mcp.RevokeAll()
	if r := f.send(t, s, nil, `{"jsonrpc":"2.0","id":5,"method":"ping"}`); r.status != http.StatusNotFound {
		t.Errorf("revoked session: %d, want 404", r.status)
	}
}

func TestSessionsExpire(t *testing.T) {
	st := newSessionStore(time.Hour, 2*time.Hour)
	now := time.Now()
	st.now = func() time.Time { return now }
	s, _ := st.create("10.0.0.1")
	now = now.Add(59 * time.Minute)
	if st.get(s.id) == nil {
		t.Fatal("session expired before its idle timeout")
	}
	now = now.Add(61 * time.Minute) // idle 61m > 1h
	if st.get(s.id) != nil {
		t.Error("idle session must expire")
	}
	s2, _ := st.create("10.0.0.1")
	for range 5 { // keep it busy past the max lifetime
		now = now.Add(30 * time.Minute)
		st.get(s2.id)
	}
	if st.get(s2.id) != nil {
		t.Error("session must end at its max lifetime even when busy")
	}
}

func TestHelpers(t *testing.T) {
	frame := func(stream byte, s string) []byte {
		h := []byte{stream, 0, 0, 0, 0, 0, 0, byte(len(s))}
		return append(h, s...)
	}
	mux := append(frame(1, "out\n"), frame(2, "err\n")...)
	if got := demux(mux); got != "out\nerr\n" {
		t.Errorf("demux = %q", got)
	}
	if got := demux([]byte("plain tty")); got != "plain tty" {
		t.Errorf("tty passthrough = %q", got)
	}
	for in, want := range map[string][2]string{
		"nginx":                {"nginx", "latest"},
		"nginx:alpine":         {"nginx", "alpine"},
		"reg:5000/app":         {"reg:5000/app", "latest"},
		"reg:5000/app:1.2":     {"reg:5000/app", "1.2"},
		"alpine@sha256:abcdef": {"alpine@sha256:abcdef", ""},
	} {
		if r, tg := splitImage(in); r != want[0] || tg != want[1] {
			t.Errorf("splitImage(%q) = %q,%q want %q,%q", in, r, tg, want[0], want[1])
		}
	}
	if _, err := tarFiles(map[string]string{"../escape": "x"}); err == nil {
		t.Error("tarFiles must refuse paths leaving the context")
	}
	if _, err := tarFiles(map[string]string{"/abs": "x"}); err == nil {
		t.Error("tarFiles must refuse absolute paths")
	}
}

func TestEdgeCasesFromDogfood(t *testing.T) {
	f := newFixture(t)
	s := f.initialize(t, map[string]string{"Authorization": "Bearer " + mint(t, f, "")})

	// Unlabelled sessions get distinct identities, not one shared "mcp".
	if txt, _ := f.call(t, s, "status", nil); !strings.Contains(txt, "Session: mcp-") || strings.Contains(txt, "Session: mcp from") {
		t.Errorf("unlabelled session identity: %q", txt)
	}
	// Wrong argument types say so instead of "x is required".
	if txt, isErr := f.call(t, s, "container_logs", map[string]any{"container": "web", "tail": "all"}); !isErr || !strings.Contains(txt, "invalid arguments") {
		t.Errorf("wrong type: %q", txt)
	}
	// Container names cannot smuggle path segments.
	if txt, isErr := f.call(t, s, "container_logs", map[string]any{"container": "../../info"}); !isErr || !strings.Contains(txt, "not a container name") {
		t.Errorf("path in container name: %q", txt)
	}
	// docker_api refuses unclean paths with a reason, and bounds streams.
	if txt, isErr := f.call(t, s, "docker_api", map[string]any{"path": "/containers/json/../../info"}); !isErr || !strings.Contains(txt, "clean API path") {
		t.Errorf("unclean path: %q", txt)
	}
	if txt, isErr := f.call(t, s, "docker_api", map[string]any{"path": "/v1.51/containers/web/logs", "query": map[string]string{"follow": "1"}}); !isErr || !strings.Contains(txt, "never returns") {
		t.Errorf("logs follow: %q", txt)
	}
}

func TestPolicyPathAndEventsBound(t *testing.T) {
	for in, want := range map[string]string{"/v1.51/events": "/events", "/events": "/events", "/vfoo/x": "/vfoo/x", "/volumes": "/volumes"} {
		if got := policyPath(in); got != want {
			t.Errorf("policyPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestGuessingTokensClosesSession(t *testing.T) {
	f := newFixture(t)
	s := f.initialize(t, nil)
	var last string
	for i := 0; i < maxFailedConnects; i++ {
		last, _ = f.call(t, s, "connect", map[string]string{"token": "nope"})
	}
	if !strings.Contains(last, "session is closed") {
		t.Errorf("after %d wrong tokens: %q", maxFailedConnects, last)
	}
	if r := f.send(t, s, nil, `{"jsonrpc":"2.0","id":9,"method":"ping"}`); r.status != http.StatusNotFound {
		t.Errorf("closed session still answers: %d", r.status)
	}
}

func TestLockedSessionsAreCapped(t *testing.T) {
	st := newSessionStore(time.Hour, 2*time.Hour)
	unlocked, _ := st.create("10.0.0.9")
	st.update(unlocked, func(x *session) { x.unlocked = true })
	for range maxLockedSessions * 3 {
		if _, err := st.create("10.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	locked := 0
	for _, s := range st.byID {
		if !s.unlocked {
			locked++
		}
	}
	if locked > maxLockedSessions || st.get(unlocked.id) == nil {
		t.Errorf("locked sessions = %d (cap %d); unlocked kept = %v", locked, maxLockedSessions, st.get(unlocked.id) != nil)
	}
}

func TestByLabelCountsRecentSessionsOnly(t *testing.T) {
	st := newSessionStore(12*time.Hour, 24*time.Hour)
	now := time.Now()
	st.now = func() time.Time { return now }
	fresh, _ := st.create("10.0.0.2")
	st.update(fresh, func(x *session) { x.unlocked = true; x.label = "qa" })
	stale, _ := st.create("10.0.0.3")
	st.update(stale, func(x *session) { x.unlocked = true; x.label = "qa"; x.lastSeen = now.Add(-activeWindow - time.Minute) })
	if got := st.byLabel()["mcp-qa"]; got != 1 {
		t.Errorf("sessions for qa = %d, want 1 (a client that quit without DELETE must stop counting)", got)
	}
}

func TestParsePortSpecs(t *testing.T) {
	exposed, bindings, hosts, err := parsePortSpecs([]string{"29300:80", "29301:53/udp", "29310-29312:3000-3002", "29320-29322:9000", "8000"})
	if err != nil {
		t.Fatalf("parsePortSpecs: %v", err)
	}
	for _, key := range []string{"80/tcp", "53/udp", "3000/tcp", "3001/tcp", "3002/tcp", "9000/tcp", "8000/tcp"} {
		if _, ok := exposed[key]; !ok {
			t.Errorf("exposed missing %s", key)
		}
	}
	if len(bindings["3000/tcp"]) != 1 || bindings["3000/tcp"][0]["HostPort"] != "29310" {
		t.Errorf("range binding 3000 = %v", bindings["3000/tcp"])
	}
	if bindings["9000/tcp"][0]["HostPort"] != "29320-29322" {
		t.Errorf("one container port may bind a host range: %v", bindings["9000/tcp"])
	}
	if len(hosts) != 8 {
		t.Errorf("host ports = %v", hosts)
	}
	for _, bad := range []string{"29310-29312:3000-3001", "29330:8000-8001"} {
		if _, _, _, err := parsePortSpecs([]string{bad}); err == nil {
			t.Errorf("mismatched sizes %q must be refused", bad)
		}
	}
}
