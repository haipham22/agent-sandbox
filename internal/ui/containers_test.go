package ui

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// serve runs one request through the full handler (guard included).
func serve(t *testing.T, f *fixture, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

// containerReq builds a local-owner request for a containers endpoint.
func containerReq(method, path string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, path, body)
	r.Host = "localhost:8080"
	return r
}

func TestContainersListFragment(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)

	w := serve(t, f, containerReq(http.MethodGet, "/api/containers", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("list: status %d", w.Code)
	}
	body := w.Body.String()
	// Running before exited, names trimmed of Docker's leading slash.
	if strings.Index(body, "alpha") > strings.Index(body, "beta") {
		t.Errorf("running container must sort first:\n%s", body)
	}
	for _, want := range []string{"alpha", "nginx:alpine", "Up 3 minutes",
		"0.0.0.0:29310-&gt;80/tcp", `datetime="` + time.Unix(1765000000, 0).UTC().Format(time.RFC3339) + `"`,
		"containers.stop", "containers.start", "containers.remove", "containers.logs"} {
		if !strings.Contains(body, want) {
			t.Errorf("list missing %q in:\n%s", want, body)
		}
	}
	// The exited row offers Start, not Stop.
	exited := body[strings.Index(body, "beta"):]
	if !strings.Contains(exited, `data-i18n="containers.start"`) || strings.Contains(exited, `data-i18n="containers.stop"`) {
		t.Errorf("exited row must offer start only:\n%s", exited)
	}
	// Stats panel only on the running row.
	if strings.Contains(exited, "containers.stats") {
		t.Error("exited row must not carry a stats panel")
	}
}

func TestContainersListDown(t *testing.T) {
	f := newFixture(t, "/nonexistent/docker.sock", &recorder{})
	w := serve(t, f, containerReq(http.MethodGet, "/api/containers", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "containers.down") {
		t.Fatalf("dead daemon must render the down state: %d %s", w.Code, w.Body.String())
	}
}

func TestContainerLifecycleActions(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)

	for _, tc := range []struct{ id, action, want, msg string }{
		{"a", "stop", "t=10", "containers.stopped"},
		{"three04", "start", "", "containers.started"}, // 304 counts as done
		{"a", "restart", "t=10", "containers.restarted"},
	} {
		w := serve(t, f, containerReq(http.MethodPost, "/api/containers/"+tc.id+"/"+tc.action, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("%s %s: status %d: %s", tc.action, tc.id, w.Code, w.Body.String())
		}
		var dockerd string
		for _, got := range rec.got() {
			if strings.HasPrefix(got, "POST /containers/") {
				dockerd = got
			}
		}
		if !strings.HasSuffix(dockerd, tc.want) { // recorded as "POST … query"
			t.Errorf("%s %s: dockerd got %q, want suffix %q", tc.action, tc.id, dockerd, tc.want)
		}
		if w.Header().Get("HX-Trigger") == "" || !strings.Contains(w.Header().Get("HX-Trigger"), "sandbox-refresh") {
			t.Errorf("%s %s: response must trigger sandbox-refresh, got %q", tc.action, tc.id, w.Header().Get("HX-Trigger"))
		}
		if !strings.Contains(w.Body.String(), `data-msg-key="`+tc.msg+`"`) {
			t.Errorf("%s %s: response must carry message %s:\n%s", tc.action, tc.id, tc.msg, w.Body.String())
		}
	}

	// A dockerd 404 (container gone) must not look like a success.
	w := serve(t, f, containerReq(http.MethodPost, "/api/containers/gone/stop", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `data-msg-key="containers.gone"`) {
		t.Errorf("gone container: status %d, want a containers.gone message:\n%s", w.Code, w.Body.String())
	}

	// Unknown action and malformed ids are refused before any dockerd call.
	before := len(rec.got())
	if w := serve(t, f, containerReq(http.MethodPost, "/api/containers/a/pause", nil)); w.Code != http.StatusNotFound {
		t.Errorf("unknown action: status %d, want 404", w.Code)
	}
	// URL-safe malformed ids ride the real route. (Exotic ones like "a b"
	// cannot appear in a request path at all — ServeMux would rewrite them —
	// so they are checked at the pattern level below.)
	for _, bad := range []string{"-abc", "a+b", strings.Repeat("x", 129)} {
		w := serve(t, f, containerReq(http.MethodPost, "/api/containers/"+bad+"/stop", nil))
		if w.Code != http.StatusBadRequest {
			t.Errorf("bad id %q: status %d, want 400", bad, w.Code)
		}
	}
	for _, bad := range []string{"a/b", "", "../x", "a b"} {
		if containerIDPattern.MatchString(bad) {
			t.Errorf("pattern must reject %q", bad)
		}
	}
	if got := len(rec.got()) - before; got != 0 {
		t.Errorf("invalid requests must not reach dockerd (%d extra calls)", got)
	}
}

func TestContainerRemove(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)

	w := serve(t, f, containerReq(http.MethodDelete, "/api/containers/a", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("remove: status %d", w.Code)
	}
	var del string
	for _, got := range rec.got() {
		if strings.HasPrefix(got, "DELETE /containers/") {
			del = got
		}
	}
	if !strings.Contains(del, "force=1") || !strings.Contains(del, "v=1") {
		t.Errorf("remove must force and drop anonymous volumes, dockerd got %q", del)
	}
	if !strings.Contains(w.Body.String(), "containers.removed") {
		t.Errorf("remove response missing message:\n%s", w.Body.String())
	}
}

func TestContainerLogs(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)

	// Multiplexed frames unwrap to plain text; HTML stays escaped.
	w := serve(t, f, containerReq(http.MethodGet, "/api/containers/a/logs?tail=200", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("logs: status %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "out line") || !strings.Contains(body, "err line") {
		t.Errorf("logs must demux stdout+stderr:\n%s", body)
	}

	// The dockerd call clamps the tail.
	last := rec.got()[len(rec.got())-1]
	if !strings.HasSuffix(last, "tail=200") {
		t.Errorf("logs call must carry tail=200, got %q", last)
	}

	// tail is clamped server-side.
	if w := serve(t, f, containerReq(http.MethodGet, "/api/containers/a/logs?tail=99999", nil)); !strings.Contains(w.Body.String(), "out line") {
		t.Errorf("clamped tail must still serve logs:\n%s", w.Body.String())
	}
	if last := rec.got()[len(rec.got())-1]; strings.Contains(last, "99999") {
		t.Errorf("tail must clamp to 500, dockerd got %q", last)
	}
	// Non-numeric tail falls back to the default.
	if w := serve(t, f, containerReq(http.MethodGet, "/api/containers/a/logs?tail=abc", nil)); w.Code != http.StatusOK {
		t.Errorf("bad tail: status %d, want 200 with default", w.Code)
	}

	// TTY containers pass through raw.
	w = serve(t, f, containerReq(http.MethodGet, "/api/containers/tty/logs", nil))
	if !strings.Contains(w.Body.String(), "plain tty output") {
		t.Errorf("tty logs must pass through raw:\n%s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "&lt;b&gt;escaped?&lt;/b&gt;") {
		t.Errorf("raw text must still render html-escaped:\n%s", w.Body.String())
	}

	// A container gone between list and fetch renders a gone note, not an error.
	if w := serve(t, f, containerReq(http.MethodGet, "/api/containers/gone/logs", nil)); w.Code != http.StatusOK ||
		!strings.Contains(w.Body.String(), "containers.goneText") {
		t.Errorf("dockerd 404 logs: status %d, want a containers.goneText note:\n%s", w.Code, w.Body.String())
	}
}

func TestContainerStats(t *testing.T) {
	sock, rec := fakeDockerd(t)
	f := newFixture(t, sock, rec)

	w := serve(t, f, containerReq(http.MethodGet, "/api/containers/a/stats", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("stats: status %d", w.Code)
	}
	body := w.Body.String()
	// delta 40 / system delta 1000, 2 cpus -> 8.0%; mem 300-100 cache = 200 B of 400 B.
	for _, want := range []string{"8.0%", "200 B", "400 B", "50.0%"} {
		if !strings.Contains(body, want) {
			t.Errorf("stats missing %q in:\n%s", want, body)
		}
	}
	if last := rec.got()[len(rec.got())-1]; !strings.Contains(last, "stream=false") {
		t.Errorf("stats call must be one-shot, dockerd got %q", last)
	}

	// Stats on a vanished container render the gone note too.
	if w := serve(t, f, containerReq(http.MethodGet, "/api/containers/gone/stats", nil)); w.Code != http.StatusOK ||
		!strings.Contains(w.Body.String(), "containers.goneText") {
		t.Errorf("dockerd 404 stats: status %d, want a containers.goneText note:\n%s", w.Code, w.Body.String())
	}

	// The pure computation: an exited container (no previous sample) shows no CPU.
	zero := &dockerStats{}
	if got := statsViewFor(zero); got.CPU != "—" {
		t.Errorf("no-sample stats CPU = %q, want an em dash", got.CPU)
	}
}

func TestDemuxLogFrames(t *testing.T) {
	frame := func(stream byte, payload string) []byte {
		b := []byte{stream, 0, 0, 0, 0, 0, 0, byte(len(payload))}
		return append(b, payload...)
	}
	streamed := append(frame(1, "hello "), frame(2, "world")...)
	if got := demuxLogFrames(streamed); got != "hello world" {
		t.Errorf("demux = %q, want %q", got, "hello world")
	}
	if got := demuxLogFrames([]byte("raw tty line\n")); got != "raw tty line\n" {
		t.Errorf("tty passthrough = %q", got)
	}
	// A body cut mid-frame keeps its trailing bytes.
	cut := frame(1, "part-one-part-two")[:12] // header + "part"
	if got := demuxLogFrames(cut); got != "part" {
		t.Errorf("truncated frame = %q, want %q", got, "part")
	}
	// Short bodies cannot hide a frame header.
	if got := demuxLogFrames([]byte{1, 0, 0}); got != "\x01\x00\x00" {
		t.Errorf("short body = %q", got)
	}
	// JSON responses (docker error bodies) are not frames.
	if got := demuxLogFrames([]byte(`{"message":"x"}`)); got != `{"message":"x"}` {
		t.Errorf("json passthrough = %q", got)
	}
}

// The decode shapes must not drift from the fragment fields the templates
// read; a silent rename would swap empty rows in.
func TestContainerRowJSON(t *testing.T) {
	var c dockerContainer
	if err := json.Unmarshal([]byte(`{"Id":"abc","Names":["/web"],"Image":"i","State":"running","Status":"Up","Created":1765000000}`), &c); err != nil {
		t.Fatal(err)
	}
	if c.ID != "abc" || c.Names[0] != "/web" || c.State != "running" {
		t.Errorf("decode = %+v", c)
	}
}
