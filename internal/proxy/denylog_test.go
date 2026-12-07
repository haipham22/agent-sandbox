package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func deniedCreate(t *testing.T, srv *Server, image string) {
	t.Helper()
	r := createReq(t, "docker", map[string]any{
		"Image":      image,
		"HostConfig": map[string]any{"Privileged": true},
	})
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
}

func TestDenyLogRecordsDenials(t *testing.T) {
	sock, _, _ := upstreamOn(t)
	srv := proxyOn(sock)

	deniedCreate(t, srv, "nginx")
	deniedCreate(t, srv, "redis")

	got := srv.DenyLog()
	if len(got) != 2 {
		t.Fatalf("DenyLog len = %d, want 2", len(got))
	}
	newest := got[0]
	if newest.Method != http.MethodPost || newest.Path != "/containers/create" {
		t.Errorf("newest entry = %s %s, want POST /containers/create", newest.Method, newest.Path)
	}
	if newest.Image != "redis" {
		t.Errorf("newest entry image = %q, want redis (newest first)", newest.Image)
	}
	if newest.Time.IsZero() {
		t.Error("entry time is zero")
	}
	if got[1].Image != "nginx" {
		t.Errorf("older entry image = %q, want nginx", got[1].Image)
	}
	if newest.CN != "" {
		t.Errorf("CN = %q, want empty without a client cert", newest.CN)
	}
	if newest.Reason == "" {
		t.Error("entry must carry the policy reason")
	}
}

func TestDenyLogRingWraps(t *testing.T) {
	sock, _, _ := upstreamOn(t)
	srv := proxyOn(sock)

	const extra = 20
	for i := range DenyLogSize + extra {
		deniedCreate(t, srv, "img"+string(rune('a'+i%26))+string(rune('0'+i%10)))
	}

	got := srv.DenyLog()
	if len(got) != DenyLogSize {
		t.Fatalf("DenyLog len = %d, want %d", len(got), DenyLogSize)
	}

	// Newest first: the very last denied request must lead the list, and the
	// oldest DenyLogSize extra entries must have been evicted.
	want := "img" + string(rune('a'+(DenyLogSize+extra-1)%26)) + string(rune('0'+(DenyLogSize+extra-1)%10))
	if got[0].Image != want {
		t.Errorf("newest image = %q, want %q", got[0].Image, want)
	}

	// A copy, not the internal slice: mutating it must not corrupt the log.
	got[0].Image = "tampered"
	if srv.DenyLog()[0].Image != want {
		t.Error("DenyLog handed out its internal slice")
	}
}

func TestDenyLogAllowsAreNotRecorded(t *testing.T) {
	sock, _, _ := upstreamOn(t)
	srv := proxyOn(sock)

	r := createReq(t, "docker", map[string]any{"Image": "nginx"})
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201", w.Code)
	}
	if got := srv.DenyLog(); len(got) != 0 {
		t.Errorf("DenyLog len = %d, want 0 after an allowed request", len(got))
	}
}
