package proxy

import (
	"net/http/httptest"
	"strconv"
	"testing"
)

func srvRequest(t *testing.T, srv *Server, remote string, privileged bool) {
	t.Helper()
	r := createReq(t, "docker", map[string]any{
		"Image":      "nginx",
		"HostConfig": map[string]any{"Privileged": privileged},
	})
	r.RemoteAddr = remote
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
}

func TestRecentConnectionsTracksClients(t *testing.T) {
	sock, _, _ := upstreamOn(t)
	srv := proxyOn(sock)

	// One client mixing allowed and denied requests counts once, with both.
	srvRequest(t, srv, "10.0.0.5:4444", false)
	srvRequest(t, srv, "10.0.0.5:4444", true)

	got := srv.RecentConnections()
	if len(got) != 1 {
		t.Fatalf("RecentConnections len = %d, want 1", len(got))
	}
	c := got[0]
	if c.Remote != "10.0.0.5:4444" {
		t.Errorf("remote = %q", c.Remote)
	}
	if c.Requests != 2 {
		t.Errorf("requests = %d, want 2 (allowed + denied both count)", c.Requests)
	}
	if c.CN != "" {
		t.Errorf("cn = %q, want empty without a client cert", c.CN)
	}
	if c.FirstSeen.IsZero() || c.LastSeen.IsZero() {
		t.Error("first/last seen must be set")
	}

	// A different remote address is a different client.
	srvRequest(t, srv, "10.0.0.9:5555", false)
	got = srv.RecentConnections()
	if len(got) != 2 {
		t.Fatalf("after a second client: len = %d, want 2", len(got))
	}
	// Newest first: the freshly seen client leads.
	if got[0].Remote != "10.0.0.9:5555" {
		t.Errorf("newest first: got[0].remote = %q", got[0].Remote)
	}
}

func TestRecentConnectionsNewestFirst(t *testing.T) {
	sock, _, _ := upstreamOn(t)
	srv := proxyOn(sock)

	srvRequest(t, srv, "10.0.0.1:1111", false)
	srvRequest(t, srv, "10.0.0.2:2222", false)
	srvRequest(t, srv, "10.0.0.3:3333", false)
	// Touch the first client again: it becomes the most recent.
	srvRequest(t, srv, "10.0.0.1:1111", false)

	got := srv.RecentConnections()
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3", len(got))
	}
	if got[0].Remote != "10.0.0.1:1111" {
		t.Errorf("most recently active client first, got %q", got[0].Remote)
	}
	if got[1].Remote != "10.0.0.3:3333" {
		t.Errorf("second place should be 10.0.0.3, got %q", got[1].Remote)
	}
}

func TestRecentConnectionsEvictsOldest(t *testing.T) {
	sock, _, _ := upstreamOn(t)
	srv := proxyOn(sock)

	for i := range RecentConnMax + 5 {
		srvRequest(t, srv, remoteFor(i), false)
	}

	got := srv.RecentConnections()
	if len(got) != RecentConnMax {
		t.Fatalf("len = %d, want %d", len(got), RecentConnMax)
	}
	for _, c := range got {
		if c.Remote == remoteFor(0) {
			t.Error("the oldest client was not evicted")
		}
	}
	// The newest client is present and leads.
	if got[0].Remote != remoteFor(RecentConnMax+4) {
		t.Errorf("newest client first, got %q", got[0].Remote)
	}
}

func remoteFor(i int) string {
	return "10.1.0." + strconv.Itoa(i) + ":" + strconv.Itoa(40000+i)
}

func TestRecentConnectionsIsACopy(t *testing.T) {
	sock, _, _ := upstreamOn(t)
	srv := proxyOn(sock)
	srvRequest(t, srv, "10.0.0.5:4444", false)

	got := srv.RecentConnections()
	got[0].Requests = 999
	if srv.RecentConnections()[0].Requests == 999 {
		t.Error("RecentConnections handed out internal state")
	}
}
