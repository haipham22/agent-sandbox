package ui

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"go.uber.org/zap"
)

func TestGuardRefusesCrossSiteAndRebinding(t *testing.T) {
	reached := 0
	h := guard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached++
		w.WriteHeader(http.StatusNoContent)
	}), zap.NewNop().Sugar())

	cases := []struct {
		name    string
		method  string
		host    string
		headers map[string]string
		want    int
	}{
		{"page itself", http.MethodPost, "localhost:8080", map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "http://localhost:8080"}, http.StatusNoContent},
		{"curl / launcher (no browser headers)", http.MethodPost, "127.0.0.1:8081", nil, http.StatusNoContent},
		{"LAN IP with --allow-hosts", http.MethodGet, "192.168.1.20:8080", nil, http.StatusNoContent},
		{"IPv6 loopback", http.MethodGet, "[::1]:8080", nil, http.StatusNoContent},
		{"CSRF via fetch metadata", http.MethodPost, "localhost:8080", map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"CSRF via Origin", http.MethodPost, "localhost:8080", map[string]string{"Origin": "http://evil.example"}, http.StatusForbidden},
		{"CSRF DELETE", http.MethodDelete, "localhost:8080", map[string]string{"Origin": "http://evil.example"}, http.StatusForbidden},
		{"DNS rebinding read", http.MethodGet, "evil.example:8080", nil, http.StatusForbidden},
		{"DNS rebinding same-origin write", http.MethodPost, "evil.example:8080", map[string]string{"Origin": "http://evil.example:8080", "Sec-Fetch-Site": "same-origin"}, http.StatusForbidden},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := reached
			r := httptest.NewRequest(c.method, "/api/clean", nil)
			r.Host = c.host
			for k, v := range c.headers {
				r.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != c.want {
				t.Fatalf("status = %d, want %d (%s)", w.Code, c.want, w.Body.String())
			}
			if c.want == http.StatusForbidden && reached != before {
				t.Fatal("a refused request must never reach the handler")
			}
		})
	}
}
