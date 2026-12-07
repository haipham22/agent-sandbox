package ui

import (
	"net"
	"net/http"
	"strings"

	"go.uber.org/zap"
)

// guard protects the login-less owner page from other websites open in the
// owner's browser:
//
//   - Cross-site requests that change state (CSRF: a page posting to
//     localhost:8080/api/clean) are refused by the standard library's
//     CrossOriginProtection, which reads Sec-Fetch-Site / Origin. Clients
//     that send neither (curl, the launcher) are unaffected.
//   - Requests whose Host is a domain name are refused. That defeats DNS
//     rebinding: an attacker's domain re-pointed at 127.0.0.1 would otherwise
//     be same-origin and could read freshly minted tokens or the advanced
//     commands that embed the client key. The page is only ever opened as
//     localhost or an IP literal (127.0.0.1, or a LAN IP with --allow-hosts).
func guard(next http.Handler, logger *zap.SugaredLogger) http.Handler {
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logger.Warnw("refused a cross-site request", "method", r.Method, "path", r.URL.Path,
			"origin", r.Header.Get("Origin"), "fetchSite", r.Header.Get("Sec-Fetch-Site"))
		fail(w, http.StatusForbidden, "cross-site requests are refused — open the owner page directly")
	}))
	protected := cop.Handler(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowedHost(r.Host) {
			logger.Warnw("refused a request for a non-IP host", "host", r.Host, "path", r.URL.Path)
			fail(w, http.StatusForbidden, "open the owner page as http://localhost:<port> or by IP address")
			return
		}
		protected.ServeHTTP(w, r)
	})
}

// allowedHost accepts "localhost" and IP literals, with or without a port.
func allowedHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	return strings.EqualFold(host, "localhost") || net.ParseIP(host) != nil
}
