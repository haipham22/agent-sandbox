// Recent client tracking: the proxy remembers who has been talking to the
// mTLS API so the owner's UI can show recent connections. Allowed and denied
// requests both count — the point is who connected, not what they got.
package proxy

import (
	"net/http"
	"sort"
	"time"
)

// RecentConnMax is how many distinct clients the proxy keeps.
const RecentConnMax = 20

// Connection describes one API client seen by the proxy.
type Connection struct {
	CN        string    `json:"cn"`
	Remote    string    `json:"remote"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	Requests  int64     `json:"requests"`
}

// recordConn touches the entry for this client (CN + remote address),
// creating it on first sight and evicting the oldest-by-last-seen client
// once more than RecentConnMax are remembered.
func (s *Server) recordConn(r *http.Request) {
	cn := clientCN(r)
	remote := r.RemoteAddr
	key := cn + "\x00" + remote

	s.connMu.Lock()
	defer s.connMu.Unlock()
	now := time.Now().UTC()
	if c, ok := s.conns[key]; ok {
		c.LastSeen = now
		c.Requests++
		return
	}
	if len(s.conns) >= RecentConnMax {
		oldest := ""
		var oldestSeen time.Time
		for k, c := range s.conns {
			if oldest == "" || c.LastSeen.Before(oldestSeen) {
				oldest, oldestSeen = k, c.LastSeen
			}
		}
		delete(s.conns, oldest)
	}
	s.conns[key] = &Connection{CN: cn, Remote: remote, FirstSeen: now, LastSeen: now, Requests: 1}
}

// RecentConnections returns the tracked clients, most recently active first.
// The result is a snapshot copy; callers may keep or mutate it freely.
func (s *Server) RecentConnections() []Connection {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	out := make([]Connection, 0, len(s.conns))
	for _, c := range s.conns {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}
