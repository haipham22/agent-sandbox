// Deny ring buffer: the proxy keeps the most recent blocked requests in
// memory so the owner's UI can show them without reading the JSON stdout
// access log. Recording is independent of LogOutput — even with stdout
// logging disabled the UI still gets its entries.
package proxy

import (
	"time"
)

// DenyLogSize is how many recent denied requests the proxy keeps in memory.
const DenyLogSize = 50

// DenyEntry describes one blocked request, as shown in the owner's UI.
type DenyEntry struct {
	Time   time.Time `json:"time"`
	Method string    `json:"method"`
	Path   string    `json:"path"`
	CN     string    `json:"cn,omitempty"`
	Reason string    `json:"reason,omitempty"`
	Image  string    `json:"image,omitempty"`
}

// recordDeny appends e to the ring, dropping the oldest entry once full.
func (s *Server) recordDeny(e DenyEntry) {
	s.denyMu.Lock()
	defer s.denyMu.Unlock()
	if len(s.denies) >= DenyLogSize {
		copy(s.denies, s.denies[len(s.denies)-DenyLogSize+1:])
		s.denies = s.denies[:DenyLogSize-1]
	}
	s.denies = append(s.denies, e)
}

// DenyLog returns the most recent denied requests, newest first. The result is
// a copy; callers may keep or mutate it freely.
func (s *Server) DenyLog() []DenyEntry {
	s.denyMu.Lock()
	defer s.denyMu.Unlock()
	out := make([]DenyEntry, len(s.denies))
	for i, e := range s.denies {
		out[len(s.denies)-1-i] = e
	}
	return out
}
