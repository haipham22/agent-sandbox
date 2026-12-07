package mcpserver

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// session is one MCP client connection (one agent session). It starts
// locked; a one-time token — from the Authorization header at initialize or
// from the connect tool — unlocks it for the rest of its life. When the agent
// session ends, the session idles out; a new agent session needs a new token.
type session struct {
	id       string
	remote   string // client IP, used to attribute Docker calls in the logs
	created  time.Time
	lastSeen time.Time
	unlocked bool
	label    string // project label carried by the token
	// authHint explains why an Authorization header did not unlock the
	// session (stale token in .mcp.json), surfaced by the next tool call.
	authHint string
}

// cn is the identity Docker calls of this session carry in the logs.
func (s *session) cn() string {
	if s.label == "" {
		return "mcp"
	}
	return "mcp-" + s.label
}

type sessionStore struct {
	mu      sync.Mutex
	idleTTL time.Duration
	maxTTL  time.Duration
	byID    map[string]*session
	now     func() time.Time
}

func newSessionStore(idleTTL, maxTTL time.Duration) *sessionStore {
	return &sessionStore{idleTTL: idleTTL, maxTTL: maxTTL, byID: map[string]*session{}, now: time.Now}
}

func (st *sessionStore) create(remote string) (*session, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	now := st.now()
	s := &session{id: hex.EncodeToString(raw), remote: remote, created: now, lastSeen: now}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.pruneLocked(now)
	st.byID[s.id] = s
	return s, nil
}

// get returns a live session and refreshes its idle timer; nil when the id is
// unknown, expired or revoked.
func (st *sessionStore) get(id string) *session {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.now()
	st.pruneLocked(now)
	s := st.byID[id]
	if s != nil {
		s.lastSeen = now
	}
	return s
}

// state reads the mutable fields under the lock: requests of one session may
// run concurrently with the connect tool unlocking it.
func (st *sessionStore) state(s *session) (unlocked bool, cn, hint string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	return s.unlocked, s.cn(), s.authHint
}

// update runs fn under the store lock so session fields change atomically.
func (st *sessionStore) update(s *session, fn func(*session)) {
	st.mu.Lock()
	defer st.mu.Unlock()
	fn(s)
}

func (st *sessionStore) remove(id string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	delete(st.byID, id)
}

// revokeAll ends every session: the clients' next request gets a 404 and has
// to start over with a fresh token.
func (st *sessionStore) revokeAll() {
	st.mu.Lock()
	defer st.mu.Unlock()
	clear(st.byID)
}

func (st *sessionStore) unlockedCount() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.pruneLocked(st.now())
	n := 0
	for _, s := range st.byID {
		if s.unlocked {
			n++
		}
	}
	return n
}

func (st *sessionStore) pruneLocked(now time.Time) {
	for id, s := range st.byID {
		if now.Sub(s.lastSeen) > st.idleTTL || now.Sub(s.created) > st.maxTTL {
			delete(st.byID, id)
		}
	}
}
