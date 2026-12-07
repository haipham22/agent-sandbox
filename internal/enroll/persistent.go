// Persistent access tokens: long-lived bearer tokens (days…forever) that
// survive restarts, one per project/agent. Only sha256 hashes are stored —
// the token itself is shown exactly once at creation — inside the sandbox's
// state directory, so a restart keeps every colleague's access intact while
// Revoke / RevokeAll cut it on demand.
package enroll

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const persistentFile = "access-tokens.json"

// tokenLifetime maps the owner-page expiry picker to a duration; 0 = forever.
var tokenLifetime = map[string]time.Duration{
	"1w": 7 * 24 * time.Hour,
	"1m": 30 * 24 * time.Hour,
	"3m": 90 * 24 * time.Hour,
	"1y": 365 * 24 * time.Hour,
}

// LifetimeFor resolves an expiry-picker value ("1w", "1m", "3m", "1y",
// "forever") to a duration. "forever" is 0 = no expiry.
func LifetimeFor(choice string) (time.Duration, error) {
	if d, ok := tokenLifetime[choice]; ok {
		return d, nil
	}
	if choice == "forever" {
		return 0, nil
	}
	return 0, fmt.Errorf("unknown expiry %q (use 1w, 1m, 3m, 1y or forever)", choice)
}

// PersistentStore keeps the long-lived access tokens of one sandbox, hashed
// on disk in the sandbox's state directory.
type PersistentStore struct {
	mu     sync.Mutex
	path   string
	now    func() time.Time
	tokens []*persistentToken
}

// persistentToken is one on-disk record. Token is only ever the sha256 hex.
type persistentToken struct {
	Hash       string    `json:"hash"`
	Label      string    `json:"label"`
	CreatedAt  time.Time `json:"createdAt"`
	ExpiresAt  time.Time `json:"expiresAt,omitempty"` // zero = forever
	LastUsedAt time.Time `json:"lastUsedAt"`
	Revoked    bool      `json:"revoked,omitempty"`
}

// TokenInfo is what the owner page lists; the token itself is masked.
type TokenInfo struct {
	Label      string
	Prefix     string // first 8 hex chars of the hash, enough to tell tokens apart
	CreatedAt  time.Time
	ExpiresAt  time.Time // zero = forever
	LastUsedAt time.Time
	Revoked    bool
	Expired    bool
	Sessions   int // filled by the caller (active MCP sessions with this label)
}

// NewPersistentStore opens (or creates) the persistent token file.
func NewPersistentStore(dataDir string) *PersistentStore {
	st := &PersistentStore{
		path: filepath.Join(dataDir, persistentFile),
		now:  time.Now,
	}
	if raw, err := os.ReadFile(st.path); err == nil {
		_ = json.Unmarshal(raw, &st.tokens) // corrupt file = start empty
	}
	st.mu.Lock()
	st.pruneLocked()
	st.mu.Unlock()
	return st
}

// NewPersistent mints one long-lived token for a label: 32 random bytes, hex;
// only the hash is kept. Any previous token with the same label is revoked —
// one active token per label.
func (s *PersistentStore) NewPersistent(label string, lifetime time.Duration) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("agent-sandbox/enroll: %w", err)
	}
	token := hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token)) // hash of the hex string the client presents
	now := s.now()
	entry := &persistentToken{
		Hash:      hex.EncodeToString(sum[:]),
		Label:     label,
		CreatedAt: now,
	}
	if lifetime > 0 {
		entry.ExpiresAt = now.Add(lifetime)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.tokens {
		if e.Label == label {
			e.Revoked = true
		}
	}
	s.tokens = append(s.tokens, entry)
	if err := s.saveLocked(); err != nil {
		return "", err
	}
	return token, nil
}

// Authenticate checks a presented token against the hashes on disk: not
// revoked, not expired, constant-time per entry. LastUsedAt is refreshed.
func (s *PersistentStore) Authenticate(token string) (string, bool) {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	hash := hex.EncodeToString(sum[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.pruneLocked()
	for _, e := range s.tokens {
		if subtle.ConstantTimeCompare([]byte(e.Hash), []byte(hash)) != 1 {
			continue
		}
		if e.Revoked || (!e.ExpiresAt.IsZero() && now.After(e.ExpiresAt)) {
			return "", false
		}
		e.LastUsedAt = now
		if err := s.saveLocked(); err != nil {
			return "", false
		}
		return e.Label, true
	}
	return "", false
}

// Revoke marks every token of a label revoked (and prunes expired ones).
func (s *PersistentStore) Revoke(label string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, e := range s.tokens {
		if e.Label == label && !e.Revoked {
			e.Revoked = true
			changed = true
		}
	}
	if changed {
		_ = s.saveLocked()
	}
	return changed
}

// RevokeAll revokes every persistent token.
func (s *PersistentStore) RevokeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.tokens {
		e.Revoked = true
	}
	_ = s.saveLocked()
}

// List snapshots the visible tokens, newest first, token material masked.
func (s *PersistentStore) List() []TokenInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	out := make([]TokenInfo, 0, len(s.tokens))
	for _, e := range s.tokens {
		if e.Revoked {
			continue
		}
		out = append(out, TokenInfo{
			Label:      e.Label,
			Prefix:     e.Hash[:8],
			CreatedAt:  e.CreatedAt,
			ExpiresAt:  e.ExpiresAt,
			LastUsedAt: e.LastUsedAt,
			Expired:    !e.ExpiresAt.IsZero() && now.After(e.ExpiresAt),
		})
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 { // newest first
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func (s *PersistentStore) pruneLocked() {
	now := s.now()
	kept := s.tokens[:0]
	for _, e := range s.tokens {
		expired := !e.ExpiresAt.IsZero() && now.After(e.ExpiresAt)
		stale := !e.LastUsedAt.IsZero() && now.Sub(e.LastUsedAt) > 90*24*time.Hour
		if !expired && !stale {
			kept = append(kept, e)
		}
	}
	s.tokens = kept
}

func (s *PersistentStore) saveLocked() error {
	raw, err := json.MarshalIndent(s.tokens, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
