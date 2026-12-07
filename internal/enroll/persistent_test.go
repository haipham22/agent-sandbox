package enroll

import (
	"testing"
	"time"
)

func TestPersistentTokenLifecycle(t *testing.T) {
	dir := t.TempDir()
	s := NewPersistentStore(dir)

	tok, err := s.NewPersistent("web-admin", 30*24*time.Hour)
	if err != nil || len(tok) != 64 {
		t.Fatalf("NewPersistent: %v, len=%d", err, len(tok))
	}
	if label, ok := s.Authenticate(tok); !ok || label != "web-admin" {
		t.Errorf("Authenticate = %q, %v", label, ok)
	}
	// The token survives a restart: a fresh store over the same file.
	if label, ok := NewPersistentStore(dir).Authenticate(" " + tok + " "); !ok || label != "web-admin" {
		t.Errorf("after restart: %q, %v", label, ok)
	}
	// List masks the material.
	infos := s.List()
	if len(infos) != 1 || infos[0].Label != "web-admin" || infos[0].Prefix == "" {
		t.Errorf("List = %+v", infos)
	}
	// Garbage never matches.
	if _, ok := s.Authenticate("nope"); ok {
		t.Error("garbage token accepted")
	}
	// Revoke kills it, also for a store loaded afterwards.
	s.Revoke("web-admin")
	if _, ok := s.Authenticate(tok); ok {
		t.Error("revoked token still authenticates")
	}
	if _, ok := NewPersistentStore(dir).Authenticate(tok); ok {
		t.Error("revocation must survive a restart")
	}
}

func TestPersistentExpiryAndRotation(t *testing.T) {
	dir := t.TempDir()
	s := NewPersistentStore(dir)
	now := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { return now }

	// Short-lived token expires and is pruned from the list.
	tok, _ := s.NewPersistent("old", time.Second)
	s.now = func() time.Time { return now.Add(time.Hour) }
	if _, ok := s.Authenticate(tok); ok {
		t.Error("expired token accepted")
	}
	if infos := s.List(); len(infos) != 0 {
		t.Errorf("expired token must be pruned from the list, got %+v", infos)
	}

	// Same label rotates: the old one dies, the new one lives.
	tok2, _ := s.NewPersistent("web", 30*24*time.Hour)
	tok3, _ := s.NewPersistent("web", 30*24*time.Hour)
	if _, ok := s.Authenticate(tok2); ok {
		t.Error("rotated-out token still authenticates")
	}
	if _, ok := s.Authenticate(tok3); !ok {
		t.Error("the newest token must authenticate")
	}

	// Forever tokens never expire.
	s.now = func() time.Time { return now.Add(400 * 24 * time.Hour) }
	tokF, _ := s.NewPersistent("forever-proj", 0)
	s.now = func() time.Time { return now.Add(4000 * 24 * time.Hour) }
	if _, ok := s.Authenticate(tokF); !ok {
		t.Error("a forever token expired")
	}
	if _, err := LifetimeFor("2w"); err == nil {
		t.Error("unknown expiry choices must be refused")
	}
}
