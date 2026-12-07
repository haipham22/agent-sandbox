package pki

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	return NewStore(t.TempDir())
}

func caFingerprint(t *testing.T, s *Store) string {
	t.Helper()
	info, err := s.Status("")
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	return info.CAFingerprint
}

func serverSANs(t *testing.T, s *Store) []string {
	t.Helper()
	info, err := s.Status("")
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	return info.ServerSANs
}

func wantContains(t *testing.T, got []string, want ...string) {
	t.Helper()
	for _, w := range want {
		found := false
		for _, g := range got {
			if g == w {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("list %v does not contain %q", got, w)
		}
	}
}

func TestIssueClientCertWithTTL(t *testing.T) {
	s := newStore(t)
	if err := s.Ensure("127.0.0.1"); err != nil {
		t.Fatalf("Ensure: %v", err)
	}

	certPEM, keyPEM, err := s.IssueClientCert(24*time.Hour, "")
	if err != nil {
		t.Fatalf("IssueClientCert: %v", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("issued pair does not parse: %v", err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatalf("parse issued cert: %v", err)
	}
	if cert.Subject.CommonName != "agent" {
		t.Errorf("CN = %q, want agent", cert.Subject.CommonName)
	}
	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		t.Error("issued cert lacks the digital-signature key usage")
	}

	// Lifetime honours the TTL (NotBefore is backdated one hour).
	life := cert.NotAfter.Sub(cert.NotBefore)
	if life < 23*time.Hour || life > 25*time.Hour {
		t.Errorf("lifetime = %v, want ~24h", life)
	}

	// It chains to the store's CA and works as a client cert.
	pool := x509.NewCertPool()
	info, err := s.Status("")
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	caPEM, _, _, err := s.ClientPEMs()
	if err != nil {
		t.Fatalf("ClientPEMs: %v", err)
	}
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("cannot parse CA pem")
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Errorf("issued cert does not verify against the CA: %v", err)
	}

	// A shorter TTL is honoured too.
	certPEM2, _, err := s.IssueClientCert(1*time.Hour, "proj-1")
	if err != nil {
		t.Fatalf("IssueClientCert 1h: %v", err)
	}
	block, _ := pem.Decode(certPEM2)
	if block == nil {
		t.Fatal("no CERTIFICATE block for the 1h cert")
	}
	cert2, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse 1h cert: %v", err)
	}
	if life2 := cert2.NotAfter.Sub(cert2.NotBefore); life2 < 59*time.Minute || life2 > 61*time.Minute {
		t.Errorf("1h cert lifetime = %v", life2)
	}

	// Issuing did not disturb the stored set.
	if info2, err := s.Status(""); err != nil || info2.CAFingerprint != info.CAFingerprint {
		t.Errorf("stored CA changed by IssueClientCert (err=%v)", err)
	}
}

func TestEnsureGenerates(t *testing.T) {
	s := newStore(t)
	if err := s.Ensure("192.168.1.10"); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	for _, f := range Files {
		if _, err := os.Stat(filepath.Join(s.Dir(), f)); err != nil {
			t.Fatalf("%s not written: %v", f, err)
		}
	}
	wantContains(t, serverSANs(t, s), "192.168.1.10", "127.0.0.1", "::1", "localhost")

	// Lifetimes: CA ~10y, leaves ~5y.
	info, err := s.Status("192.168.1.10")
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if until := time.Until(info.CANotAfter); until < 9*365*24*time.Hour {
		t.Errorf("CA expires in %v, want ~10 years", until)
	}
	if until := time.Until(info.ServerNotAfter); until < 4*365*24*time.Hour {
		t.Errorf("server cert expires in %v, want ~5 years", until)
	}
	if info.ClientCN != "agent" {
		t.Errorf("client CN = %q, want agent", info.ClientCN)
	}
	if !info.CoversHostIP {
		t.Error("server cert should cover the host IP")
	}

	// Client material is pem and parses.
	ca, cert, key, err := s.ClientPEMs()
	if err != nil {
		t.Fatalf("ClientPEMs: %v", err)
	}
	if pem, _ := pem.Decode(ca); pem == nil || pem.Type != "CERTIFICATE" {
		t.Error("ca pem malformed")
	}
	if pem, _ := pem.Decode(cert); pem == nil || pem.Type != "CERTIFICATE" {
		t.Error("client cert pem malformed")
	}
	if pem, _ := pem.Decode(key); pem == nil || pem.Type != "EC PRIVATE KEY" {
		t.Error("client key pem malformed")
	}
}

func TestEnsureKeepsValidSet(t *testing.T) {
	s := newStore(t)
	if err := s.Ensure("192.168.1.10"); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	fp := caFingerprint(t, s)
	sans := serverSANs(t, s)
	if err := s.Ensure("192.168.1.10"); err != nil {
		t.Fatalf("second Ensure: %v", err)
	}
	if fp2 := caFingerprint(t, s); fp2 != fp {
		t.Error("valid set was regenerated")
	}
	if sans2 := serverSANs(t, s); len(sans2) != len(sans) {
		t.Error("server cert was reissued unnecessarily")
	}
}

func TestEnsureReissuesServerCertOnIPChange(t *testing.T) {
	s := newStore(t)
	if err := s.Ensure("192.168.1.10"); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	fp := caFingerprint(t, s)

	// A different host IP reissues only the server cert: same CA, same client.
	if err := s.Ensure("10.0.0.5"); err != nil {
		t.Fatalf("Ensure with new IP: %v", err)
	}
	if fp2 := caFingerprint(t, s); fp2 != fp {
		t.Error("CA must not change when only the host IP changes")
	}
	wantContains(t, serverSANs(t, s), "10.0.0.5")
	info, err := s.Status("192.168.1.10")
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if info.CoversHostIP {
		t.Error("old IP should no longer be covered after reissue")
	}
}

func TestRotateReplacesEverything(t *testing.T) {
	s := newStore(t)
	if err := s.Ensure("192.168.1.10"); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	_, oldCert, _, err := s.ClientPEMs()
	if err != nil {
		t.Fatalf("ClientPEMs: %v", err)
	}
	fp := caFingerprint(t, s)

	if err := s.Rotate("192.168.1.10"); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if fp2 := caFingerprint(t, s); fp2 == fp {
		t.Error("rotate must issue a new CA")
	}
	_, newCert, _, err := s.ClientPEMs()
	if err != nil {
		t.Fatalf("ClientPEMs: %v", err)
	}
	if string(newCert) == string(oldCert) {
		t.Error("rotate must issue a new client cert")
	}
	if info, err := s.Status("192.168.1.10"); err != nil || !info.CoversHostIP {
		t.Fatalf("rotated set broken: %v (covers=%v)", err, info != nil && info.CoversHostIP)
	}
}

func TestReloadIfChanged(t *testing.T) {
	a := newStore(t)
	if err := a.Ensure("192.168.1.10"); err != nil {
		t.Fatalf("Ensure: %v", err)
	}

	// A second store over the same directory plays the role of `sandboxd
	// rotate` running in another process.
	b := NewStore(a.Dir())
	if err := b.Rotate("192.168.1.10"); err != nil {
		t.Fatalf("Rotate (other process): %v", err)
	}

	changed, err := a.ReloadIfChanged()
	if err != nil {
		t.Fatalf("ReloadIfChanged: %v", err)
	}
	if !changed {
		t.Fatal("rewritten files were not detected")
	}
	fpA := caFingerprint(t, a)
	fpB := caFingerprint(t, b)
	if fpA != fpB {
		t.Errorf("store a has %s, rotated store b has %s — reload did not pick the new CA up", fpA, fpB)
	}

	// Unchanged files reload to (false, nil).
	changed, err = a.ReloadIfChanged()
	if err != nil {
		t.Fatalf("second ReloadIfChanged: %v", err)
	}
	if changed {
		t.Error("unchanged files must not report a change")
	}
}

func TestReloadIfChangedMissingFiles(t *testing.T) {
	s := newStore(t)
	if _, err := s.ReloadIfChanged(); err == nil {
		t.Fatal("missing files must be an error, not a regeneration trigger")
	}
	s2 := newStore(t)
	if err := s2.Ensure(""); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if err := os.Remove(filepath.Join(s2.Dir(), FileClientKey)); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, err := s2.ReloadIfChanged(); err == nil {
		t.Fatal("a deleted pem file must be an error")
	}
}

func TestInvalidHostIP(t *testing.T) {
	s := newStore(t)
	if err := s.Ensure("not-an-ip"); err == nil {
		t.Fatal("invalid host IP must be rejected")
	}
	if err := s.Rotate("999.1.2.3"); err == nil {
		t.Fatal("invalid rotate host IP must be rejected")
	}
}

func TestEnsureRecoversFromCorruptFiles(t *testing.T) {
	s := newStore(t)
	if err := s.Ensure(""); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir(), FileServerCert), []byte("garbage"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := s.Ensure(""); err != nil {
		t.Fatalf("Ensure must regenerate from corrupt files: %v", err)
	}
	if _, err := s.Status(""); err != nil {
		t.Fatalf("Status after recovery: %v", err)
	}
}

func TestTLSConfigHotSwap(t *testing.T) {
	s := newStore(t)
	if err := s.Ensure("127.0.0.1"); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	cfg := s.TLSConfig()
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Errorf("MinVersion = %v, want TLS 1.3", cfg.MinVersion)
	}
	if cfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Errorf("ClientAuth = %v, want RequireAndVerifyClientCert", cfg.ClientAuth)
	}
	before := cfg.Certificates[0].Certificate[0]

	if err := s.Rotate("127.0.0.1"); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	// The initial config's static fields are stale, but GetConfigForClient —
	// what the TLS server actually uses per handshake — must hand out the new
	// bundle.
	var after []byte
	t.Run("GetConfigForClient", func(t *testing.T) {
		fresh, err := cfg.GetConfigForClient(nil)
		if err != nil {
			t.Fatalf("GetConfigForClient: %v", err)
		}
		if fresh.MinVersion != tls.VersionTLS13 || fresh.ClientAuth != tls.RequireAndVerifyClientCert {
			t.Fatal("per-handshake config lost its security settings")
		}
		after = fresh.Certificates[0].Certificate[0]
	})
	if string(after) == string(before) {
		t.Error("handshake config still serves the pre-rotate server cert")
	}
	if len(cfg.ClientCAs.Subjects()) == 0 { //nolint:staticcheck // pool introspection
		t.Error("root pool empty")
	}
	_ = x509.NewCertPool // keep import if the check above is adjusted
}

func TestAtomicWriteNoPartialFiles(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "x.pem")
	if err := atomicWrite(target, []byte("hello"), 0o600); err != nil {
		t.Fatalf("atomicWrite: %v", err)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "hello" {
		t.Fatalf("read back: %v %q", err, data)
	}
	fi, err := os.Stat(target)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode: %v %v", err, fi)
	}
	// No temp leftovers.
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("temp files left behind: %v", entries)
	}
}

// Regression from dogfood wave 2: a fresh sandboxd process loading a cert
// set whose server cert lacks the new host IP hit reissueServerLocked before
// any bundle had ever been set — nil deref, sandboxd exited 2 with the trace
// hidden by the launcher's log filter. Ensure must set the loaded bundle
// before reissuing.
func TestEnsureReissueOnFreshProcess(t *testing.T) {
	dir := t.TempDir()
	first := NewStore(dir)
	if err := first.Ensure(""); err != nil { // localhost-only server cert
		t.Fatalf("Ensure without IP: %v", err)
	}
	second := NewStore(dir) // the next container start: brand-new process
	if err := second.Ensure("192.168.110.24"); err != nil {
		t.Fatalf("Ensure with LAN IP on a fresh process: %v", err)
	}
	info, err := second.Status("192.168.110.24")
	if err != nil || !info.CoversHostIP {
		t.Errorf("server cert must cover the LAN IP after reissue (err=%v)", err)
	}
	// The client certificate survives the reissue.
	_, cert, _, _ := second.ClientPEMs()
	if len(cert) == 0 {
		t.Error("client cert missing after reissue")
	}
}
