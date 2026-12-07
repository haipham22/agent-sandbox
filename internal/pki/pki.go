// Package pki keeps the sandbox's certificate authority and the server and
// client certificates it signs. Everything lives in SANDBOX_DATA_DIR:
//
//	ca.pem            root CA certificate (10 years)
//	ca-key.pem        root CA private key (0600; needed to reissue the server
//	                  cert when the host IP changes, and to rotate in-process)
//	server-cert.pem   TLS server cert, SAN = host IP + localhost (5 years)
//	server-key.pem
//	client-cert.pem   client cert CN=agent, for the agent machine (5 years)
//	client-key.pem
//
// Ensure() loads-or-generates, Rotate() replaces the whole set, and
// ReloadIfChanged() picks up files another process (sandboxd rotate) rewrote
// while the server keeps running — hot reload through
// tls.Config.GetConfigForClient reading an atomic bundle pointer swap.
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	FileCA         = "ca.pem"
	FileCAKey      = "ca-key.pem"
	FileServerCert = "server-cert.pem"
	FileServerKey  = "server-key.pem"
	FileClientCert = "client-cert.pem"
	FileClientKey  = "client-key.pem"
)

// Files lists the pem files in hashing order.
var Files = []string{
	FileCA, FileCAKey, FileServerCert, FileServerKey, FileClientCert, FileClientKey,
}

const (
	caValidity    = 10 * 365 * 24 * time.Hour
	leafValidity  = 5 * 365 * 24 * time.Hour
	organization  = "agent-sandbox"
	clientCN      = "agent"
	serverCN      = "agent-sandbox server"
	directoryMode = 0o700
	keyFileMode   = 0o600
	certFileMode  = 0o644
)

// Store is the certificate store rooted at one directory.
type Store struct {
	dir     string
	mu      sync.Mutex
	bundle  atomic.Pointer[bundle]
	sum     [sha256.Size]byte
	haveSum bool
}

// bundle is an immutable snapshot of the certificate set. Loads of the pointer
// are what makes hot reload work: swapping it changes every TLS handshake that
// starts afterwards, without touching connections already established.
type bundle struct {
	caPEM, caKeyPEM             []byte
	serverCertPEM, serverKeyPEM []byte
	clientCertPEM, clientKeyPEM []byte

	caPool    *x509.CertPool
	serverTLS *tls.Certificate
	clientTLS *tls.Certificate

	caCert     *x509.Certificate
	serverCert *x509.Certificate
	clientCert *x509.Certificate

	hostIP string
}

// NewStore returns a store backed by dir (created on demand).
func NewStore(dir string) *Store { return &Store{dir: dir} }

// Dir is the directory the store keeps its files in.
func (s *Store) Dir() string { return s.dir }

// Ensure loads the certificate set if it is valid and still covers hostIP;
// otherwise it (re)issues whatever is missing. Safe to call on every start.
func (s *Store) Ensure(hostIP string) error {
	if err := validateHostIP(hostIP); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	b, err := s.load()
	switch {
	case err == nil && coversIP(b.serverCert, hostIP):
		s.set(b)
		return nil
	case err == nil:
		// The authority and client cert are fine; only the server cert lacks
		// the host IP in its SANs. Set the loaded bundle first: reissue
		// builds on it (and used to nil-deref on the very first call).
		s.set(b)
		return s.reissueServerLocked(hostIP)
	default:
		// Missing or corrupt files: start from a fresh authority.
		return s.rotateLocked(hostIP)
	}
}

// Rotate replaces the CA, the server cert and the client cert. Every
// connection made with the old set stops working at the next handshake, and
// ReloadIfChanged() on a running server picks the new set up.
func (s *Store) Rotate(hostIP string) error {
	if err := validateHostIP(hostIP); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rotateLocked(hostIP)
}

func (s *Store) rotateLocked(hostIP string) error {
	caKey, caDER, err := newCA()
	if err != nil {
		return err
	}
	srvKey, srvDER, err := issue(caCertFromDER(caDER), caDER, caKey, leafParams{
		commonName: serverCN, serverAuth: true, hostIP: hostIP,
	})
	if err != nil {
		return err
	}
	cliKey, cliDER, err := issue(caCertFromDER(caDER), caDER, caKey, leafParams{
		commonName: clientCN, clientAuth: true,
	})
	if err != nil {
		return err
	}

	b := &bundle{
		caPEM:         pemBlock("CERTIFICATE", caDER),
		caKeyPEM:      marshalKeyPem(caKey),
		serverCertPEM: pemBlock("CERTIFICATE", srvDER),
		serverKeyPEM:  marshalKeyPem(srvKey),
		clientCertPEM: pemBlock("CERTIFICATE", cliDER),
		clientKeyPEM:  marshalKeyPem(cliKey),
		hostIP:        hostIP,
	}
	if err := b.parse(); err != nil {
		return err
	}
	if err := s.writeAll(b); err != nil {
		return err
	}
	s.set(b)
	return nil
}

// reissueServerLocked keeps the CA and the client cert, and signs a fresh
// server cert whose SANs cover hostIP.
func (s *Store) reissueServerLocked(hostIP string) error {
	cur := s.bundle.Load()
	caCert, err := parseCertPEM(cur.caPEM)
	if err != nil {
		return err
	}
	caKey, err := parseKeyPEM(cur.caKeyPEM)
	if err != nil {
		return fmt.Errorf("ca-key.pem: %w", err)
	}
	srvKey, srvDER, err := issue(caCert, caCert.Raw, caKey, leafParams{
		commonName: serverCN, serverAuth: true, hostIP: hostIP,
	})
	if err != nil {
		return err
	}
	b := &bundle{
		caPEM:         cur.caPEM,
		caKeyPEM:      cur.caKeyPEM,
		serverCertPEM: pemBlock("CERTIFICATE", srvDER),
		serverKeyPEM:  marshalKeyPem(srvKey),
		clientCertPEM: cur.clientCertPEM,
		clientKeyPEM:  cur.clientKeyPEM,
		hostIP:        hostIP,
	}
	if err := b.parse(); err != nil {
		return err
	}
	if err := s.writeFiles(b, FileServerCert, FileServerKey); err != nil {
		return err
	}
	s.set(b)
	return nil
}

// Load reads the certificate set from disk into the store without generating
// anything. Read-only consumers (connect, status) call this; it fails when the
// set is missing or unreadable.
func (s *Store) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := s.load()
	if err != nil {
		return err
	}
	s.set(b)
	return nil
}

// ReloadIfChanged re-reads the pem files when their combined sha256 changed on
// disk (another process ran `sandboxd rotate`). Missing files are an error,
// not a trigger to regenerate: a running server must not silently mint a new
// authority for itself.
func (s *Store) ReloadIfChanged() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sum, err := s.hashFiles()
	if err != nil {
		return false, err
	}
	if s.haveSum && sum == s.sum {
		return false, nil
	}
	b, err := s.load()
	if err != nil {
		return false, err
	}
	s.set(b)
	return true, nil
}

// TLSConfig builds the TLS server configuration. GetConfigForClient hands out
// a config built from the current bundle on every handshake, so Rotate and
// ReloadIfChanged take effect without restarting the server.
func (s *Store) TLSConfig() *tls.Config {
	b := s.bundle.Load()
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    b.caPool,
		Certificates: []tls.Certificate{*b.serverTLS},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return s.bundle.Load().serverConfig(), nil
		},
	}
}

// ClientPEMs returns the material an agent machine needs: the CA certificate,
// the client certificate and the client key, all in pem form.
func (s *Store) ClientPEMs() (ca, cert, key []byte, err error) {
	b := s.bundle.Load()
	if b == nil {
		return nil, nil, nil, errors.New("agent-sandbox: certificate store is not loaded")
	}
	return b.caPEM, b.clientCertPEM, b.clientKeyPEM, nil
}

// IssueClientCert signs a fresh short-lived client certificate with the
// current CA, without touching the stored certificate set: enrolled material
// lives only on the agent machine and dies by TTL. An empty cn means the
// default "agent"; a label suffix (agent-<label>) lets tenants on a shared
// machine keep distinguishable identities. ttl rounds down to a minimum of
// one minute.
func (s *Store) IssueClientCert(ttl time.Duration, cn string) (certPEM, keyPEM []byte, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.bundle.Load()
	if b == nil {
		return nil, nil, errors.New("agent-sandbox: certificate store is not loaded")
	}
	if cn == "" {
		cn = clientCN
	}
	caCert, err := parseCertPEM(b.caPEM)
	if err != nil {
		return nil, nil, err
	}
	caKey, err := parseKeyPEM(b.caKeyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("ca-key.pem: %w", err)
	}
	if ttl < time.Minute {
		ttl = time.Minute
	}
	key, der, err := issue(caCert, caCert.Raw, caKey, leafParams{
		commonName: cn, clientAuth: true, validity: ttl,
	})
	if err != nil {
		return nil, nil, err
	}
	return pemBlock("CERTIFICATE", der), marshalKeyPem(key), nil
}

// EnrollTLSConfig is the TLS configuration for the enrollment listener: the
// same server certificate chain as the proxy, but a client certificate is
// optional (the bearer token does the authenticating). GetConfigForClient
// keeps rotations hot, matching TLSConfig.
func (s *Store) EnrollTLSConfig() *tls.Config {
	b := s.bundle.Load()
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		ClientAuth:   tls.VerifyClientCertIfGiven,
		Certificates: []tls.Certificate{*b.serverTLS},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			cur := s.bundle.Load()
			return &tls.Config{
				MinVersion:   tls.VersionTLS12,
				ClientAuth:   tls.VerifyClientCertIfGiven,
				Certificates: []tls.Certificate{*cur.serverTLS},
			}, nil
		},
	}
}

// Info describes a loaded certificate set, for the status command.
type Info struct {
	HostIP         string    `json:"hostIP"`
	CASerial       string    `json:"caSerial"`
	CAFingerprint  string    `json:"caFingerprint"`
	CANotAfter     time.Time `json:"caNotAfter"`
	ServerNotAfter time.Time `json:"serverNotAfter"`
	ServerSANs     []string  `json:"serverSANs"`
	ClientCN       string    `json:"clientCN"`
	ClientNotAfter time.Time `json:"clientNotAfter"`
	CoversHostIP   bool      `json:"coversHostIP"`
}

// HostIP recovers the configured LAN IP from the server certificate's SANs:
// the host IP is issued ahead of the localhost entries, so the first
// non-loopback IP SAN is the one the owner (or the env) set. Changing the IP
// reissues the server certificate, so this always reflects the current one.
// Empty when there is no certificate set yet or no LAN IP was configured.
func (s *Store) HostIP() string {
	if s == nil {
		return ""
	}
	info, err := s.Status("")
	if err != nil {
		return ""
	}
	for _, san := range info.ServerSANs {
		if ip := net.ParseIP(san); ip != nil && !ip.IsLoopback() {
			return ip.String()
		}
	}
	return ""
}

// Status reads the pem files from disk without generating anything, and
// reports whether the server cert covers the given host IP. It fails when the
// set is missing or unreadable.
func (s *Store) Status(hostIP string) (*Info, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := s.load()
	if err != nil {
		return nil, err
	}
	ca := b.caCert
	return &Info{
		HostIP:         hostIP,
		CASerial:       ca.SerialNumber.Text(16),
		CAFingerprint:  fmt.Sprintf("%x", sha256.Sum256(ca.Raw)),
		CANotAfter:     ca.NotAfter,
		ServerNotAfter: b.serverCert.NotAfter,
		ServerSANs:     sansOf(b.serverCert),
		ClientCN:       b.clientCert.Subject.CommonName,
		ClientNotAfter: b.clientCert.NotAfter,
		CoversHostIP:   coversIP(b.serverCert, hostIP),
	}, nil
}

// --- loading ---

// load reads all pem files, or reports exactly which are missing.
func (s *Store) load() (*bundle, error) {
	var (
		b       bundle
		missing []string
	)
	for _, f := range Files {
		data, err := os.ReadFile(filepath.Join(s.dir, f))
		if errors.Is(err, os.ErrNotExist) {
			missing = append(missing, f)
			continue
		}
		if err != nil {
			return nil, err
		}
		switch f {
		case FileCA:
			b.caPEM = data
		case FileCAKey:
			b.caKeyPEM = data
		case FileServerCert:
			b.serverCertPEM = data
		case FileServerKey:
			b.serverKeyPEM = data
		case FileClientCert:
			b.clientCertPEM = data
		case FileClientKey:
			b.clientKeyPEM = data
		}
	}
	if len(missing) > 0 {
		return nil, &MissingFilesError{Files: missing}
	}
	if err := b.parse(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	return &b, nil
}

// MissingFilesError reports which pem files are absent from the store.
type MissingFilesError struct{ Files []string }

func (e *MissingFilesError) Error() string {
	return fmt.Sprintf("agent-sandbox: certificate files missing: %v", e.Files)
}

// ErrCorrupt means the files are present but cannot be parsed or verified.
var ErrCorrupt = errors.New("agent-sandbox: certificate files present but unreadable")

// parse turns the raw pem bytes into a verified certificate set: the server
// and client certs must chain to the CA and be unexpired.
func (b *bundle) parse() error {
	caCert, err := parseCertPEM(b.caPEM)
	if err != nil {
		return fmt.Errorf("ca.pem: %w", err)
	}
	srvPair, err := tls.X509KeyPair(b.serverCertPEM, b.serverKeyPEM)
	if err != nil {
		return fmt.Errorf("server cert/key: %w", err)
	}
	srvCert, err := x509.ParseCertificate(srvPair.Certificate[0])
	if err != nil {
		return fmt.Errorf("server-cert.pem: %w", err)
	}
	cliPair, err := tls.X509KeyPair(b.clientCertPEM, b.clientKeyPEM)
	if err != nil {
		return fmt.Errorf("client cert/key: %w", err)
	}
	cliCert, err := x509.ParseCertificate(cliPair.Certificate[0])
	if err != nil {
		return fmt.Errorf("client-cert.pem: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	now := time.Now()
	if _, err := srvCert.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: now}); err != nil {
		return fmt.Errorf("server cert does not verify against ca.pem: %w", err)
	}
	if _, err := cliCert.Verify(x509.VerifyOptions{
		Roots: pool, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return fmt.Errorf("client cert does not verify against ca.pem: %w", err)
	}
	b.caCert, b.serverCert, b.clientCert = caCert, srvCert, cliCert
	b.caPool = pool
	b.serverTLS = &srvPair
	b.clientTLS = &cliPair
	return nil
}

// serverConfig builds a fresh tls.Config from this bundle. Called from
// GetConfigForClient on every handshake, so a bundle swap takes effect
// immediately.
func (b *bundle) serverConfig() *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    b.caPool,
		Certificates: []tls.Certificate{*b.serverTLS},
	}
}

// --- issuing ---

type leafParams struct {
	commonName string
	serverAuth bool
	clientAuth bool
	hostIP     string
	// validity defaults to leafValidity when zero.
	validity time.Duration
}

func newCA() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               pkix.Name{Organization: []string{organization}, CommonName: "agent-sandbox root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	return key, der, err
}

// issue signs one leaf cert with the given CA.
func issue(parent *x509.Certificate, parentDER []byte, signer *ecdsa.PrivateKey, p leafParams) (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	// Long-lived leaves get the usual 1h backdating; short-lived ones (the
	// enrollment certs) only a minute, so the TTL is what the caller asked
	// for.
	notBefore := time.Now().Add(-time.Hour)
	notAfter := time.Now().Add(leafValidity)
	if p.validity > 0 {
		notBefore = time.Now().Add(-time.Minute)
		notAfter = time.Now().Add(p.validity)
	}
	tpl := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{Organization: []string{organization}, CommonName: p.commonName},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	switch {
	case p.serverAuth:
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
		tpl.DNSNames = []string{"localhost"}
		if p.hostIP != "" {
			tpl.IPAddresses = append([]net.IP{net.ParseIP(p.hostIP)}, tpl.IPAddresses...)
		}
	case p.clientAuth:
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, signer)
	return key, der, err
}

func caCertFromDER(der []byte) *x509.Certificate {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		panic("agent-sandbox/pki: just-created CA does not parse: " + err.Error())
	}
	return c
}

// --- writing ---

func (s *Store) writeAll(b *bundle) error { return s.writeFiles(b, Files...) }

func (s *Store) writeFiles(b *bundle, files ...string) error {
	for _, f := range files {
		var data []byte
		switch f {
		case FileCA:
			data = b.caPEM
		case FileCAKey:
			data = b.caKeyPEM
		case FileServerCert, FileClientCert:
			data = b.serverCertPEM
			if f == FileClientCert {
				data = b.clientCertPEM
			}
		case FileServerKey, FileClientKey:
			data = b.serverKeyPEM
			if f == FileClientKey {
				data = b.clientKeyPEM
			}
		default:
			return fmt.Errorf("agent-sandbox: unknown certificate file %q", f)
		}
		var mode os.FileMode = certFileMode
		if strings.HasSuffix(f, "key.pem") {
			mode = keyFileMode
		}
		if err := atomicWrite(filepath.Join(s.dir, f), data, mode); err != nil {
			return err
		}
	}
	return nil
}

// atomicWrite writes data to a temp file in the same directory, fsyncs it and
// renames it over target, so a reader never sees a half-written pem.
func atomicWrite(target string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, directoryMode); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".pki-tmp-*")
	if err != nil {
		return err
	}
	// Best-effort cleanup: after a successful rename the temp name is gone,
	// so the remove is a no-op there.
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), target)
}

// --- helpers ---

// hashFiles is the reload fingerprint: sha256 over every pem file, length
// framed so a short write cannot collide with a longer file's content.
func (s *Store) hashFiles() ([sha256.Size]byte, error) {
	h := sha256.New()
	for _, f := range Files {
		data, err := os.ReadFile(filepath.Join(s.dir, f))
		if err != nil {
			return [sha256.Size]byte{}, fmt.Errorf("agent-sandbox: cannot read %s for reload: %w", f, err)
		}
		// The write cannot fail on a memory-backed hasher; nothing to handle.
		_, _ = fmt.Fprintf(h, "%s:%d:", f, len(data))
		h.Write(data)
	}
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// set swaps in a new bundle and refreshes the reload fingerprint from what is
// now on disk.
func (s *Store) set(b *bundle) {
	s.bundle.Store(b)
	if sum, err := s.hashFiles(); err == nil {
		s.sum, s.haveSum = sum, true
	}
}

func pemBlock(blockType string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
}

func marshalKeyPem(key *ecdsa.PrivateKey) []byte {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		panic("agent-sandbox/pki: cannot marshal just-created key: " + err.Error())
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func parseCertPEM(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("no CERTIFICATE block")
	}
	return x509.ParseCertificate(block.Bytes)
}

func parseKeyPEM(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no private key block")
	}
	return x509.ParseECPrivateKey(block.Bytes)
}

func randomSerial() *big.Int {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("agent-sandbox/pki: crypto/rand unavailable: " + err.Error())
	}
	b[0] &= 0x7f // keep the serial positive
	if b[0] == 0 {
		b[0] = 1
	}
	return new(big.Int).SetBytes(b)
}

func validateHostIP(hostIP string) error {
	if hostIP == "" {
		return nil
	}
	if net.ParseIP(hostIP) == nil {
		return fmt.Errorf("agent-sandbox: %q is not a valid IP address", hostIP)
	}
	return nil
}

func coversIP(cert *x509.Certificate, hostIP string) bool {
	if hostIP == "" {
		return true
	}
	ip := net.ParseIP(hostIP)
	if ip == nil {
		return false
	}
	for _, c := range cert.IPAddresses {
		if c.Equal(ip) {
			return true
		}
	}
	return false
}

func sansOf(cert *x509.Certificate) []string {
	var out []string
	for _, ip := range cert.IPAddresses {
		out = append(out, ip.String())
	}
	return append(out, cert.DNSNames...)
}
