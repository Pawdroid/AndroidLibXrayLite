package tls

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/ocsp"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
)

var globalSessionCache = tls.NewLRUClientSessionCache(128)

// ParseCertificate converts a cert.Certificate to Certificate.
func ParseCertificate(c *cert.Certificate) *Certificate {
	if c != nil {
		certPEM, keyPEM := c.ToPEM()
		return &Certificate{
			Certificate: certPEM,
			Key:         keyPEM,
		}
	}
	return nil
}

func (c *Config) loadSelfCertPool() (*x509.CertPool, error) {
	root := x509.NewCertPool()
	for _, cert := range c.Certificate {
		if !root.AppendCertsFromPEM(cert.Certificate) {
			return nil, errors.New("failed to append cert").AtWarning()
		}
	}
	return root, nil
}

// BuildCertificates returns a point-in-time list. Returning a live slice would
// let reloads race with its callers. GetTLSConfig retains the live sources.
func (c *Config) BuildCertificates() []*tls.Certificate {
	certs := make([]*tls.Certificate, 0, len(c.Certificate))
	for _, entry := range c.Certificate {
		if entry.Usage == Certificate_ENCIPHERMENT {
			if pair := parseKeyPair(entry); pair != nil {
				certs = append(certs, pair)
			}
		}
	}
	return certs
}

func parseKeyPair(entry *Certificate) *tls.Certificate {
	pair, err := tls.X509KeyPair(entry.Certificate, entry.Key)
	if err != nil {
		errors.LogWarningInner(context.Background(), err, "ignoring invalid X509 key pair")
		return nil
	}
	if pair.Leaf == nil {
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			errors.LogWarningInner(context.Background(), err, "ignoring invalid certificate")
			return nil
		}
	}
	return &pair
}

// Neither the original protobuf (often shared by multiple dials) nor a
// certificate already handed to crypto/tls may be modified.
type certificateSnapshot struct {
	raw  *Certificate
	pair *tls.Certificate
}

type certificateSource struct {
	current atomic.Pointer[certificateSnapshot]
}

func (c *Config) certificateSources(usage Certificate_Usage) []*certificateSource {
	var sources []*certificateSource
	for _, entry := range c.Certificate {
		if entry.Usage != usage {
			continue
		}
		pair := parseKeyPair(entry)
		if pair == nil && usage != Certificate_AUTHORITY_ISSUE {
			continue
		}
		source := new(certificateSource)
		source.current.Store(&certificateSnapshot{entry, pair})
		sources = append(sources, source)
	}
	return sources
}

// Begin watching before the first handshake, so an idle server also picks up
// rotations. The timer holds only a weak reference back to its source. Stop it
// on collection as well, without retaining discarded configs for a whole tick.
func (s *certificateSource) start() {
	entry := s.current.Load().raw
	files := entry.CertificatePath != "" && entry.KeyPath != ""
	staple := entry.OcspStapling != 0 && entry.Usage == Certificate_ENCIPHERMENT
	if entry.OneTimeLoading || (!files && !staple) {
		return
	}
	interval := time.Hour
	if seconds := entry.OcspStapling; seconds > 0 && seconds <= uint64((1<<63-1)/time.Second) {
		interval = time.Duration(seconds) * time.Second
	}
	timer := new(atomic.Pointer[time.Timer])
	runtime.AddCleanup(s, func(timer *atomic.Pointer[time.Timer]) {
		if t := timer.Load(); t != nil {
			t.Stop()
		}
	}, timer)
	go refreshCertificate(weak.Make(s), interval, timer)
}

func refreshCertificate(owner weak.Pointer[certificateSource], interval time.Duration, timer *atomic.Pointer[time.Timer]) {
	s := owner.Value()
	if s == nil {
		return
	}
	s.refresh(ocsp.GetOCSPForCert)
	timer.Store(time.AfterFunc(interval, func() { refreshCertificate(owner, interval, timer) }))
	runtime.KeepAlive(s) // cleanup must not miss the newly scheduled timer
}

// One writer per source. File access, parsing and OCSP never block handshakes.
// Failed updates leave the last good pair intact and are retried next tick.
func (s *certificateSource) refresh(fetch func([][]byte) ([]byte, error)) {
	old := s.current.Load()
	entry, pair := old.raw, old.pair
	if entry.CertificatePath != "" && entry.KeyPath != "" {
		pem, err := filesystem.ReadCert(entry.CertificatePath)
		if err != nil {
			errors.LogErrorInner(context.Background(), err, "failed to read certificate")
			return
		}
		key, err := filesystem.ReadCert(entry.KeyPath)
		if err != nil {
			errors.LogErrorInner(context.Background(), err, "failed to read key")
			return
		}
		if !bytes.Equal(pem, entry.Certificate) || !bytes.Equal(key, entry.Key) {
			entry = &Certificate{
				Certificate: pem, Key: key, Usage: entry.Usage, BuildChain: entry.BuildChain,
				CertificatePath: entry.CertificatePath, KeyPath: entry.KeyPath, OcspStapling: entry.OcspStapling,
			}
			pair = parseKeyPair(entry)
			now := time.Now()
			if pair == nil || now.Before(pair.Leaf.NotBefore) || now.After(pair.Leaf.NotAfter) {
				return
			}
			if entry.Usage == Certificate_AUTHORITY_ISSUE && !pair.Leaf.IsCA {
				return
			}
		}
	}
	if entry.OcspStapling != 0 && entry.Usage == Certificate_ENCIPHERMENT {
		if data, err := fetch(pair.Certificate); err != nil {
			errors.LogWarningInner(context.Background(), err, "ignoring invalid OCSP")
		} else if len(data) != 0 && !bytes.Equal(data, pair.OCSPStaple) {
			next := *pair
			next.OCSPStaple = data
			pair = &next
		}
	}
	if pair != old.pair {
		s.current.Store(&certificateSnapshot{entry, pair})
	}
}

func isCertificateExpired(c *tls.Certificate) bool {
	return c.Leaf == nil || c.Leaf.NotAfter.Before(time.Now().Add(time.Minute*2))
}

func issueCertificate(rawCA *Certificate, domain string) (*tls.Certificate, error) {
	parent, err := cert.ParseCertificate(rawCA.Certificate, rawCA.Key)
	if err != nil {
		return nil, errors.New("failed to parse raw certificate").Base(err)
	}
	newCert, err := cert.Generate(parent, cert.CommonName(domain), cert.DNSNames(domain))
	if err != nil {
		return nil, errors.New("failed to generate new certificate for ", domain).Base(err)
	}
	newCertPEM, newKeyPEM := newCert.ToPEM()
	if rawCA.BuildChain {
		newCertPEM = bytes.Join([][]byte{newCertPEM, rawCA.Certificate}, []byte("\n"))
	}
	cert, err := tls.X509KeyPair(newCertPEM, newKeyPEM)
	return &cert, err
}

func getGetCertificateFunc(ca []*certificateSource) func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	// crypto/tls also reads Config.Certificates outside this callback. Keep
	// issued leaves private and invalidate them when their signer rotates.
	type issued struct {
		cert   *tls.Certificate
		source *certificateSource
		signer *certificateSnapshot
	}
	var access sync.Mutex
	cache := make(map[string]issued)
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		domain := hello.ServerName
		access.Lock()
		if hit, ok := cache[domain]; ok {
			if hit.source.current.Load() == hit.signer && !isCertificateExpired(hit.cert) {
				access.Unlock()
				return hit.cert, nil
			}
			for name, item := range cache {
				if item.source.current.Load() != item.signer || isCertificateExpired(item.cert) {
					delete(cache, name)
				}
			}
		}
		access.Unlock()

		for _, source := range ca {
			signer := source.current.Load()
			if signer.pair == nil {
				continue
			}
			newCert, err := issueCertificate(signer.raw, domain)
			if err != nil {
				errors.LogInfoInner(context.Background(), err, "failed to issue new certificate for ", domain)
				continue
			}
			parsed, err := x509.ParseCertificate(newCert.Certificate[0])
			if err != nil {
				continue
			}
			newCert.Leaf = parsed
			access.Lock()
			if source.current.Load() == signer {
				cache[domain] = issued{newCert, source, signer}
			}
			access.Unlock()
			return newCert, nil
		}
		return nil, errors.New("failed to create a new certificate for ", domain)
	}
}

func getNewGetCertificateFunc(certs []*certificateSource, rejectUnknownSNI bool) func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if len(certs) == 0 {
			return nil, errNoCertificates
		}
		sni := strings.ToLower(hello.ServerName)
		if !rejectUnknownSNI && (len(certs) == 1 || sni == "") {
			return certs[0].current.Load().pair, nil
		}
		gsni := "*"
		if index := strings.IndexByte(sni, '.'); index != -1 {
			gsni += sni[index:]
		}
		for _, source := range certs {
			keyPair := source.current.Load().pair
			if keyPair.Leaf.Subject.CommonName == sni || keyPair.Leaf.Subject.CommonName == gsni {
				return keyPair, nil
			}
			for _, name := range keyPair.Leaf.DNSNames {
				if name == sni || name == gsni {
					return keyPair, nil
				}
			}
		}
		if rejectUnknownSNI {
			return nil, errNoCertificates
		}
		return certs[0].current.Load().pair, nil
	}
}

func (c *Config) parseServerName() string {
	if IsFromMitm(c.ServerName) {
		return ""
	}
	return c.ServerName
}

func (r *RandCarrier) verifyPeerCert(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) (err error) {
	// extract x509 certificates from rawCerts (verifiedChains will be nil if InsecureSkipVerify is true)
	certs := make([]*x509.Certificate, len(rawCerts))
	for i, asn1Data := range rawCerts {
		certs[i], _ = x509.ParseCertificate(asn1Data)
	}
	if len(certs) == 0 {
		return errors.New("unexpected certs")
	}

	// directly return success if pinned cert is leaf
	// or replace RootCAs if pinned cert is CA (and can be used in VerifyPeerCertByName)
	CAs := r.RootCAs
	var verifyResult verifyResult
	var verifiedCert *x509.Certificate
	if r.PinnedPeerCertSha256 != nil {
		verifyResult, verifiedCert = verifyChain(certs, r.PinnedPeerCertSha256)
		switch verifyResult {
		case certNotFound:
			return errors.New("peer cert is unrecognized (against pinnedPeerCertSha256)")
		case foundLeaf:
			return nil
		case foundCA:
			CAs = x509.NewCertPool()
			CAs.AddCert(verifiedCert)
		default:
			panic("impossible pinnedPeerCertSha256 verify result")
		}
	}

	if r.VerifyPeerCertByName != nil { // RAW's Dial() may make it empty but not nil
		opts := x509.VerifyOptions{
			Roots:         CAs,
			CurrentTime:   time.Now(),
			Intermediates: x509.NewCertPool(),
		}
		for _, cert := range certs[1:] {
			opts.Intermediates.AddCert(cert)
		}
		for _, opts.DNSName = range r.VerifyPeerCertByName {
			if _, err := certs[0].Verify(opts); err == nil {
				return nil
			}
		}
		if verifyResult == foundCA {
			errors.New("peer cert is invalid (against pinned CA and verifyPeerCertByName)")
		}
		return errors.New("peer cert is invalid (against root CAs and verifyPeerCertByName)")
	}

	if verifyResult == foundCA { // if found CA, we need to verify here
		if len(r.Config.ServerName) == 0 {
			return errors.New("Pinning CA needs a valid ServerName")
		}
		opts := x509.VerifyOptions{
			Roots:         CAs,
			CurrentTime:   time.Now(),
			Intermediates: x509.NewCertPool(),
			DNSName:       r.Config.ServerName,
		}
		for _, cert := range certs[1:] {
			opts.Intermediates.AddCert(cert)
		}
		if _, err := certs[0].Verify(opts); err == nil {
			return nil
		}
		return errors.New("peer cert is invalid (against pinned CA and serverName)")
	}

	return nil // r.PinnedPeerCertSha256==nil && r.verifyPeerCertByName==nil
}

type RandCarrier struct {
	Config               *tls.Config
	RootCAs              *x509.CertPool
	VerifyPeerCertByName []string
	PinnedPeerCertSha256 [][]byte
}

func (r *RandCarrier) Read(p []byte) (n int, err error) {
	return rand.Read(p)
}

// GetTLSConfig converts this Config into tls.Config.
func (c *Config) GetTLSConfig(opts ...Option) *tls.Config {
	root, err := c.getCertPool()
	if err != nil {
		errors.LogErrorInner(context.Background(), err, "failed to load system root certificate")
	}

	if c == nil {
		return &tls.Config{
			ClientSessionCache:     globalSessionCache,
			RootCAs:                root,
			SessionTicketsDisabled: true,
		}
	}

	randCarrier := &RandCarrier{
		RootCAs:              root,
		VerifyPeerCertByName: slices.Clone(c.VerifyPeerCertByName),
		PinnedPeerCertSha256: c.PinnedPeerCertSha256,
	}
	config := &tls.Config{
		Rand:                   randCarrier,
		ClientSessionCache:     globalSessionCache,
		RootCAs:                root,
		NextProtos:             slices.Clone(c.NextProtocol),
		SessionTicketsDisabled: !c.EnableSessionResumption,
		VerifyPeerCertificate:  randCarrier.verifyPeerCert,
	}
	randCarrier.Config = config
	if len(c.VerifyPeerCertByName) > 0 {
		config.InsecureSkipVerify = true
	} else {
		randCarrier.VerifyPeerCertByName = nil
	}
	if len(c.PinnedPeerCertSha256) > 0 {
		config.InsecureSkipVerify = true
	} else {
		randCarrier.PinnedPeerCertSha256 = nil
	}

	for _, opt := range opts {
		opt(config)
	}

	sources := c.certificateSources(Certificate_AUTHORITY_ISSUE)
	if len(sources) > 0 {
		config.GetCertificate = getGetCertificateFunc(sources)
	} else {
		sources = c.certificateSources(Certificate_ENCIPHERMENT)
		config.GetCertificate = getNewGetCertificateFunc(sources, c.RejectUnknownSni)
	}
	for _, source := range sources {
		source.start()
	}

	if sn := c.parseServerName(); len(sn) > 0 {
		config.ServerName = sn
	}

	if len(c.CurvePreferences) > 0 {
		config.CurvePreferences = ParseCurveName(c.CurvePreferences)
	}

	if len(config.NextProtos) == 0 {
		config.NextProtos = []string{"h2", "http/1.1"}
	}

	switch c.MinVersion {
	case "1.0":
		config.MinVersion = tls.VersionTLS10
	case "1.1":
		config.MinVersion = tls.VersionTLS11
	case "1.2":
		config.MinVersion = tls.VersionTLS12
	case "1.3":
		config.MinVersion = tls.VersionTLS13
	}

	switch c.MaxVersion {
	case "1.0":
		config.MaxVersion = tls.VersionTLS10
	case "1.1":
		config.MaxVersion = tls.VersionTLS11
	case "1.2":
		config.MaxVersion = tls.VersionTLS12
	case "1.3":
		config.MaxVersion = tls.VersionTLS13
	}

	if len(c.CipherSuites) > 0 {
		id := make(map[string]uint16)
		for _, s := range tls.CipherSuites() {
			id[s.Name] = s.ID
		}
		for _, s := range tls.InsecureCipherSuites() {
			id[s.Name] = s.ID
		}
		for n := range strings.SplitSeq(c.CipherSuites, ":") {
			n = strings.TrimSpace(n)
			if v, ok := id[n]; ok {
				config.CipherSuites = append(config.CipherSuites, v)
			}
		}
	}

	if len(c.MasterKeyLog) > 0 && c.MasterKeyLog != "none" {
		writer, err := os.OpenFile(c.MasterKeyLog, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o644)
		if err != nil {
			errors.LogErrorInner(context.Background(), err, "failed to open ", c.MasterKeyLog, " as master key log")
		} else {
			config.KeyLogWriter = writer
		}
	}
	if len(c.EchConfigList) > 0 || len(c.EchServerKeys) > 0 {
		err := ApplyECH(c, config)
		if err != nil {
			errors.LogError(context.Background(), err)
		}
	}

	return config
}

// Option for building TLS config.
type Option func(*tls.Config)

// WithDestination sets the server name in TLS config.
// Due to the incorrect structure of GetTLSConfig(), the config.ServerName will always be empty.
// So the real logic for SNI is:
// set it to dest -> overwrite it with servername(if it's len>0).
func WithDestination(dest net.Destination) Option {
	return func(config *tls.Config) {
		if config.ServerName == "" {
			config.ServerName = dest.Address.String()
		}
	}
}

func WithOverrideName(serverName string) Option {
	return func(config *tls.Config) {
		config.ServerName = serverName
	}
}

// WithNextProto sets the ALPN values in TLS config.
func WithNextProto(protocol ...string) Option {
	return func(config *tls.Config) {
		if len(config.NextProtos) == 0 {
			config.NextProtos = protocol
		}
	}
}

// ConfigFromStreamSettings fetches Config from stream settings. Nil if not found.
func ConfigFromStreamSettings(settings *internet.MemoryStreamConfig) *Config {
	if settings == nil {
		return nil
	}
	config, ok := settings.SecuritySettings.(*Config)
	if !ok {
		return nil
	}
	return config
}

func ParseCurveName(curveNames []string) []tls.CurveID {
	curveMap := map[string]tls.CurveID{
		"curvep256":          tls.CurveP256,
		"curvep384":          tls.CurveP384,
		"curvep521":          tls.CurveP521,
		"x25519":             tls.X25519,
		"x25519mlkem768":     tls.X25519MLKEM768,
		"secp256r1mlkem768":  tls.SecP256r1MLKEM768,
		"secp384r1mlkem1024": tls.SecP384r1MLKEM1024,
	}

	var curveIDs []tls.CurveID
	for _, name := range curveNames {
		if curveID, ok := curveMap[strings.ToLower(name)]; ok {
			curveIDs = append(curveIDs, curveID)
		} else {
			errors.LogWarning(context.Background(), "unsupported curve name: "+name)
		}
	}
	return curveIDs
}

func IsFromMitm(str string) bool {
	return strings.ToLower(str) == "frommitm"
}

type verifyResult int

const (
	certNotFound verifyResult = iota
	foundLeaf
	foundCA
)

func verifyChain(certs []*x509.Certificate, pinnedPeerCertSha256 [][]byte) (verifyResult, *x509.Certificate) {
	leafHash := GenerateCertHash(certs[0])
	for _, c := range pinnedPeerCertSha256 {
		if hmac.Equal(leafHash, c) {
			return foundLeaf, nil
		}
	}
	certs = certs[1:] // skip leaf
	for _, cert := range certs {
		certHash := GenerateCertHash(cert)
		for _, c := range pinnedPeerCertSha256 {
			if hmac.Equal(certHash, c) {
				if cert.IsCA {
					return foundCA, cert
				}
			}
		}
	}
	return certNotFound, nil
}
