package scanner

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

const (
	// MaxMTLSSourceBytes caps PEM reads to prevent memory exhaustion via huge files/devices.
	MaxMTLSSourceBytes = 64 * 1024
	// DefaultMTLSEnvPrefix restricts env: mTLS references so callers can never read DATABASE_URL or JWT secrets.
	DefaultMTLSEnvPrefix = "KEYPATH_MTLS_"
)

var validEnvVarName = regexp.MustCompile(`^[A-Z0-9_]+$`)

// MTLSLoaderPolicy constrains where mTLS client certificates and keys may be loaded from.
type MTLSLoaderPolicy struct {
	AllowedDir string // Required base directory for file: sources (e.g. /etc/keypath/mtls)
	EnvPrefix  string // Required env var prefix for env: sources (default KEYPATH_MTLS_)
	AllowAny   bool   // True ONLY for standalone local CLI usage
}

var (
	mtlsPolicyMu sync.RWMutex
	mtlsPolicy   = MTLSLoaderPolicy{
		AllowedDir: "/etc/keypath/mtls",
		EnvPrefix:  DefaultMTLSEnvPrefix,
	}
)

// ConfigureMTLSPolicy sets the runtime confinement policy for file: and env: mTLS sources.
func ConfigureMTLSPolicy(p MTLSLoaderPolicy) {
	mtlsPolicyMu.Lock()
	defer mtlsPolicyMu.Unlock()
	if p.EnvPrefix == "" {
		p.EnvPrefix = DefaultMTLSEnvPrefix
	}
	mtlsPolicy = p
}

// CurrentMTLSPolicy returns a snapshot of the active mTLS confinement policy.
func CurrentMTLSPolicy() MTLSLoaderPolicy {
	mtlsPolicyMu.RLock()
	defer mtlsPolicyMu.RUnlock()
	return mtlsPolicy
}

// ProbeContext carries per-scan enterprise Private PKI trust roots and optional mTLS identity.
type ProbeContext struct {
	ConfigError     string
	Exposure        domain.Exposure
	CustomRoots     *x509.CertPool
	CABundleName    string
	ClientCert      *tls.Certificate
	MTLSProfileName string
}

// ParseCABundlePEM parses a PEM bundle containing one or more public X.509 CA certificates.
// Fails closed if any private key PEM block is detected (Zero-Secret guarantee).
func ParseCABundlePEM(pemData string) (*x509.CertPool, []string, int, error) {
	if strings.TrimSpace(pemData) == "" {
		return nil, nil, 0, errors.New("CA bundle PEM cannot be empty")
	}
	if len(pemData) > 512*1024 {
		return nil, nil, 0, errors.New("CA bundle exceeds maximum size of 512 KB")
	}

	pool := x509.NewCertPool()
	var subjects []string
	count := 0

	rest := []byte(pemData)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if strings.Contains(strings.ToUpper(block.Type), "PRIVATE KEY") {
			return nil, nil, 0, errors.New("rejected PEM bundle: private key material is not permitted in a CA bundle")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("invalid X.509 certificate in CA bundle: %w", err)
		}
		pool.AddCert(cert)
		label := nonEmpty(cert.Subject.CommonName, firstString(cert.Subject.Organization), cert.Subject.String())
		subjects = append(subjects, label)
		count++
	}

	if count == 0 {
		return nil, nil, 0, errors.New("no valid CERTIFICATE blocks found in PEM bundle")
	}
	return pool, subjects, count, nil
}

// LoadCABundleFromFile reads a PEM file from disk (e.g., KEYPATH_CUSTOM_CA_FILE).
func LoadCABundleFromFile(path string) (*x509.CertPool, []string, int, error) {
	raw, err := readBoundedFile(path, 512*1024)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("read custom CA file: %w", err)
	}
	return ParseCABundlePEM(string(raw))
}

// ValidateMTLSSourceReference statically validates an mTLS cert_source or key_source reference
// against directory confinement and environment-variable prefix rules before persisting it.
func ValidateMTLSSourceReference(src string) error {
	return ValidateMTLSSourceReferenceWithPolicy(src, CurrentMTLSPolicy())
}

// ValidateMTLSSourceReferenceWithPolicy validates a source reference against an explicit policy.
func ValidateMTLSSourceReferenceWithPolicy(src string, pol MTLSLoaderPolicy) error {
	src = strings.TrimSpace(src)
	switch {
	case strings.HasPrefix(src, "file:"):
		rawPath := strings.TrimSpace(strings.TrimPrefix(src, "file:"))
		if rawPath == "" {
			return errors.New("empty file: path")
		}
		if strings.ContainsRune(rawPath, '\x00') {
			return errors.New("invalid NUL byte in file: path")
		}
		if pol.AllowAny {
			return nil
		}
		if strings.TrimSpace(pol.AllowedDir) == "" {
			return errors.New("file: mTLS sources are disabled (KEYPATH_MTLS_ALLOWED_DIR is empty)")
		}
		cleanedBase := filepath.Clean(pol.AllowedDir)
		cleanedTarget := filepath.Clean(rawPath)
		if !isAbsoluteRefPath(cleanedBase) || !isAbsoluteRefPath(cleanedTarget) ||
			!strings.EqualFold(filepath.VolumeName(cleanedBase), filepath.VolumeName(cleanedTarget)) {
			return errors.New("file: mTLS path must be absolute and inside KEYPATH_MTLS_ALLOWED_DIR")
		}
		rel, err := filepath.Rel(cleanedBase, cleanedTarget)
		if err != nil || rel == "." || rel == ".." ||
			strings.HasPrefix(rel, ".."+string(filepath.Separator)) || isAbsoluteRefPath(rel) {
			return fmt.Errorf("file: mTLS path must reside inside configured allowed directory %q", cleanedBase)
		}
		return nil

	case strings.HasPrefix(src, "env:"):
		envName := strings.TrimSpace(strings.TrimPrefix(src, "env:"))
		if envName == "" || !validEnvVarName.MatchString(envName) {
			return errors.New("invalid env: variable name (must match ^[A-Z0-9_]+$)")
		}
		if !pol.AllowAny {
			prefix := pol.EnvPrefix
			if prefix == "" {
				prefix = DefaultMTLSEnvPrefix
			}
			if !strings.HasPrefix(envName, prefix) {
				return fmt.Errorf("env: mTLS variable must start with %q", prefix)
			}
		}
		return nil

	default:
		return errors.New("source must start with 'file:' or 'env:' (raw private keys are never stored in the database)")
	}
}

// LoadMTLSClientCert resolves confined file: or env: references for an mTLS profile
// and returns the loaded tls.Certificate plus public leaf certificate metadata.
func LoadMTLSClientCert(certSource, keySource string) (tls.Certificate, string, string, *time.Time, error) {
	return LoadMTLSClientCertWithPolicy(certSource, keySource, CurrentMTLSPolicy())
}

// LoadMTLSClientCertWithPolicy resolves mTLS cert/key under an explicit MTLSLoaderPolicy.
func LoadMTLSClientCertWithPolicy(certSource, keySource string, pol MTLSLoaderPolicy) (tls.Certificate, string, string, *time.Time, error) {
	certPEM, err := resolveSecretSource(certSource, pol)
	if err != nil {
		return tls.Certificate{}, "", "", nil, fmt.Errorf("load cert_source: %w", err)
	}
	keyPEM, err := resolveSecretSource(keySource, pol)
	if err != nil {
		return tls.Certificate{}, "", "", nil, fmt.Errorf("load key_source: %w", err)
	}

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", "", nil, fmt.Errorf("parse mTLS keypair: %w", err)
	}

	var subjectCN, issuerCN string
	var notAfter *time.Time
	if len(pair.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(pair.Certificate[0]); err == nil {
			subjectCN = nonEmpty(leaf.Subject.CommonName, firstString(leaf.Subject.Organization))
			issuerCN = nonEmpty(leaf.Issuer.CommonName, firstString(leaf.Issuer.Organization))
			t := leaf.NotAfter.UTC()
			notAfter = &t
		}
	}
	return pair, subjectCN, issuerCN, notAfter, nil
}

func resolveSecretSource(src string, pol MTLSLoaderPolicy) ([]byte, error) {
	if err := ValidateMTLSSourceReferenceWithPolicy(src, pol); err != nil {
		return nil, err
	}
	src = strings.TrimSpace(src)
	switch {
	case strings.HasPrefix(src, "file:"):
		p := filepath.Clean(strings.TrimSpace(strings.TrimPrefix(src, "file:")))
		if !pol.AllowAny {
			// Re-verify symlink target stays inside AllowedDir to defeat symlink traversal.
			realBase, err := filepath.EvalSymlinks(pol.AllowedDir)
			if err != nil {
				return nil, errors.New("configured mTLS directory is inaccessible")
			}
			realTarget, err := filepath.EvalSymlinks(p)
			if err != nil {
				return nil, errors.New("mTLS file could not be resolved")
			}
			rel, err := filepath.Rel(realBase, realTarget)
			if err != nil || rel == "." || rel == ".." ||
				strings.HasPrefix(rel, ".."+string(filepath.Separator)) || isAbsoluteRefPath(rel) {
				return nil, errors.New("mTLS symlink escapes configured allowed directory")
			}
			p = realTarget
		}
		return readBoundedFile(p, MaxMTLSSourceBytes)

	case strings.HasPrefix(src, "env:"):
		envName := strings.TrimSpace(strings.TrimPrefix(src, "env:"))
		v := os.Getenv(envName)
		if strings.TrimSpace(v) == "" {
			return nil, errors.New("configured mTLS environment variable is empty")
		}
		if len(v) > MaxMTLSSourceBytes {
			return nil, errors.New("mTLS environment variable exceeds maximum size")
		}
		return []byte(v), nil

	default:
		return nil, errors.New("unsupported mTLS source scheme")
	}
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("source path must be a regular file")
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file exceeds maximum allowed size (%d bytes)", maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds maximum allowed size (%d bytes)", maxBytes)
	}
	return data, nil
}

func isAbsoluteRefPath(p string) bool {
	if filepath.IsAbs(p) {
		return true
	}
	return strings.HasPrefix(p, "/") || strings.HasPrefix(p, string(filepath.Separator))
}

// RedactSource masks raw file paths or env var names for safe API display.
func RedactSource(src string) string {
	src = strings.TrimSpace(src)
	if strings.HasPrefix(src, "env:") {
		return "env:***"
	}
	if strings.HasPrefix(src, "file:") {
		return "file:***"
	}
	return "***"
}

// mtlsObserver hooks tls.Config.GetClientCertificate to detect server mTLS CertificateRequest
// messages, capture acceptable client CAs and signature schemes (including ML-DSA), and
// optionally present a configured client certificate.
type mtlsObserver struct {
	mu          sync.Mutex
	clientCert  *tls.Certificate
	profileName string
	details     domain.MTLSDetails
}

func newMTLSObserver(pctx ProbeContext) *mtlsObserver {
	return &mtlsObserver{
		clientCert:  pctx.ClientCert,
		profileName: pctx.MTLSProfileName,
	}
}

func (o *mtlsObserver) GetClientCertificate(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	o.mu.Lock()
	defer o.mu.Unlock()

	o.details.Requested = true
	o.details.ProfileUsed = o.profileName

	for _, rawDN := range cri.AcceptableCAs {
		var rdns pkix.RDNSequence
		if _, err := asn1.Unmarshal(rawDN, &rdns); err == nil {
			var name pkix.Name
			name.FillFromRDNSequence(&rdns)
			o.details.AcceptableCAs = append(o.details.AcceptableCAs, name.String())
		}
	}

	for _, scheme := range cri.SignatureSchemes {
		name := scheme.String()
		o.details.ClientSignatureSchemes = append(o.details.ClientSignatureSchemes, name)
		if scheme == tls.MLDSA44 || scheme == tls.MLDSA65 || scheme == tls.MLDSA87 {
			o.details.AcceptsPQCClientSig = true
		}
	}

	if o.clientCert != nil {
		o.details.Presented = true
		return o.clientCert, nil
	}
	return &tls.Certificate{}, nil
}

func (o *mtlsObserver) Snapshot(dialErr error) *domain.MTLSDetails {
	o.mu.Lock()
	defer o.mu.Unlock()

	if dialErr != nil {
		lower := strings.ToLower(dialErr.Error())
		if strings.Contains(lower, "certificate required") ||
			strings.Contains(lower, "bad certificate") ||
			strings.Contains(lower, "handshake failure") && o.details.Requested {
			o.details.Requested = true
			o.details.Required = true
		}
	}
	if !o.details.Requested && !o.details.Required {
		return nil
	}
	cp := o.details
	// TLS 1.3 can deliver a server rejection after Dial returns.
	cp.Authenticated = false
	return &cp
}
