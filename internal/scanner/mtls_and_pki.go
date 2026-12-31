package scanner

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

// ProbeContext carries per-scan enterprise Private PKI trust roots and optional mTLS identity.
type ProbeContext struct {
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
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("read custom CA file %q: %w", path, err)
	}
	return ParseCABundlePEM(string(raw))
}

// LoadMTLSClientCert resolves zero-secret file: or env: references for an mTLS profile
// and returns the loaded tls.Certificate plus public leaf certificate metadata.
func LoadMTLSClientCert(certSource, keySource string) (tls.Certificate, string, string, *time.Time, error) {
	certPEM, err := resolveSecretSource(certSource)
	if err != nil {
		return tls.Certificate{}, "", "", nil, fmt.Errorf("load cert_source: %w", err)
	}
	keyPEM, err := resolveSecretSource(keySource)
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

func resolveSecretSource(src string) ([]byte, error) {
	src = strings.TrimSpace(src)
	switch {
	case strings.HasPrefix(src, "file:"):
		p := strings.TrimSpace(strings.TrimPrefix(src, "file:"))
		if p == "" {
			return nil, errors.New("empty file: path")
		}
		return os.ReadFile(p)
	case strings.HasPrefix(src, "env:"):
		envName := strings.TrimSpace(strings.TrimPrefix(src, "env:"))
		if envName == "" {
			return nil, errors.New("empty env: variable name")
		}
		v := os.Getenv(envName)
		if strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("environment variable %q is not set", envName)
		}
		return []byte(v), nil
	default:
		return nil, errors.New("source must start with 'file:' or 'env:' (raw private keys are never stored in the database)")
	}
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
		o.details.Authenticated = true
		return o.clientCert, nil
	}
	// Return empty certificate so TLS handshake may continue if server uses VerifyClientCertIfGiven,
	// or fail cleanly with certificate_required if server mandates mTLS.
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
	return &cp
}
