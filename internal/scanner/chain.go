package scanner

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

// AnalyzeChain performs deep X.509 certificate chain verification against the OS system trust store.
func AnalyzeChain(peerCerts []*x509.Certificate, sni string, now time.Time) (domain.ChainAnalysis, []domain.CertificateRecord) {
	return AnalyzeChainWithRoots(peerCerts, sni, nil, "", now)
}

// AnalyzeChainWithRoots performs deep X.509 chain verification against both the OS system roots
// and an optional Enterprise Private PKI custom CA bundle.
func AnalyzeChainWithRoots(
	peerCerts []*x509.Certificate,
	sni string,
	customRoots *x509.CertPool,
	caBundleName string,
	now time.Time,
) (domain.ChainAnalysis, []domain.CertificateRecord) {
	analysis := domain.ChainAnalysis{
		PresentedDepth: len(peerCerts),
		Links:          make([]domain.ChainLink, 0, len(peerCerts)),
		Issues:         []string{},
	}

	if len(peerCerts) == 0 {
		analysis.VerifyError = "peer presented no certificates"
		analysis.TrustSource = "untrusted"
		analysis.Issues = append(analysis.Issues, "Peer presented an empty certificate chain")
		return analysis, nil
	}

	records := make([]domain.CertificateRecord, 0, len(peerCerts))
	intermediates := x509.NewCertPool()

	var soonestExpiry *time.Time
	soonestRole := ""

	for i, cert := range peerCerts {
		rec := ParseCertificate(cert, now)
		records = append(records, rec)

		selfSigned := bytes.Equal(cert.RawSubject, cert.RawIssuer)
		role := "intermediate"
		if i == 0 {
			role = "leaf"
		} else if selfSigned && cert.IsCA {
			role = "root"
			analysis.RootSentOnWire = true
		}

		if i > 0 {
			intermediates.AddCert(cert)
		}

		weakSig := isWeakSignature(rec.SigAlg)
		weakKey := isWeakPublicKey(rec.PubKeyAlg, rec.PubKeyBits)
		if weakSig && role != "root" {
			analysis.HasWeakSignature = true
			analysis.Issues = append(analysis.Issues, fmt.Sprintf("Weak signature algorithm %s on %s certificate (%s)", rec.SigAlg, role, rec.SubjectCN))
		}
		if weakKey {
			analysis.HasWeakKey = true
			analysis.Issues = append(analysis.Issues, fmt.Sprintf("Weak public key %s-%d on %s certificate (%s)", rec.PubKeyAlg, rec.PubKeyBits, role, rec.SubjectCN))
		}
		if now.After(cert.NotAfter) || now.Before(cert.NotBefore) {
			analysis.HasExpiredCert = true
			analysis.Issues = append(analysis.Issues, fmt.Sprintf("%s certificate (%s) is outside validity window", strings.ToUpper(role[:1])+role[1:], rec.SubjectCN))
		}

		if soonestExpiry == nil || cert.NotAfter.Before(*soonestExpiry) {
			t := cert.NotAfter.UTC()
			soonestExpiry = &t
			soonestRole = role
		}

		if role == "intermediate" && analysis.IntermediateCAName == "" {
			analysis.IntermediateCAName = nonEmpty(rec.SubjectCN, rec.SubjectOrg)
		}
		if role == "root" && analysis.RootCAName == "" {
			analysis.RootCAName = nonEmpty(rec.SubjectCN, rec.SubjectOrg)
		}

		analysis.Links = append(analysis.Links, domain.ChainLink{
			Position:   i,
			Role:       role,
			CertSHA256: rec.CertSHA256,
			SPKISHA256: rec.SPKISHA256,
			SubjectCN:  nonEmpty(rec.SubjectCN, rec.SubjectOrg),
			IssuerCN:   nonEmpty(rec.IssuerCN, rec.IssuerOrg),
			IssuerOrg:  rec.IssuerOrg,
			PubKeyAlg:  rec.PubKeyAlg,
			PubKeyBits: rec.PubKeyBits,
			PubKeyPQC:  rec.PubKeyPQC,
			SigAlg:     rec.SigAlg,
			SigPQC:     rec.SigPQC,
			NotBefore:  rec.NotBefore,
			NotAfter:   rec.NotAfter,
			IsCA:       rec.IsCA,
			SelfSigned: selfSigned,
			WeakCrypto: (weakSig && role != "root") || weakKey,
		})
	}

	analysis.SoonestExpiry = soonestExpiry
	analysis.SoonestExpiryRole = soonestRole

	if analysis.RootSentOnWire {
		analysis.Issues = append(analysis.Issues, "Server transmitted a self-signed Root CA certificate on the wire (adds handshake overhead)")
	}

	// 1. Try custom Enterprise Private PKI CA bundle first when configured.
	var chains [][]*x509.Certificate
	var err error
	trustSource := "system_roots"

	if customRoots != nil {
		customOpts := x509.VerifyOptions{
			DNSName:       sni,
			Roots:         customRoots,
			Intermediates: intermediates,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		if cChains, cErr := peerCerts[0].Verify(customOpts); cErr == nil {
			chains = cChains
			if caBundleName != "" {
				trustSource = "enterprise_ca_bundle:" + caBundleName
			} else {
				trustSource = "enterprise_ca_bundle"
			}
		} else {
			// Fall back to system trust store so hybrid/public endpoints still verify even if a global CA file is loaded.
			sysOpts := x509.VerifyOptions{
				DNSName:       sni,
				Intermediates: intermediates,
				CurrentTime:   now,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			chains, err = peerCerts[0].Verify(sysOpts)
			if err != nil {
				err = cErr // Report the Enterprise CA verification error primarily
			}
		}
	} else {
		opts := x509.VerifyOptions{
			DNSName:       sni,
			Intermediates: intermediates,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		chains, err = peerCerts[0].Verify(opts)
	}

	if err != nil {
		analysis.Trusted = false
		analysis.TrustSource = "untrusted"
		analysis.VerifyError = err.Error()
		if strings.Contains(strings.ToLower(err.Error()), "unknown authority") && len(peerCerts) == 1 && !bytes.Equal(peerCerts[0].RawSubject, peerCerts[0].RawIssuer) {
			analysis.IncompleteChain = true
			analysis.Issues = append(analysis.Issues, "Incomplete certificate chain: intermediate CA certificate(s) missing from server handshake")
		}
		analysis.Issues = append(analysis.Issues, fmt.Sprintf("Trust verification failed: %s", err.Error()))
	} else {
		analysis.Trusted = true
		analysis.TrustSource = trustSource
		analysis.VerifiedPathCount = len(chains)
		verifiedSubjects := make([][]string, 0, len(chains))
		for _, ch := range chains {
			path := make([]string, 0, len(ch))
			for idx, c := range ch {
				label := nonEmpty(c.Subject.CommonName, firstString(c.Subject.Organization))
				path = append(path, label)
				if idx == len(ch)-1 && analysis.RootCAName == "" {
					analysis.RootCAName = label
				}
				if idx == 1 && analysis.IntermediateCAName == "" {
					analysis.IntermediateCAName = label
				}
			}
			verifiedSubjects = append(verifiedSubjects, path)
		}
		analysis.VerifiedChainSubjects = verifiedSubjects
	}

	if analysis.IntermediateCAName == "" && len(records) > 0 {
		analysis.IntermediateCAName = nonEmpty(records[0].IssuerCN, records[0].IssuerOrg)
	}

	return analysis, records
}

func isWeakSignature(sigAlg string) bool {
	upper := strings.ToUpper(sigAlg)
	return strings.Contains(upper, "MD2") ||
		strings.Contains(upper, "MD5") ||
		strings.Contains(upper, "SHA1") ||
		strings.Contains(upper, "SHA-1")
}

func isWeakPublicKey(alg string, bits int) bool {
	switch alg {
	case "RSA":
		return bits > 0 && bits < 2048
	case "ECDSA":
		return bits > 0 && bits < 224
	case "DSA":
		return true
	default:
		return false
	}
}

func nonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return "Unknown"
}
