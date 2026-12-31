package scanner

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

// Well-known CA/Browser Forum Certificate Policy OIDs.
var (
	oidCABDomainValidated       = "2.23.140.1.2.1"
	oidCABOrganizationValidated = "2.23.140.1.2.2"
	oidCABIndividualValidated   = "2.23.140.1.2.3"
	oidCABExtendedValidation    = "2.23.140.1.1"

	// NIST Post-Quantum signature algorithm OIDs (FIPS 204 ML-DSA & FIPS 205 SLH-DSA).
	pqcOIDNames = map[string]string{
		"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
		"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
		"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
		"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
		"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
		"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
		"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
		"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
		"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
		"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
		"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
		"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
		"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
		"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
		"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
	}
)

type spkiRaw struct {
	Algorithm struct {
		Algorithm asn1.ObjectIdentifier
	}
	PublicKey asn1.BitString
}

// ParseCertificate extracts a rich CertificateRecord from a parsed X.509 certificate.
func ParseCertificate(cert *x509.Certificate, now time.Time) domain.CertificateRecord {
	certHash := sha256.Sum256(cert.Raw)
	spkiHash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)

	lifetimeDays := validityDays(cert.NotBefore, cert.NotAfter)
	daysRemaining := int(math.Floor(cert.NotAfter.Sub(now).Hours() / 24.0))

	pubAlg, pubBits, pubCurve, pubPQC := extractPublicKeyInfo(cert)
	sigAlg, sigPQC := extractSignatureAlgorithm(cert)

	sanIPs := make([]string, 0, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		sanIPs = append(sanIPs, ip.String())
	}

	sanDNS := append([]string(nil), cert.DNSNames...)
	if sanDNS == nil {
		sanDNS = []string{}
	}

	policyOIDs := make([]string, 0, len(cert.PolicyIdentifiers))
	for _, oid := range cert.PolicyIdentifiers {
		policyOIDs = append(policyOIDs, oid.String())
	}

	embeddedSCTs := ParseEmbeddedSCTs(cert, hex.EncodeToString(certHash[:]))

	pemBlock := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})

	rec := domain.CertificateRecord{
		CertSHA256:        hex.EncodeToString(certHash[:]),
		SPKISHA256:        hex.EncodeToString(spkiHash[:]),
		SerialNumber:      strings.ToUpper(cert.SerialNumber.Text(16)),
		Version:           cert.Version,
		SubjectCN:         cert.Subject.CommonName,
		SubjectOrg:        firstString(cert.Subject.Organization),
		SubjectOU:         firstString(cert.Subject.OrganizationalUnit),
		SubjectDN:         cert.Subject.String(),
		IssuerCN:          cert.Issuer.CommonName,
		IssuerOrg:         firstString(cert.Issuer.Organization),
		IssuerOU:          firstString(cert.Issuer.OrganizationalUnit),
		IssuerDN:          cert.Issuer.String(),
		NotBefore:         cert.NotBefore.UTC(),
		NotAfter:          cert.NotAfter.UTC(),
		LifetimeDays:      lifetimeDays,
		DaysRemaining:     daysRemaining,
		ValidationLevel:   inferValidationLevel(cert, policyOIDs),
		PubKeyAlg:         pubAlg,
		PubKeyBits:        pubBits,
		PubKeyCurve:       pubCurve,
		PubKeyPQC:         pubPQC,
		SigAlg:            sigAlg,
		SigPQC:            sigPQC,
		IsCA:              cert.IsCA,
		MaxPathLen:        cert.MaxPathLen,
		SANDNS:            sanDNS,
		SANIPs:            sanIPs,
		KeyUsage:          formatKeyUsage(cert.KeyUsage),
		ExtKeyUsage:       formatExtKeyUsage(cert.ExtKeyUsage),
		AuthorityKeyID:    strings.ToUpper(hex.EncodeToString(cert.AuthorityKeyId)),
		SubjectKeyID:      strings.ToUpper(hex.EncodeToString(cert.SubjectKeyId)),
		AIAIssuers:        nonNilSlice(cert.IssuingCertificateURL),
		OCSPURLs:          nonNilSlice(cert.OCSPServer),
		CRLURLs:           nonNilSlice(cert.CRLDistributionPoints),
		PolicyOIDs:        policyOIDs,
		CABLifetimeStatus: PublicValidity(cert.NotBefore, cert.NotAfter, cert.IsCA),
		EmbeddedSCTCount:  len(embeddedSCTs),
		RawPEM:            string(pemBlock),
		FirstSeenAt:       now.UTC(),
		LastSeenAt:        now.UTC(),
	}

	return rec
}

func extractPublicKeyInfo(cert *x509.Certificate) (alg string, bits int, curve string, isPQC bool) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen(), "", false
	case *ecdsa.PublicKey:
		curveName := ""
		if pub.Curve != nil && pub.Curve.Params() != nil {
			curveName = pub.Curve.Params().Name
			bits = pub.Curve.Params().BitSize
		}
		return "ECDSA", bits, curveName, false
	case ed25519.PublicKey:
		return "Ed25519", 256, "Ed25519", false
	}

	if cert.PublicKeyAlgorithm == x509.MLDSA {
		if oidName := detectSPKIOID(cert.RawSubjectPublicKeyInfo); oidName != "" {
			return oidName, mldsaKeyBits(oidName), "", true
		}
		return "ML-DSA", 0, "", true
	}

	// Fallback: inspect raw SPKI OID for PQC or composite algorithms not yet typed.
	if oidName := detectSPKIOID(cert.RawSubjectPublicKeyInfo); oidName != "" {
		return oidName, mldsaKeyBits(oidName), "", true
	}

	return cert.PublicKeyAlgorithm.String(), 0, "", false
}

func detectSPKIOID(rawSPKI []byte) string {
	var parsed spkiRaw
	if _, err := asn1.Unmarshal(rawSPKI, &parsed); err != nil {
		return ""
	}
	oid := parsed.Algorithm.Algorithm.String()
	if name, ok := pqcOIDNames[oid]; ok {
		return name
	}
	return ""
}

func mldsaKeyBits(name string) int {
	switch name {
	case "ML-DSA-44":
		return 1312 * 8
	case "ML-DSA-65":
		return 1952 * 8
	case "ML-DSA-87":
		return 2592 * 8
	default:
		return 0
	}
}

func extractSignatureAlgorithm(cert *x509.Certificate) (string, bool) {
	switch cert.SignatureAlgorithm {
	case x509.MLDSA44:
		return "ML-DSA-44", true
	case x509.MLDSA65:
		return "ML-DSA-65", true
	case x509.MLDSA87:
		return "ML-DSA-87", true
	case x509.SHA256WithRSA:
		return "SHA256-RSA", false
	case x509.SHA384WithRSA:
		return "SHA384-RSA", false
	case x509.SHA512WithRSA:
		return "SHA512-RSA", false
	case x509.SHA256WithRSAPSS:
		return "SHA256-RSAPSS", false
	case x509.SHA384WithRSAPSS:
		return "SHA384-RSAPSS", false
	case x509.SHA512WithRSAPSS:
		return "SHA512-RSAPSS", false
	case x509.ECDSAWithSHA256:
		return "ECDSA-SHA256", false
	case x509.ECDSAWithSHA384:
		return "ECDSA-SHA384", false
	case x509.ECDSAWithSHA512:
		return "ECDSA-SHA512", false
	case x509.PureEd25519:
		return "Ed25519", false
	case x509.SHA1WithRSA:
		return "SHA1-RSA", false
	case x509.MD5WithRSA:
		return "MD5-RSA", false
	default:
		return cert.SignatureAlgorithm.String(), false
	}
}

func inferValidationLevel(cert *x509.Certificate, policyOIDs []string) string {
	if cert.IsCA {
		return "CA"
	}
	for _, oid := range policyOIDs {
		switch oid {
		case oidCABExtendedValidation:
			return "EV"
		case oidCABOrganizationValidated:
			return "OV"
		case oidCABDomainValidated:
			return "DV"
		case oidCABIndividualValidated:
			return "IV"
		}
	}
	if len(cert.Subject.Organization) > 0 {
		if cert.Subject.SerialNumber != "" {
			return "EV"
		}
		return "OV"
	}
	if cert.Subject.CommonName != "" || len(cert.DNSNames) > 0 {
		return "DV"
	}
	return "UNKNOWN"
}

// PublicValidity applies the subscriber limit by issuance date. The caller
// uses NotBefore as a documented proxy when no issuance record is available.
func validityDays(start, end time.Time) int {
	elapsed := end.Sub(start)
	if elapsed <= 0 {
		return 0
	}
	return int(1 + (elapsed-1)/(24*time.Hour))
}
func PublicValidity(issued, end time.Time, ca bool) string {
	if ca {
		return "CA_CERT"
	}
	if issued.IsZero() || !end.After(issued) {
		return "INVALID_PERIOD"
	}
	limit := 398
	for _, rule := range []struct{ year, days int }{{2026, 200}, {2027, 100}, {2029, 47}} {
		if !issued.Before(time.Date(rule.year, 3, 15, 0, 0, 0, 0, time.UTC)) {
			limit = rule.days
		}
	}
	if end.Sub(issued) > time.Duration(limit)*24*time.Hour {
		return fmt.Sprintf("EXCEEDS_%dD", limit)
	}
	return fmt.Sprintf("COMPLIANT_%dD", limit)
}

func formatKeyUsage(ku x509.KeyUsage) []string {
	var out []string
	flags := []struct {
		bit  x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "DigitalSignature"},
		{x509.KeyUsageContentCommitment, "ContentCommitment"},
		{x509.KeyUsageKeyEncipherment, "KeyEncipherment"},
		{x509.KeyUsageDataEncipherment, "DataEncipherment"},
		{x509.KeyUsageKeyAgreement, "KeyAgreement"},
		{x509.KeyUsageCertSign, "CertSign"},
		{x509.KeyUsageCRLSign, "CRLSign"},
		{x509.KeyUsageEncipherOnly, "EncipherOnly"},
		{x509.KeyUsageDecipherOnly, "DecipherOnly"},
	}
	for _, f := range flags {
		if ku&f.bit != 0 {
			out = append(out, f.name)
		}
	}
	if out == nil {
		return []string{}
	}
	return out
}

func formatExtKeyUsage(ekus []x509.ExtKeyUsage) []string {
	out := make([]string, 0, len(ekus))
	for _, eku := range ekus {
		switch eku {
		case x509.ExtKeyUsageServerAuth:
			out = append(out, "ServerAuth")
		case x509.ExtKeyUsageClientAuth:
			out = append(out, "ClientAuth")
		case x509.ExtKeyUsageCodeSigning:
			out = append(out, "CodeSigning")
		case x509.ExtKeyUsageEmailProtection:
			out = append(out, "EmailProtection")
		case x509.ExtKeyUsageTimeStamping:
			out = append(out, "TimeStamping")
		case x509.ExtKeyUsageOCSPSigning:
			out = append(out, "OCSPSigning")
		default:
			out = append(out, fmt.Sprintf("ExtKeyUsage(%d)", int(eku)))
		}
	}
	return out
}

func firstString(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return append([]string(nil), s...)
}
