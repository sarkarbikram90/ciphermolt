package scanner

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
	"golang.org/x/crypto/ocsp"
)

// CurveInfo describes a TLS 1.3 / 1.2 key exchange named group.
type CurveInfo struct {
	ID       tls.CurveID
	Name     string
	IsPQC    bool
	IsHybrid bool
	PQCKEM   string
	Classic  string
}

var knownCurves = map[tls.CurveID]CurveInfo{
	tls.X25519MLKEM768: {
		ID: tls.X25519MLKEM768, Name: "X25519MLKEM768",
		IsPQC: true, IsHybrid: true, PQCKEM: "ML-KEM-768", Classic: "X25519",
	},
	tls.SecP256r1MLKEM768: {
		ID: tls.SecP256r1MLKEM768, Name: "SecP256r1MLKEM768",
		IsPQC: true, IsHybrid: true, PQCKEM: "ML-KEM-768", Classic: "P-256",
	},
	tls.SecP384r1MLKEM1024: {
		ID: tls.SecP384r1MLKEM1024, Name: "SecP384r1MLKEM1024",
		IsPQC: true, IsHybrid: true, PQCKEM: "ML-KEM-1024", Classic: "P-384",
	},
	tls.MLKEM1024: {
		ID: tls.MLKEM1024, Name: "MLKEM1024",
		IsPQC: true, IsHybrid: false, PQCKEM: "ML-KEM-1024",
	},
	tls.X25519: {
		ID: tls.X25519, Name: "X25519",
		IsPQC: false, IsHybrid: false, Classic: "X25519",
	},
	tls.CurveP256: {
		ID: tls.CurveP256, Name: "P-256",
		IsPQC: false, IsHybrid: false, Classic: "P-256",
	},
	tls.CurveP384: {
		ID: tls.CurveP384, Name: "P-384",
		IsPQC: false, IsHybrid: false, Classic: "P-384",
	},
	tls.CurveP521: {
		ID: tls.CurveP521, Name: "P-521",
		IsPQC: false, IsHybrid: false, Classic: "P-521",
	},
}

// DefaultBrowserCurvePreferences mirrors modern Chrome/Firefox hybrid PQC preference order.
var DefaultBrowserCurvePreferences = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.X25519,
	tls.CurveP256,
	tls.CurveP384,
}

// PQCMatrixCurves lists the individual groups actively probed during PQC capability discovery.
var PQCMatrixCurves = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.MLKEM1024,
	tls.X25519,
	tls.CurveP256,
}

// DescribeCurve returns structured metadata for a negotiated tls.CurveID.
func DescribeCurve(id tls.CurveID) CurveInfo {
	if info, ok := knownCurves[id]; ok {
		return info
	}
	if id == 0 {
		return CurveInfo{Name: "NONE (Legacy RSA KEX)"}
	}
	return CurveInfo{
		ID:   id,
		Name: id.String(),
	}
}

// FormatTLSVersion converts a tls.Version* uint16 to a human-readable string.
func FormatTLSVersion(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		if v == 0 {
			return "UNKNOWN"
		}
		return fmt.Sprintf("0x%04x", v)
	}
}

// CipherAEADKeyBits returns the symmetric encryption key strength in bits (e.g. 128 or 256).
func CipherAEADKeyBits(suite uint16) int {
	name := tls.CipherSuiteName(suite)
	switch {
	case strings.Contains(name, "AES_256"), strings.Contains(name, "CHACHA20"):
		return 256
	case strings.Contains(name, "AES_128"):
		return 128
	case strings.Contains(name, "3DES"):
		return 112
	default:
		return 0
	}
}

// DeriveServerHandshakeSignature determines the TLS handshake CertificateVerify signature scheme
// from the negotiated TLS version and leaf public key per RFC 8446 Section 4.2.3.
// In TLS 1.3, RSA certificates MUST sign the handshake transcript using RSASSA-PSS (never PKCS#1 v1.5),
// even when the X.509 certificate itself was signed by the CA with RSA PKCS#1 v1.5.
func DeriveServerHandshakeSignature(tlsVersion uint16, leaf *domain.CertificateRecord) (scheme string, isPQC bool, source string) {
	if leaf == nil {
		return "", false, ""
	}
	switch {
	case leaf.PubKeyPQC:
		return leaf.PubKeyAlg, true, "protocol_derived"
	case leaf.PubKeyAlg == "RSA":
		if tlsVersion == tls.VersionTLS13 {
			return "RSA-PSS (hash unknown)", false, "protocol_derived_rfc8446"
		}
		return "RSA-PKCS1v1.5 / RSA-PSS", false, "protocol_derived"
	case leaf.PubKeyAlg == "ECDSA":
		switch leaf.PubKeyCurve {
		case "P-256":
			return "ECDSA-P256-SHA256", false, "protocol_derived_rfc8446"
		case "P-384":
			return "ECDSA-P384-SHA384", false, "protocol_derived_rfc8446"
		case "P-521":
			return "ECDSA-P521-SHA512", false, "protocol_derived_rfc8446"
		default:
			return "ECDSA", false, "protocol_derived"
		}
	case leaf.PubKeyAlg == "Ed25519":
		return "Ed25519", false, "protocol_derived_rfc8446"
	default:
		return leaf.PubKeyAlg, false, "protocol_derived"
	}
}

// ParseOCSPStatus parses a stapled OCSP response into a human-readable status string.
func ParseOCSPStatus(raw []byte, issuer *x509.Certificate) string {
	if len(raw) == 0 {
		return "NONE"
	}
	resp, err := ocsp.ParseResponse(raw, issuer)
	if err != nil {
		return "PARSE_ERROR"
	}
	switch resp.Status {
	case ocsp.Good:
		return "GOOD"
	case ocsp.Revoked:
		return "REVOKED"
	case ocsp.Unknown:
		return "UNKNOWN"
	default:
		return fmt.Sprintf("STATUS_%d", resp.Status)
	}
}

var altSvcH3PortRegex = regexp.MustCompile(`(?:^|,\s*)h3(?:-\d+)?=":(\d+)"`)

// ParseAltSvcQUICPort extracts an advertised HTTP/3 (h3) UDP port from an HTTP Alt-Svc header.
func ParseAltSvcQUICPort(header string) int {
	if header == "" {
		return 0
	}
	matches := altSvcH3PortRegex.FindStringSubmatch(header)
	if len(matches) < 2 {
		return 0
	}
	port, err := strconv.Atoi(matches[1])
	if err != nil || port <= 0 || port > 65535 {
		return 0
	}
	return port
}
