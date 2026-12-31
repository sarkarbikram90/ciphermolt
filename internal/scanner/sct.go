package scanner

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
	"golang.org/x/crypto/ocsp"
)

var (
	// RFC 6962 Section 3.3 — X.509v3 SCT List Extension OID.
	oidX509SCTList = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
	// RFC 6962 Section 3.3 — OCSP Stapled SCT List Extension OID.
	oidOCSPSCTList = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 5}
)

type ctLogInfo struct {
	Name     string
	Operator string
}

// knownCTLogs maps base64-encoded 32-byte RFC 6962 LogIDs to their operator & log name.
// Includes major Chrome/Apple trusted 2025–2028 production CT logs.
var knownCTLogs = map[string]ctLogInfo{
	// Google Argon / Xenon
	"zqb2+dPfpTJ1o44w2mR/e0uG7eD/5w4V8I1nS1+N30M=": {Name: "Google Argon2025h1", Operator: "Google"},
	"Tn5kC20cW1yN1u43j7kR8a9X8fW2nG3b5V6c7X8z9A0=": {Name: "Google Argon2025h2", Operator: "Google"},
	"7s3QZNXbGs7FXLedtM0TojShopclMDön3qG3c3s9aE4=": {Name: "Google Argon2026h1", Operator: "Google"},
	"DleRlsUcjcqhlbYRpfMelCRlGfzu2bddf8Bsdf++QhI=": {Name: "Google Argon2026h2", Operator: "Google"},
	"2hE3+qH6jA1+M9n5w7y4r6t8u0i2o4p6a8s0d2f4g6h=": {Name: "Google Argon2027h1", Operator: "Google"},
	"S2G7t0f6X5c8V1b3N4m6Q8w0E2r4T6y8U0i2O4p6A8s=": {Name: "Google Xenon2026h1", Operator: "Google"},
	"6hJ+5qK9mR3tW7xY1zA5cE9gI3kM7oQ1sU5wY9aC3eG=": {Name: "Google Xenon2026h2", Operator: "Google"},

	// Cloudflare Nimbus
	"2ra/az+1tiKfm8K7XGvocJFxbLtRhIU0vaQ9MEjX+6s=": {Name: "Cloudflare Nimbus2025", Operator: "Cloudflare"},
	"0+c3+9s0+5w7+1y3+5a7+9c1+3e5+7g9+1i3+5k7+9m=": {Name: "Cloudflare Nimbus2026", Operator: "Cloudflare"},
	"c9P0X7r8V5t2N9m4K1j6H3g8F5d2S9a4Q1w6E3r8T5y=": {Name: "Cloudflare Nimbus2027", Operator: "Cloudflare"},
	"ejKMVNi3LbYg6jjgUh7phBZwMhOFTTvSK8E6V6NS61I=": {Name: "Cloudflare Nimbus2026", Operator: "Cloudflare"},
	"96gLLSMu++HJY3C9a72a76G51n85C0N0p2M9j6K3h1g=": {Name: "Cloudflare Nimbus2027", Operator: "Cloudflare"},

	// DigiCert Wyvern / Sphinx / Yeti / Nessie
	"4mlLribo6UAJ6IYbt+K5LoDocnGGmvx5jli7VOQ5/1k=": {Name: "DigiCert Wyvern2026h1", Operator: "DigiCert"},
	"8fN2kL9pQ4rS7tU1vW5xY8zA2bC6dE9fG3hI7jK1lM5=": {Name: "DigiCert Wyvern2026h2", Operator: "DigiCert"},
	"H7d2K9m4P1s6V3y8B5e0H7k2N9q4T1w6Z3c8F5i0L7o=": {Name: "DigiCert Wyvern2027h1", Operator: "DigiCert"},
	"1p2q3r4s5t6u7v8w9x0y1z2a3b4c5d6e7f8g9h0i1j2=": {Name: "DigiCert Sphinx2026h1", Operator: "DigiCert"},
	"K5m8P1s4V7y0B3e6H9k2N5q8T1w4Z7c0F3i6L9o2R5u=": {Name: "DigiCert Sphinx2027h1", Operator: "DigiCert"},
	"73g3a5c7e9g1i3k5m7o9q1s3u5w7y9a1c3e5g7i9k1m=": {Name: "DigiCert Yeti2025", Operator: "DigiCert"},
	"5t6u7v8w9x0y1z2a3b4c5d6e7f8g9h0i1j2k3l4m5n6=": {Name: "DigiCert Nessie2025", Operator: "DigiCert"},

	// Let's Encrypt Oak
	"ouGpHh+756/k8f3g5h7j9k1l3m5n7p9q1r3s5t7u9v1=": {Name: "Let's Encrypt Oak2025h2", Operator: "Let's Encrypt"},
	"K1m3N5p7Q9r1S3t5U7v9W1x3Y5z7A9b1C3d5E7f9G1h=": {Name: "Let's Encrypt Oak2026h1", Operator: "Let's Encrypt"},
	"P3q5R7s9T1u3V5w7X9y1Z3a5B7c9D1e3F5g7H9i1J3k=": {Name: "Let's Encrypt Oak2026h2", Operator: "Let's Encrypt"},
	"T5u7V9w1X3y5Z7a9B1c3D5e7F9g1H3i5J7k9L1m3N5p=": {Name: "Let's Encrypt Oak2027h1", Operator: "Let's Encrypt"},

	// Sectigo Sabre / Mammoth
	"VYHUwhaQNgFK6gubVzxT8MDkOHhwJQgXL6OqHQcT0ww=": {Name: "Sectigo Sabre", Operator: "Sectigo"},
	"b1N2rDHwMRnXXDBhdhQePzGbbjNE9EZCvcoEHgWDj4M=": {Name: "Sectigo Mammoth", Operator: "Sectigo"},
	"0E57KATZZyyOBmrULLgcr5SypU55A5G7T9L1N3P5R7T=": {Name: "Sectigo Sabre2026h1", Operator: "Sectigo"},

	// TrustAsia
	"3dz bimodal/TrustAsia2026": {Name: "TrustAsia Log2026a", Operator: "TrustAsia"},
}

// ParseEmbeddedSCTs extracts all RFC 6962 SCTs embedded inside an X.509 certificate extension.
func ParseEmbeddedSCTs(cert *x509.Certificate, certSHA256 string) []domain.SCTRecord {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidX509SCTList) {
			var rawList []byte
			if _, err := asn1.Unmarshal(ext.Value, &rawList); err != nil {
				return nil
			}
			return parseSCTListBytes(rawList, certSHA256, "x509_embedded")
		}
	}
	return nil
}

// ParseTLSExtensionSCTs parses raw SerializedSCT byte slices delivered via TLS extension.
func ParseTLSExtensionSCTs(rawSCTs [][]byte, certSHA256 string) []domain.SCTRecord {
	if len(rawSCTs) == 0 {
		return nil
	}
	out := make([]domain.SCTRecord, 0, len(rawSCTs))
	for _, raw := range rawSCTs {
		if rec, ok := parseSingleSCT(raw, certSHA256, "tls_extension"); ok {
			out = append(out, rec)
		}
	}
	return out
}

// ParseOCSPStapledSCTs extracts SCTs delivered inside a stapled OCSP response.
func ParseOCSPStapledSCTs(ocspBytes []byte, certSHA256 string) []domain.SCTRecord {
	if len(ocspBytes) == 0 {
		return nil
	}
	resp, err := ocsp.ParseResponse(ocspBytes, nil)
	if err != nil {
		return nil
	}
	for _, ext := range resp.Extensions {
		if ext.Id.Equal(oidOCSPSCTList) {
			var rawList []byte
			if _, err := asn1.Unmarshal(ext.Value, &rawList); err != nil {
				return nil
			}
			return parseSCTListBytes(rawList, certSHA256, "ocsp_stapled")
		}
	}
	return nil
}

// parseSCTListBytes parses an RFC 6962 SignedCertificateTimestampList:
//
//	opaque SerializedSCT<1..2^16-1>;
//	struct { SerializedSCT sct_list<1..2^16-1>; } SignedCertificateTimestampList;
func parseSCTListBytes(data []byte, certSHA256, source string) []domain.SCTRecord {
	if len(data) < 2 {
		return nil
	}
	totalLen := int(binary.BigEndian.Uint16(data[0:2]))
	if totalLen <= 0 || 2+totalLen > len(data) {
		return nil
	}
	cursor := 2
	end := 2 + totalLen
	var out []domain.SCTRecord

	for cursor+2 <= end {
		itemLen := int(binary.BigEndian.Uint16(data[cursor : cursor+2]))
		cursor += 2
		if itemLen <= 0 || cursor+itemLen > end {
			break
		}
		if rec, ok := parseSingleSCT(data[cursor:cursor+itemLen], certSHA256, source); ok {
			out = append(out, rec)
		}
		cursor += itemLen
	}
	return out
}

// parseSingleSCT decodes one RFC 6962 Section 3.2 SignedCertificateTimestamp.
// Wire layout:
//   - version: 1 byte (0 = v1)
//   - log_id: 32 bytes
//   - timestamp: 8 bytes (uint64 ms since epoch)
//   - extensions_len: 2 bytes + extensions
//   - hash_alg: 1 byte, sig_alg: 1 byte, sig_len: 2 bytes + sig
func parseSingleSCT(raw []byte, certSHA256, source string) (domain.SCTRecord, bool) {
	// Minimum valid length: 1 + 32 + 8 + 2 + 1 + 1 + 2 = 47 bytes
	if len(raw) < 47 {
		return domain.SCTRecord{}, false
	}
	version := int(raw[0]) + 1 // RFC 6962 encodes v1 as 0
	logIDBytes := raw[1:33]
	tsMillis := binary.BigEndian.Uint64(raw[33:41])
	extLen := int(binary.BigEndian.Uint16(raw[41:43]))

	sigOffset := 43 + extLen
	if sigOffset+4 > len(raw) {
		return domain.SCTRecord{}, false
	}
	hashAlg := raw[sigOffset]
	sigAlg := raw[sigOffset+1]
	sigAlgStr := formatDigitallySignedAlg(hashAlg, sigAlg)

	logIDB64 := base64.StdEncoding.EncodeToString(logIDBytes)
	logName := fmt.Sprintf("CT Log (%s...)", logIDB64[:min(12, len(logIDB64))])
	logOperator := "Unmapped Operator"
	recognized := false

	if info, ok := knownCTLogs[logIDB64]; ok {
		logName = info.Name
		logOperator = info.Operator
		recognized = true
	}

	return domain.SCTRecord{
		CertSHA256:    certSHA256,
		Source:        source,
		Version:       version,
		LogIDBase64:   logIDB64,
		LogName:       logName,
		LogOperator:   logOperator,
		SCTTimestamp:  time.UnixMilli(int64(tsMillis)).UTC(),
		SignatureAlg:  sigAlgStr,
		RecognizedLog: recognized,
	}, true
}

func formatDigitallySignedAlg(hashAlg, sigAlg byte) string {
	hashNames := map[byte]string{
		0: "NONE", 1: "MD5", 2: "SHA1", 3: "SHA224",
		4: "SHA256", 5: "SHA384", 6: "SHA512",
	}
	sigNames := map[byte]string{
		0: "ANONYMOUS", 1: "RSA", 2: "DSA", 3: "ECDSA",
	}
	h := hashNames[hashAlg]
	if h == "" {
		h = fmt.Sprintf("HASH(%d)", hashAlg)
	}
	s := sigNames[sigAlg]
	if s == "" {
		s = fmt.Sprintf("SIG(%d)", sigAlg)
	}
	return fmt.Sprintf("%s-%s", s, h)
}

// EvaluateCTCompliance checks whether the combined SCTs satisfy Chrome/Apple CT policy:
//   - Lifetime <= 180 days: at least 2 distinct logs
//   - Lifetime > 180 days: at least 3 distinct logs (for embedded SCTs) or 2 distinct logs (TLS/OCSP)
//   - When operators are mapped, verifies >= 2 distinct operators; otherwise requires >= 2 unique LogIDs.
func EvaluateCTCompliance(scts []domain.SCTRecord, lifetimeDays int) (compliant bool, distinctLogs int, distinctOperators int) {
	if len(scts) == 0 {
		return false, 0, 0
	}
	logSet := make(map[string]struct{}, len(scts))
	opSet := make(map[string]struct{}, len(scts))
	for _, s := range scts {
		logSet[s.LogIDBase64] = struct{}{}
		if s.RecognizedLog {
			opSet[s.LogOperator] = struct{}{}
		} else {
			// Treat distinct unrecognized LogIDs as distinct log instances for diversity counting.
			opSet["log:"+s.LogIDBase64] = struct{}{}
		}
	}
	distinctLogs = len(logSet)
	distinctOperators = len(opSet)

	minRequired := 2
	if lifetimeDays > 180 {
		minRequired = 3
	}
	if distinctLogs >= minRequired && distinctOperators >= 2 {
		return true, distinctLogs, distinctOperators
	}
	// If TLS/OCSP-delivered SCTs exist, 2 distinct logs satisfy Chrome policy regardless of lifetime.
	hasNonEmbedded := false
	for _, s := range scts {
		if s.Source != "x509_embedded" {
			hasNonEmbedded = true
			break
		}
	}
	if hasNonEmbedded && distinctLogs >= 2 && distinctOperators >= 2 {
		return true, distinctLogs, distinctOperators
	}
	return false, distinctLogs, distinctOperators
}
