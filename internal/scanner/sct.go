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

func parseSingleSCT(raw []byte, certSHA256, source string) (domain.SCTRecord, bool) {
	if len(raw) < 47 || raw[0] != 0 {
		return domain.SCTRecord{}, false
	}
	version := int(raw[0]) + 1
	logIDBytes := raw[1:33]
	tsMillis := binary.BigEndian.Uint64(raw[33:41])
	extLen := int(binary.BigEndian.Uint16(raw[41:43]))

	sigOffset := 43 + extLen
	if sigOffset+4 > len(raw) || sigOffset+4+int(binary.BigEndian.Uint16(raw[sigOffset+2:])) != len(raw) {
		return domain.SCTRecord{}, false
	}
	hashAlg := raw[sigOffset]
	sigAlg := raw[sigOffset+1]
	sigAlgStr := formatDigitallySignedAlg(hashAlg, sigAlg)

	logIDB64 := base64.StdEncoding.EncodeToString(logIDBytes)
	logName := fmt.Sprintf("Unrecognized CT Log (%s...)", logIDB64[:min(12, len(logIDB64))])
	logOperator := "Unrecognized"
	recognized := false

	if info, ok := chromeLogs.logs[logIDB64]; ok {
		logName = info.Name
		logOperator = info.operatorAt(time.UnixMilli(int64(tsMillis)))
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
		RecognizedLog: recognized, Raw: raw, Verification: "unverified",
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
