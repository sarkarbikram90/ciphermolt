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

// knownCTLogs maps base64-encoded 32-byte RFC 6962 LogIDs to verified Chrome-trusted CT logs
// sourced from Google's official log_list/v3/log_list.json (RFC 6962 & Static/Tiled CT logs).
var knownCTLogs = map[string]ctLogInfo{
	// Google
	"1219ENGn9XfCx+lf1wC/+YLJM1pl4dCzAXMXwMjFaXc=": {Name: "Google Argon2026h2", Operator: "Google"},
	"1tWNqdAXU/NqSqDHV0kCr+vH3CzTjNn3ZMgMiRkenwI=": {Name: "Google Argon2027h1", Operator: "Google"},
	"2AlVO5RPev/IFhlvlE+Fq7D4/F6HVSYPFdEucrtFSxQ=": {Name: "Google Xenon2026h2", Operator: "Google"},
	"RMK9DOkUDmSlyUoBkwpaobs1lw4A7hEWiWgqHETXtWY=": {Name: "Google Xenon2027h1", Operator: "Google"},
	"utuIpG+cr6QJDoLlk1bbbni0pT9YLbCBl5UkLym2jJg=": {Name: "Google ParcelYard2026h2", Operator: "Google"},
	"HIl0B+YBCgEpO7Z439ejaM6xjMpSHcyk04bkoy5bXQQ=": {Name: "Google ParcelYard2027h1", Operator: "Google"},
	"aYS3IzyydLLRRn2l4EDXH+upCiHniGU3Srn5vPhocjc=": {Name: "Google ParcelYard2027h2", Operator: "Google"},
	"IPBfqqOkkvxqwUjMM6ICNhhrSfqpfmuzkk+yXsNrHDU=": {Name: "Google PlumbersArms2026h2", Operator: "Google"},
	"X/nA+6QtrHjOZELrGazggaKb1OL7U68MYzB55QWCBMk=": {Name: "Google PlumbersArms2027h1", Operator: "Google"},
	"M3qex8rmqQSLdS8tk65+SyqQLSG0lxKdg+J5x1PJL4w=": {Name: "Google PlumbersArms2027h2", Operator: "Google"},

	// Cloudflare
	"yzj3FYl8hKFEX1vB3fvJbvKaWc1HCmkFhbDLFMMUWOc=": {Name: "Cloudflare Nimbus2026", Operator: "Cloudflare"},
	"TGPcmOWcHauI9h6KPd6uj6tEozd7X5uUw/uhnPzBviY=": {Name: "Cloudflare Nimbus2027", Operator: "Cloudflare"},

	// DigiCert
	"wjF+V0UZo0XufzjespBB68fCIVoiv3/Vta12mtkOUs0=": {Name: "DigiCert Wyvern2026h2", Operator: "DigiCert"},
	"ABpdGhwtk3W2SFV4+C9xoa5u7zl9KXyK4xV7yt7hoB4=": {Name: "DigiCert Wyvern2027h1", Operator: "DigiCert"},
	"N6oHzCFvLm2RnHCdJNj3MbAPKxR8YhzAkaX6GoTYFt0=": {Name: "DigiCert Wyvern2027h2", Operator: "DigiCert"},
	"lE5Dh/rswe+B8xkkJqgYZQHH0184AgE/cmd9VTcuGdg=": {Name: "DigiCert Sphinx2026h2", Operator: "DigiCert"},
	"RqI5Z8YNtkaHxm89+ZmUdpOmphEghFfVVefj0KHZtkY=": {Name: "DigiCert Sphinx2027h1", Operator: "DigiCert"},
	"H7D4qS2K3aEhd2wF4qouFbrLxitlOTaVV2qqtS4R0R0=": {Name: "DigiCert Sphinx2027h2", Operator: "DigiCert"},

	// Let's Encrypt
	"jspHC6zeavOiBrCkeoS3Rv4fxr+VPiXmm07kAkjzxug=": {Name: "Let's Encrypt Sycamore2027h1", Operator: "Let's Encrypt"},
	"5eNiR9ku9K2jhYO1NZHbcp/C8ArktnRRdNPd/GqiU4g=": {Name: "Let's Encrypt Sycamore2027h2", Operator: "Let's Encrypt"},
	"ooEAGHNOF24dR+CVQPOBulRml81jqENQcW64CU7a8Q0=": {Name: "Let's Encrypt Willow2027h1", Operator: "Let's Encrypt"},
	"ppWirZJtb5lujvxJAUJX2LvwRqfWJYm4jcLXh2x45S8=": {Name: "Let's Encrypt Willow2027h2", Operator: "Let's Encrypt"},
	"G3i5n/pJwlzEUFl1q/10eRTf3fp7/dOdKjW5WQStPog=": {Name: "Let's Encrypt Sycamore2028h1", Operator: "Let's Encrypt"},
	"d+CXC8fTD+AkXF2y76h1TAjrOpDdwSu11U7iiv4neHA=": {Name: "Let's Encrypt Sycamore2028h2", Operator: "Let's Encrypt"},
	"caQ99zUpUI88YXJqTPeP+cknbMBSwvd3Zql1T9QKkMM=": {Name: "Let's Encrypt Willow2028h1", Operator: "Let's Encrypt"},
	"vey1qmLph0NZ/U7NvnDZ8G8+j71Fo6xrycKFEbx0wJw=": {Name: "Let's Encrypt Willow2028h2", Operator: "Let's Encrypt"},

	// Sectigo
	"lLHBirDQV8R74KwEDh8svI3DdXJ7yVHyClJhJoY7pzw=": {Name: "Sectigo Mammoth2026h2", Operator: "Sectigo"},
	"H1bRq5RwSkHdP+r99GmTVTAsFDG/5hNGCJ//rnldzC8=": {Name: "Sectigo Sabre2026h2", Operator: "Sectigo"},
	"r2eIO1ewTt2Pptl+9i6o64EKx3Fg8CReVdYML+eFhzo=": {Name: "Sectigo Elephant2026h2", Operator: "Sectigo"},
	"YEyar3p/d18B1Ab8kg3ImesLHH34yVIb+voXdzuXi8k=": {Name: "Sectigo Elephant2027h1", Operator: "Sectigo"},
	"okkM3NuOM6QAMhdg1tTVGiA2GR6nfZaL4mqKAPb///c=": {Name: "Sectigo Elephant2027h2", Operator: "Sectigo"},
	"yKPEf8ezrbk1awE/anoSbeM6TkOlxkb5l605dZkdz5o=": {Name: "Sectigo Tiger2026h2", Operator: "Sectigo"},
	"HJ9oLOn68EVpUPgbloqH3dsyENhM5siy44JSSsTPWZ8=": {Name: "Sectigo Tiger2027h1", Operator: "Sectigo"},
	"A4AqwmL24F4D+Lxve5hRMk/Xaj31t1lRdeIi+46b1fY=": {Name: "Sectigo Tiger2027h2", Operator: "Sectigo"},
	"lU+RNjI2rVhXzDYVRyLcQOf5ugowsOdS+/DHSylmVrg=": {Name: "Sectigo Monument2027h1", Operator: "Sectigo"},
	"tvzC6p+E49qX4wl/sfIW6R/w154KB0QDJbBvlPXmU8U=": {Name: "Sectigo Monument2027h2", Operator: "Sectigo"},
	"Mk28xZLuH+bg6aYx4WURJaunVGze9l0TxxGtWhs4aqk=": {Name: "Sectigo Monument2028h1", Operator: "Sectigo"},
	"bHsR9YaIq7BLUlT3PyIbVVjgvpNRI3MlcGGfeugsbBA=": {Name: "Sectigo Monument2028h2", Operator: "Sectigo"},
	"k0C4iKejzC796l4cBupj6U7f6w4VXgIIZFIAYZlMotE=": {Name: "Sectigo Statue2027h1", Operator: "Sectigo"},
	"V+RgJ5TwE01vJbkN3nyKr9cuefY8ogzD9dFPs4lFv1U=": {Name: "Sectigo Statue2027h2", Operator: "Sectigo"},
	"/Cvx3M57P/mNzO4pdqi0IuiOCa6pt5mhesjSWzqR+MA=": {Name: "Sectigo Statue2028h1", Operator: "Sectigo"},
	"Zw/v+c0tZeC4UfTSi9vY+BdtNeIL3fhbQhT74s+jXiM=": {Name: "Sectigo Statue2028h2", Operator: "Sectigo"},

	// TrustAsia
	"dNudWPfUfp39eHoWKpkcGM9pjafHKZGMmhiwRQ26RLw=": {Name: "TrustAsia log2026a", Operator: "TrustAsia"},
	"Jbfv3qETAZPtkweXcKoyKiZiDeNayKp8dRl94LGp4GU=": {Name: "TrustAsia log2026b", Operator: "TrustAsia"},
	"7drrgVxjITRJtHvlB3kFq9DZMUfCesUUazvFjkPptsc=": {Name: "TrustAsia HETU2027", Operator: "TrustAsia"},
	"VzRIzG4dLA3JS2nyh9Hv5IPHolxQxTILuzrep29usEE=": {Name: "TrustAsia Luoshu2027", Operator: "TrustAsia"},
	"cd1QREFkibQDp3c0FPKGnt4CnXEI84DXfoJshKW/fls=": {Name: "TrustAsia Luoshu2028h1", Operator: "TrustAsia"},
	"jap0vUvSSHaUVxo2MsA8HZSVk3N5615qDROINcMzR8k=": {Name: "TrustAsia Luoshu2028h2", Operator: "TrustAsia"},
	"zVMsH8M+555WnWLXjKJmKkfeR5AsQ2zq+JS5GDG0BXw=": {Name: "TrustAsia Taiji2028h1", Operator: "TrustAsia"},
	"0J1XydPITy4G3x5te1QjepibtE1vlbKeTR/dmG3ySq4=": {Name: "TrustAsia Taiji2028h2", Operator: "TrustAsia"},

	// Geomys
	"Rq+GPTs+5Z+ld96oJF02sNntIqIj9GF3QSKUUu6VUF8=": {Name: "Geomys Tuscolo2026h2", Operator: "Geomys"},
	"WW5sM4aUsllyolbIoOjdkEp26Ag92oc7AQg4KBQ87lk=": {Name: "Geomys Tuscolo2027h1", Operator: "Geomys"},
	"1d5V7roItgyf/BjFE75qYLoARga8WVuWu0T2LMV9Ofo=": {Name: "Geomys Tuscolo2027h2", Operator: "Geomys"},
	"TefD7+U3ZpoMsB44OPqv3PCMmoBWM55wK1iVm9FxiS4=": {Name: "Geomys Tuscolo2028h1", Operator: "Geomys"},
	"A18eYQnn44YBqbhkHlfl9aePeIcnUy/PQlPx68mqDzk=": {Name: "Geomys Tuscolo2028h2", Operator: "Geomys"},
	"yMaDuhp5vKPNGyZsbZ6MzSf0hFEMerHyV59nUhBYOgM=": {Name: "Geomys Trastevere2026h2", Operator: "Geomys"},
	"F23RQr8KrLyBjUUTu9zDCtteWTJiU5KLmtfLdg/247k=": {Name: "Geomys Trastevere2027h1", Operator: "Geomys"},
	"dZIIKK86Y1XymO0JfjR1dfm5hDwR4TkfV0QpnxyujO4=": {Name: "Geomys Trastevere2027h2", Operator: "Geomys"},
	"j5ct6c9T2eqhZDHY6vWLWGZ8/QysT5c0VLGZaVHvlYc=": {Name: "Geomys Trastevere2028h1", Operator: "Geomys"},
	"y6VZ4BSDyZ+U7N2er0ezmWM1bZ/1wShe6un50SqgTMc=": {Name: "Geomys Trastevere2028h2", Operator: "Geomys"},

	// IPng Networks
	"JuNkblhpISO8ND9HJDWbN5LNJFqI2BXTkzP9mRirRyM=": {Name: "IPng Networks Halloumi2026h2a", Operator: "IPng Networks"},
	"ROgi/CurDpLu0On61pZkYCd20Bdg4IkFCckjobA/w38=": {Name: "IPng Networks Halloumi2027h1", Operator: "IPng Networks"},
	"CRV/Yy1Gx/dtlSZUk7wPALOVrF2zorJr+wQ9ukrGOJM=": {Name: "IPng Networks Halloumi2027h2", Operator: "IPng Networks"},
	"Goudaw/+v4G0eTnG0jEKhtbRAtTwRuIYLJ3jX14mJe8=": {Name: "IPng Networks Gouda2026h2", Operator: "IPng Networks"},
	"Gouda43XkdHNBUnttgNV1ga2T60w23H+eI8Px8j7xLE=": {Name: "IPng Networks Gouda2027h1", Operator: "IPng Networks"},
	"GoudaVNi2GSSp7niI2BuNOzp4xC6NPuTBXhdKc5XV+s=": {Name: "IPng Networks Gouda2027h2", Operator: "IPng Networks"},
	"EgXQJVrBiTyuVBBwPE8Sc/yXAOErWEp/gGrcVVWAwLE=": {Name: "IPng Networks Gouda2028h1", Operator: "IPng Networks"},
	"ANXCUqZpzf6O0sgXpi5M/O2SyHSR7pccmv3bUoh4hag=": {Name: "IPng Networks Gouda2028h2", Operator: "IPng Networks"},
	"6+a9C+qJOkTtPzg+2/4QzZnxhphufXsmsBqEMk57934=": {Name: "IPng Networks Halloumi2028h1", Operator: "IPng Networks"},
	"ALNWz93lJLRlXUxjZTxSUMQ04goEhRA5uv1kzlyFq2s=": {Name: "IPng Networks Halloumi2028h2", Operator: "IPng Networks"},

	// Microsec, GoDaddy, HARICA
	"KNPGjqGDY293g5DLHjiKzpOgTpFpnQdXNunGFtEf4Gc=": {Name: "Microsec Eszigno2026h2", Operator: "Microsec"},
	"eBAmYgxXrnCeBgs/iwSfqrh6aXhhDP+YpDWqAgNwe9k=": {Name: "Microsec Eszigno2027h1", Operator: "Microsec"},
	"GrnppF/Ct4QLH+fciv7lRpXau5p8I9NfpTclu4k6md0=": {Name: "Microsec Eszigno2027h2", Operator: "Microsec"},
	"bdyd6YsZgQp1oXcR+tZVoOVbdYzpKkXZg27d9PznIBM=": {Name: "Microsec Eszigno2028h1", Operator: "Microsec"},
	"2iKjSO8buzFuV+ARSkqcdAe1DxOmJTk9JtLe4joj4hY=": {Name: "Microsec Eszigno2028h2", Operator: "Microsec"},
	"6jAGlJ1CunsD2FCB4yYsua5xil5vUDT3ePE4BU6CdFw=": {Name: "GoDaddy Aquamarine2026h2", Operator: "GoDaddy"},
	"/cLoBbiE8/CzcwbEliJzk9OExUIiB/1Aj+4CBc6jVhY=": {Name: "GoDaddy Aquamarine2027h1", Operator: "GoDaddy"},
	"8LDBho1KJqIqj/7ghUOplCvvi7u69tYBqyHdvnFJ/68=": {Name: "GoDaddy Aquamarine2027h2", Operator: "GoDaddy"},
	"Nh2PNG9+2gYj4hlfNqqVGKiHKCEzvpzppruUJGPrTaY=": {Name: "GoDaddy Aquamarine2028h1", Operator: "GoDaddy"},
	"/jwyxS3R1tXbsRUdYe6iH5EhBfIZa1UNh/as89aPnFM=": {Name: "GoDaddy Aquamarine2028h2", Operator: "GoDaddy"},
	"g92PTAqC4jctZFmPZBgRxF27h4JAz96XF7b9cOQAZ4c=": {Name: "HARICA Selene2027h1", Operator: "HARICA"},
	"sYdPqlxcQTingZPPo7kk2ImvyDNpOcfp+q0JVhrGpV4=": {Name: "HARICA Selene2027h2", Operator: "HARICA"},
	"GZ9TRtShpGoaPdygptJx/Taqms3LslRJmOM+dVHZi8k=": {Name: "HARICA Selene2028h1", Operator: "HARICA"},
	"+ZgQ1evkfhzxtCH/beNb+MHsluJeBNv8dW9r5FxlXMo=": {Name: "HARICA Selene2028h2", Operator: "HARICA"},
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
	if len(raw) < 47 {
		return domain.SCTRecord{}, false
	}
	version := int(raw[0]) + 1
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
	logName := fmt.Sprintf("Unrecognized CT Log (%s...)", logIDB64[:min(12, len(logIDB64))])
	logOperator := "Unrecognized"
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

// EvaluateCTCompliance strictly checks Chrome/Apple CT policy using ONLY recognized
// trusted CT logs from Google's official log list so fabricated dummy SCTs cannot spoof compliance:
//   - Lifetime <= 180 days: >= 2 distinct recognized logs from >= 2 distinct operators
//   - Lifetime > 180 days:  >= 3 distinct recognized logs from >= 2 distinct operators (embedded)
//     or >= 2 distinct recognized logs from >= 2 distinct operators (TLS/OCSP-delivered)
func EvaluateCTCompliance(scts []domain.SCTRecord, lifetimeDays int) (compliant bool, distinctLogs int, distinctOperators int) {
	if len(scts) == 0 {
		return false, 0, 0
	}
	logSet := make(map[string]struct{}, len(scts))
	opSet := make(map[string]struct{}, len(scts))
	hasNonEmbeddedTrusted := false

	for _, s := range scts {
		if !s.RecognizedLog {
			continue // Never trust unrecognized / fabricated LogIDs for compliance!
		}
		logSet[s.LogIDBase64] = struct{}{}
		opSet[s.LogOperator] = struct{}{}
		if s.Source != "x509_embedded" {
			hasNonEmbeddedTrusted = true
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
	if hasNonEmbeddedTrusted && distinctLogs >= 2 && distinctOperators >= 2 {
		return true, distinctLogs, distinctOperators
	}
	return false, distinctLogs, distinctOperators
}
