package scanner

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/pem"
	"time"

	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/ctutil"
	logs "github.com/google/certificate-transparency-go/loglist3"
	cttls "github.com/google/certificate-transparency-go/tls"
	ctx509 "github.com/google/certificate-transparency-go/x509"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

// Pinned Chrome v3 snapshot and signing key. No live network lookup.
//
//go:embed ctdata/log_list.json
var logData []byte

//go:embed ctdata/log_list.sig.b64
var listSig string

//go:embed ctdata/log_list_pubkey.pem
var listKey []byte

type ctLogInfo struct {
	Name, Operator string
	Key            crypto.PublicKey
	State          *logs.LogStates
	Previous       []*logs.PreviousOperator
}
type ctSnapshot struct {
	logs      map[string]ctLogInfo
	version   string
	timestamp time.Time
}

var chromeLogs = readCTList(logData, listSig)

func readCTList(data []byte, encoded string) ctSnapshot {
	var out ctSnapshot
	b, _ := pem.Decode(listKey)
	if b == nil {
		return out
	}
	key, err := x509.ParsePKIXPublicKey(b.Bytes)
	if err != nil {
		return out
	}
	sig, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return out
	}
	list, err := logs.NewFromSignedJSON(data, sig, key)
	if err != nil {
		return out
	}
	out = ctSnapshot{map[string]ctLogInfo{}, list.Version, list.LogListTimestamp}
	for _, op := range list.Operators {
		add := func(name string, der []byte, state *logs.LogStates, prev []*logs.PreviousOperator) {
			k, err := x509.ParsePKIXPublicKey(der)
			if err != nil || state == nil {
				return
			}
			hash := sha256.Sum256(der)
			out.logs[base64.StdEncoding.EncodeToString(hash[:])] = ctLogInfo{name, op.Name, k, state, prev}
		}
		for _, l := range op.Logs {
			add(l.Description, l.Key, l.State, l.PreviousOperators)
		}
		for _, l := range op.TiledLogs {
			add(l.Description, l.Key, l.State, l.PreviousOperators)
		}
	}
	return out
}
func (l ctLogInfo) operatorAt(ts time.Time) string {
	owner := l.Operator
	var end time.Time
	for _, p := range l.Previous {
		if ts.Before(p.EndTime) && (end.IsZero() || p.EndTime.Before(end)) {
			owner = p.Name
			end = p.EndTime
		}
	}
	return owner
}
func (list ctSnapshot) verify(chain []*x509.Certificate, rs []domain.SCTRecord, now time.Time) {
	if len(chain) == 0 || len(rs) == 0 {
		return
	}
	var certs []*ctx509.Certificate
	for _, c := range chain[:min(len(chain), 2)] {
		cert, err := ctx509.ParseCertificate(c.Raw)
		if err != nil || cert == nil {
			break
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return
	}
	for i := range rs {
		r := &rs[i]
		r.Verified = false
		r.LogState = ""
		r.RecognizedLog = false
		r.LogListVersion = list.version
		log, ok := list.logs[r.LogIDBase64]
		if !ok {
			r.Verification = "unknown_log"
			continue
		}
		r.RecognizedLog = true
		r.LogOperator = log.operatorAt(r.SCTTimestamp)
		if list.timestamp.After(now) || now.Sub(list.timestamp) > 70*24*time.Hour {
			r.Verification = "stale_list"
			continue
		}
		if r.SCTTimestamp.After(now) || r.SCTTimestamp.After(chain[0].NotAfter) {
			r.Verification = "invalid_time"
			continue
		}
		embedded := r.Source == "x509_embedded"
		if embedded && len(certs) < 2 {
			r.Verification = "missing_issuer"
			continue
		}
		var sct ct.SignedCertificateTimestamp
		rest, err := cttls.Unmarshal(r.Raw, &sct)
		if err != nil || len(rest) > 0 || ctutil.VerifySCT(log.Key, certs, &sct, embedded) != nil {
			r.Verification = "invalid_signature"
			continue
		}
		r.Verified = true
		r.Verification = "verified"
		switch log.State.LogStatus() {
		case logs.QualifiedLogStatus, logs.UsableLogStatus, logs.ReadOnlyLogStatus:
			r.LogState = "active"
		case logs.RetiredLogStatus:
			if r.SCTTimestamp.Before(log.State.Retired.Timestamp) {
				r.LogState = "retired"
			}
		}
	}
}

// Return diagnostic recognized counts independently from signature eligibility.
// Embedded and transport evidence must independently meet their thresholds.
// Current Chrome policy excludes OCSP. Retired logs are treated conservatively.
func EvaluateCTCompliance(rs []domain.SCTRecord, days int) (bool, int, int) {
	ids, ops := map[string]bool{}, map[string]bool{}
	embedded, network := map[string]string{}, map[string]string{}
	active := false
	var leaf string
	for _, r := range rs {
		if !r.RecognizedLog {
			continue
		}
		ids[r.LogIDBase64] = true
		ops[r.LogOperator] = true
		if !r.Verified || r.LogOperator == "" || r.CertSHA256 == "" {
			continue
		}
		if leaf != "" && leaf != r.CertSHA256 {
			return false, len(ids), len(ops)
		}
		leaf = r.CertSHA256
		if r.Source == "x509_embedded" && (r.LogState == "active" || r.LogState == "retired") {
			embedded[r.LogIDBase64] = r.LogOperator
			active = active || r.LogState == "active"
		} else if r.Source == "tls_extension" && r.LogState == "active" {
			network[r.LogIDBase64] = r.LogOperator
		}
	}
	enough := func(m map[string]string, n int) bool {
		operators := map[string]bool{}
		for _, o := range m {
			operators[o] = true
		}
		return len(m) >= n && len(operators) >= 2
	}
	n := 2
	if days > 180 || days <= 0 {
		n = 3
	}
	return (active && enough(embedded, n)) || enough(network, 2), len(ids), len(ops)
}
