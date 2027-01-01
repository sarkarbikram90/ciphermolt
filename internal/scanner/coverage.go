package scanner

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

func clientProfile(s string) string {
	if s == "" || strings.HasPrefix(s, "sample_") {
		return "default"
	}
	return s
}

// Scan coverage is scoped to the resolved endpoints and enabled transports.
// Service coverage instead uses the predeclared service paths.
func scanCoverage(probes []domain.TransportProbe, certs map[string]domain.CertificateRecord, exposure domain.Exposure, now time.Time) domain.Coverage {
	paths := []domain.Path{}
	seen := map[string]bool{}
	for _, p := range probes {
		key := fmt.Sprintf("%s/%s/%s/%d", p.Transport, clientProfile(p.ProbeProfile), p.RemoteIP, p.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		paths = append(paths, domain.Path{ID: key, Transport: p.Transport, Profile: clientProfile(p.ProbeProfile), RemoteIP: p.RemoteIP, Port: p.Port, Region: p.Region, Route: p.Route, ClientVersion: p.ClientVersion, RequireMTLS: p.RequireMTLS})
	}
	sort.Slice(paths, func(i, j int) bool { return paths[i].ID < paths[j].ID })
	run := &domain.ScanRun{Probes: probes, Exposure: exposure}
	for _, cert := range certs {
		run.Certificates = append(run.Certificates, cert)
	}
	return EvaluatePaths(paths, map[uuid.UUID]*domain.ScanRun{uuid.Nil: run}, now, domain.EvidenceTTL)
}

func EvaluatePaths(paths []domain.Path, runs map[uuid.UUID]*domain.ScanRun, now time.Time, ttl time.Duration) domain.Coverage {
	return EvaluateScoped(paths, func(p domain.Path) *domain.ScanRun { return runs[p.TargetID] }, now, ttl)
}

func EvaluateScoped(paths []domain.Path, lookup func(domain.Path) *domain.ScanRun, now time.Time, ttl time.Duration) domain.Coverage {
	out := domain.Coverage{Required: len(paths), Paths: []domain.PathEvidence{}}
	for _, path := range paths {
		ev := domain.PathEvidence{Path: path, Result: "unknown", Trust: "unknown", CT: "unverified", Lifetime: "unknown"}
		r := lookup(path)
		if r != nil {
			ev.RunStartedAt = r.StartedAt
			ev.Exposure = r.Exposure
			if r.Exposure == domain.ExposureInternal || path.Transport == domain.TransportSSH {
				ev.Policy = domain.PrivateTrustPolicy
				ev.CT = "out_of_scope"
				ev.Lifetime = "out_of_scope"
			} else {
				ev.Policy = domain.PublicValidityPolicy
			}
		}
		if r != nil && r.Status == "failed" {
			ev.RunID = r.ID
			ev.Reasons = append(ev.Reasons, r.ErrorMessage)
		} else if r != nil && (r.Status == "" || r.Status == "completed" || r.Status == "partial") {
			ev.RunID = r.ID
			evaluatePath(&ev, r, now, ttl)
		}
		if len(ev.Observations) == 0 {
			ev.Reasons = append(ev.Reasons, "No matching observation")
		}
		if ev.Trust == "failed" {
			out.Untrusted++
		}
		switch ev.Result {
		case "hybrid":
			out.Hybrid++
		case "pure":
			out.Pure++
		case "classical":
			out.Classical++
		case "mixed":
			out.Mixed++
		default:
			out.Unknown++
		}
		out.Paths = append(out.Paths, ev)
	}
	out.Observed = out.Required - out.Unknown
	return out
}

func evaluatePath(e *domain.PathEvidence, r *domain.ScanRun, now time.Time, ttl time.Duration) {
	unknown, untrusted, ctOK, private := false, false, true, r.Exposure == domain.ExposureInternal || e.Transport == domain.TransportSSH
	types := map[string]bool{}
	leaves := map[string]bool{}
	for _, p := range r.Probes {
		if (e.ClientVersion != "" && e.ClientVersion != p.ClientVersion) || (e.Region != "" && e.Region != p.Region) || (e.Route != "" && e.Route != p.Route) || (e.Port != 0 && p.Port != e.Port) {
			continue
		}
		if p.Transport != e.Transport || clientProfile(p.ProbeProfile) != clientProfile(e.Profile) || e.RemoteIP != "" && p.RemoteIP != e.RemoteIP {
			continue
		}
		e.Observations = append(e.Observations, p.ID)
		if e.ObservedAt.IsZero() || p.ProbedAt.Before(e.ObservedAt) {
			e.ObservedAt = p.ProbedAt
		}
		expiry := p.ProbedAt.Add(ttl)
		if e.ExpiresAt.IsZero() || expiry.Before(e.ExpiresAt) {
			e.ExpiresAt = expiry
		}
		if !p.Reachable || !now.Before(expiry) || p.ProbedAt.After(now) || p.ProbedAt.IsZero() {
			unknown = true
			reason := "Observation expired or not dated"
			if !p.Reachable {
				reason = nonEmpty(p.ErrorMessage, "No completed handshake")
			}
			e.Reasons = append(e.Reasons, p.RemoteIP+" "+reason)
			continue
		}
		if p.LeafCertSHA256 != "" && !leaves[p.LeafCertSHA256] {
			leaves[p.LeafCertSHA256] = true
			e.Fingerprints = append(e.Fingerprints, p.LeafCertSHA256)
		}
		if p.Transport == domain.TransportSSH {
			unknown = true
			e.Reasons = append(e.Reasons, "SSH advertisement only")
			continue
		}
		if !p.Trusted || p.ChainAnalysis.HasWeakKey || p.ChainAnalysis.HasWeakSignature || p.ChainAnalysis.HasExpiredCert {
			untrusted = true
			e.Reasons = append(e.Reasons, p.RemoteIP+" "+nonEmpty(p.VerifyError, "Chain verification or strength check failed"))
		}
		if (e.RequireMTLS || p.RequireMTLS) && !p.MTLSAuthenticated {
			unknown = true
			e.Reasons = append(e.Reasons, "Client identity unconfirmed")
		}
		if !slices.Contains(e.Groups, p.KeyExchangeGroup) {
			e.Groups = append(e.Groups, p.KeyExchangeGroup)
		}
		if p.KeyExchangeGroup == "" || strings.HasPrefix(p.KeyExchangeGroup, "CurveID(") || strings.HasPrefix(strings.ToLower(p.KeyExchangeGroup), "unknown") {
			unknown = true
			e.Reasons = append(e.Reasons, "Key exchange unknown")
		} else if p.KeyExchangeIsPQC && p.KeyExchangeIsHybrid {
			types["hybrid"] = true
		} else if p.KeyExchangeIsPQC {
			types["pure"] = true
		} else {
			types["classical"] = true
		}
		found := false
		for _, c := range r.Certificates {
			if c.CertSHA256 == "" || c.CertSHA256 != p.LeafCertSHA256 {
				continue
			}
			found = true
			profile := ""
			if p.MTLSDetails != nil {
				profile = p.MTLSDetails.ProfileUsed
			}
			chain := p.ChainSHA256Order
			if len(chain) > 0 && chain[0] == p.LeafCertSHA256 {
				chain = chain[1:]
			}
			binding := domain.Binding{
				Endpoint: fmt.Sprintf("%q", []string{string(p.Transport), p.RemoteIP, fmt.Sprint(p.Port), p.Region, p.Route, clientProfile(p.ProbeProfile), p.ClientVersion}),
				TLS:      p.TLSVersion, Cipher: p.CipherSuite, ALPN: p.NegotiatedALPN, TrustSource: p.TrustSource,
				MTLS:  fmt.Sprintf("%t/%t/%t/%t/%s", p.RequireMTLS, p.MTLSRequested, p.MTLSRequired, p.MTLSAuthenticated, profile),
				Group: p.KeyExchangeGroup, Leaf: c.CertSHA256, SPKI: c.SPKISHA256, Issuer: nonEmpty(c.IssuerDN, c.IssuerCN),
				Chain: strings.Join(chain, "/"), Root: p.ChainAnalysis.RootCAName, ServerSignature: p.ServerSigScheme,
				CertificateSignature: c.SigAlg, KeyAlgorithm: c.PubKeyAlg,
			}
			if !slices.Contains(e.Bindings, binding) {
				e.Bindings = append(e.Bindings, binding)
			}
			if p.ChainAnalysis.SoonestExpiry != nil && !now.Before(*p.ChainAnalysis.SoonestExpiry) {
				untrusted = true
				e.Reasons = append(e.Reasons, "Chain validity elapsed")
			}
			e.Signatures = append(e.Signatures, domain.SignatureEvidence{ProbeID: p.ID, At: p.ProbedAt, Source: nonEmpty(p.ServerSigSource, "unknown"), Method: domain.SignatureMethod(p.ServerSigSource), Server: p.ServerSigScheme, Issuer: c.SigAlg, Leaf: c.CertSHA256})
			if !c.NotAfter.IsZero() && (!now.Before(c.NotAfter) || now.Before(c.NotBefore)) {
				untrusted = true
				e.Reasons = append(e.Reasons, "Leaf is outside its validity period")
			}
			if !private {
				if ok, _, _ := EvaluateCTCompliance(p.SCTs, c.LifetimeDays); !ok {
					ctOK = false
				}
				status := PublicValidity(c.NotBefore, c.NotAfter, c.IsCA)
				if e.Lifetime == "unknown" || !strings.HasPrefix(status, "COMPLIANT_") {
					e.Lifetime = status
				}
			}
		}
		if !found {
			ctOK = false
			unknown = true
			e.Reasons = append(e.Reasons, "Missing leaf certificate")
		}
	}
	if private {
		e.CT = "out_of_scope"
		e.Lifetime = "out_of_scope"
	}
	if len(e.Observations) == 0 {
		return
	}
	if untrusted {
		e.Trust = "failed"
	} else if !unknown {
		e.Trust = "trusted"
	}
	slices.Sort(e.Groups)
	slices.Sort(e.Fingerprints)
	if unknown {
		return
	}
	if ctOK && !private {
		e.CT = "verified"
	}
	if len(types) > 1 {
		e.Result = "mixed"
	} else {
		for k := range types {
			e.Result = k
		}
	}
}
