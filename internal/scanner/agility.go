package scanner

import (
	"fmt"
	"strings"

	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

// AssessCryptoAgility computes a 0-100 Crypto-Agility Score & Grade (A+ through F)
// measuring how rapidly and safely an enterprise endpoint can rotate keys, CAs,
// and cryptographic algorithms (including migrating to PQC) without production outages.
func AssessCryptoAgility(
	target domain.Target,
	run *domain.ScanRun,
	certsBySHA map[string]domain.CertificateRecord,
) domain.CryptoAgilityAssessment {
	out := domain.CryptoAgilityAssessment{
		Dimensions:      make([]domain.AgilityDimension, 0, 5),
		Blockers:        []string{},
		Recommendations: []string{},
	}

	var reachable []domain.TransportProbe
	for _, p := range run.Probes {
		if p.Reachable {
			reachable = append(reachable, p)
		}
	}
	if len(reachable) == 0 {
		out.Score = 0
		out.Grade = "F"
		out.Summary = "Endpoint unreachable; crypto-agility cannot be verified."
		out.Blockers = append(out.Blockers, "Endpoint did not complete a cryptographic handshake")
		return out
	}

	primary := reachable[0]
	for _, p := range reachable {
		if p.Trusted {
			primary = p
			break
		}
	}
	leaf, hasLeaf := certsBySHA[primary.LeafCertSHA256]

	// -------------------------------------------------------------------------
	// Dimension 1: Lifecycle & Short-Lived Automation (25 pts)
	// -------------------------------------------------------------------------
	d1 := domain.AgilityDimension{Name: "Lifecycle & Automation", Max: 25}
	if target.Protocol == domain.ProtocolSSH {
		// SSH uses host keys rather than X.509 expiry; score based on modern Ed25519 + zero weak host keys.
		d1.Score = 20
		d1.Status = "strong"
		d1.Summary = "SSH host key identity (consider short-lived SSH CA user/host certificates for elite agility)"
		if primary.SSHDetails != nil && len(primary.SSHDetails.WeakAlgsOffered) > 0 {
			d1.Score = 10
			d1.Status = "weak"
			d1.Summary = fmt.Sprintf("SSH server advertises %d legacy/weak algorithms", len(primary.SSHDetails.WeakAlgsOffered))
		}
	} else if hasLeaf {
		switch {
		case leaf.LifetimeDays <= 7:
			d1.Score = 25
			d1.Status = "strong"
			d1.Summary = fmt.Sprintf("Ephemeral %d-day cert indicates elite automated PKI/mesh rotation (Vault/SPIFFE/cert-manager)", leaf.LifetimeDays)
		case leaf.LifetimeDays <= 47:
			d1.Score = 23
			d1.Status = "strong"
			d1.Summary = fmt.Sprintf("Short-lived %d-day cert already meets 2029 (47-day) automation target", leaf.LifetimeDays)
		case leaf.LifetimeDays <= 100:
			d1.Score = 20
			d1.Status = "strong"
			d1.Summary = fmt.Sprintf("Automated %d-day cert ready for March 2027 (100-day) limit", leaf.LifetimeDays)
		case leaf.LifetimeDays <= 200:
			d1.Score = 15
			d1.Status = "moderate"
			d1.Summary = fmt.Sprintf("%d-day cert meets 2026 limit; shorten automation before March 2027", leaf.LifetimeDays)
			out.Recommendations = append(out.Recommendations, "Shorten automated certificate renewal cadence to <= 90 days (ideally <= 30 days for internal PKI).")
		case leaf.LifetimeDays <= 398:
			d1.Score = 8
			d1.Status = "weak"
			d1.Summary = fmt.Sprintf("Legacy %d-day certificate lifetime slows algorithm/CA migration", leaf.LifetimeDays)
			out.Blockers = append(out.Blockers, fmt.Sprintf("Certificate lifetime (%d days) exceeds 200 days", leaf.LifetimeDays))
		default:
			d1.Score = 2
			d1.Status = "weak"
			d1.Summary = fmt.Sprintf("Multi-year (%d-day) static internal certificate — high manual outage risk on CA rotation", leaf.LifetimeDays)
			out.Blockers = append(out.Blockers, fmt.Sprintf("Long-lived static certificate (%d days) indicates manual lifecycle management", leaf.LifetimeDays))
			out.Recommendations = append(out.Recommendations, "Replace multi-year static internal certificates with automated short-lived issuance (Vault PKI, cert-manager, or ACME).")
		}
	} else {
		d1.Score = 0
		d1.Status = "weak"
		d1.Summary = "No X.509 certificate negotiated (STARTTLS disabled or plaintext)"
		out.Blockers = append(out.Blockers, "STARTTLS unavailable — traffic is unencrypted")
	}
	out.Dimensions = append(out.Dimensions, d1)

	// -------------------------------------------------------------------------
	// Dimension 2: Key Hygiene & Rotation Discipline (20 pts)
	// -------------------------------------------------------------------------
	d2 := domain.AgilityDimension{Name: "Key Hygiene & Rotation", Max: 20}
	keyReused := false
	keyRotated := false
	for _, ev := range run.DriftEvents {
		if ev.EventType == domain.DriftRenewalKeyReused {
			keyReused = true
		}
		if ev.EventType == domain.DriftRenewalKeyRotated {
			keyRotated = true
		}
	}
	if target.Protocol == domain.ProtocolSSH {
		d2.Score = 16
		d2.Status = "strong"
		d2.Summary = fmt.Sprintf("Primary SSH host key algorithm: %s", primary.ServerSigScheme)
		if strings.Contains(strings.ToLower(primary.ServerSigScheme), "ssh-rsa") || strings.Contains(strings.ToLower(primary.ServerSigScheme), "ssh-dss") {
			d2.Score = 6
			d2.Status = "weak"
			out.Blockers = append(out.Blockers, "Weak legacy SSH host key algorithm advertised")
		}
	} else if hasLeaf {
		score := 15
		if leaf.PubKeyPQC {
			score = 20
		} else if leaf.PubKeyAlg == "ECDSA" || leaf.PubKeyAlg == "Ed25519" {
			score = 18
		}
		if keyRotated {
			score = min(20, score+2)
		}
		if keyReused {
			score = max(4, score-8)
			out.Blockers = append(out.Blockers, "Private key reused across certificate renewal (SPKI fingerprint unchanged)")
			out.Recommendations = append(out.Recommendations, "Configure ACME/Vault/CLM agents to generate fresh keypairs on every renewal.")
		}
		if primary.ChainAnalysis.HasWeakKey || primary.ChainAnalysis.HasWeakSignature {
			score = 2
			out.Blockers = append(out.Blockers, "Weak key size or deprecated signature algorithm in certificate chain")
		}
		d2.Score = score
		d2.Status = dimStatus(score, 20)
		d2.Summary = fmt.Sprintf("%s-%d leaf key / %s cert signature", leaf.PubKeyAlg, leaf.PubKeyBits, leaf.SigAlg)
	}
	out.Dimensions = append(out.Dimensions, d2)

	// -------------------------------------------------------------------------
	// Dimension 3: Protocol & Negotiation Agility (25 pts)
	// -------------------------------------------------------------------------
	d3 := domain.AgilityDimension{Name: "Protocol & KEX Agility", Max: 25}
	pqc := run.PQCAssessment.Confidentiality
	score3 := 0
	if target.Protocol == domain.ProtocolSSH {
		if pqc.HNDLProtected {
			score3 = 25
			d3.Summary = fmt.Sprintf("Hybrid PQC SSH KEX ready (%s)", primary.KeyExchangeGroup)
		} else {
			score3 = 14
			d3.Summary = fmt.Sprintf("Classical SSH-2.0 KEX (%s); upgrade to OpenSSH 9.9+ for mlkem768x25519-sha256", primary.KeyExchangeGroup)
			out.Recommendations = append(out.Recommendations, "Upgrade SSH daemon to OpenSSH 9.9+ to enable mlkem768x25519-sha256 hybrid post-quantum KEX.")
		}
	} else {
		if pqc.TLS13Supported {
			score3 += 10
		} else {
			out.Blockers = append(out.Blockers, "TLS 1.3 not negotiated — blocks RFC 10024 hybrid PQC migration")
		}
		if pqc.HNDLProtected {
			score3 += 10
		} else {
			out.Recommendations = append(out.Recommendations, "Enable X25519MLKEM768 hybrid key exchange on internal/edge TLS terminators.")
		}
		if len(pqc.SupportedPQCGroups) >= 2 {
			score3 += 3
		}
		if !pqc.HRRPenaltyDetected && pqc.TLS13Supported {
			score3 += 2
		}
		if run.TransportDivergence {
			score3 = max(0, score3-6)
			out.Blockers = append(out.Blockers, "TCP TLS and QUIC/HTTP/3 negotiate inconsistent cryptographic profiles")
		}
		d3.Summary = fmt.Sprintf("TLS 1.3=%t, Hybrid PQC=%t, Parity=%s", pqc.TLS13Supported, pqc.HNDLProtected, pqc.TransportParity)
	}
	d3.Score = min(25, score3)
	d3.Status = dimStatus(d3.Score, 25)
	out.Dimensions = append(out.Dimensions, d3)

	// -------------------------------------------------------------------------
	// Dimension 4: Chain & Trust Cleanliness (15 pts)
	// -------------------------------------------------------------------------
	d4 := domain.AgilityDimension{Name: "Trust & Chain Hygiene", Max: 15}
	if target.Protocol == domain.ProtocolSSH {
		d4.Score = 12
		d4.Status = "strong"
		d4.Summary = "SSH KEXINIT host key algorithms verified cleanly"
	} else {
		score4 := 0
		if primary.Trusted {
			score4 += 10
		} else {
			out.Blockers = append(out.Blockers, fmt.Sprintf("Untrusted certificate chain (%s) — attach an Enterprise CA bundle for private PKI", primary.VerifyError))
			if target.Exposure == domain.ExposureInternal {
				out.Recommendations = append(out.Recommendations, "Upload your internal Root/Intermediate CA bundle under Enterprise PKI and bind it to this target.")
			}
		}
		if !primary.ChainAnalysis.IncompleteChain && !primary.ChainAnalysis.RootSentOnWire {
			score4 += 3
		}
		if !run.MultiIssuerDetected {
			score4 += 2
		}
		d4.Score = score4
		d4.Status = dimStatus(score4, 15)
		d4.Summary = fmt.Sprintf("Trusted=%t (%s), Depth=%d", primary.Trusted, nonEmpty(primary.TrustSource, "untrusted"), primary.ChainAnalysis.PresentedDepth)
	}
	out.Dimensions = append(out.Dimensions, d4)

	// -------------------------------------------------------------------------
	// Dimension 5: Governance & Blast-Radius Readiness (15 pts)
	// -------------------------------------------------------------------------
	d5 := domain.AgilityDimension{Name: "Governance & Ownership", Max: 15}
	score5 := 0
	if strings.TrimSpace(target.OwnerTeam) != "" {
		score5 += 6
	} else {
		out.Recommendations = append(out.Recommendations, "Assign an owner_team so CA rotation blast-radius reports map cleanly to on-call teams.")
	}
	if len(target.ExpectedIssuers) > 0 {
		score5 += 5
	} else {
		out.Recommendations = append(out.Recommendations, "Define expected_issuers to detect unauthorized CA switches or shadow issuance.")
	}
	if target.Exposure == domain.ExposureInternal {
		score5 += 4 // Private PKI intentionally avoids public CT leakage
	} else if run.CTCompliant {
		score5 += 4
	}
	d5.Score = score5
	d5.Status = dimStatus(score5, 15)
	d5.Summary = fmt.Sprintf("Owner=%s, Exposure=%s, CA Allowlist=%d", nonEmpty(target.OwnerTeam, "unassigned"), nonEmpty(string(target.Exposure), "public"), len(target.ExpectedIssuers))
	out.Dimensions = append(out.Dimensions, d5)

	total := d1.Score + d2.Score + d3.Score + d4.Score + d5.Score
	out.Score = clampScore(total)
	out.Grade = agilityGrade(out.Score)
	out.Summary = fmt.Sprintf("Crypto-Agility Grade %s (%d/100) across lifecycle automation, key rotation, protocol agility, trust hygiene, and ownership governance.", out.Grade, out.Score)
	return out
}

func dimStatus(score, maxVal int) string {
	pct := float64(score) / float64(maxVal)
	switch {
	case pct >= 0.78:
		return "strong"
	case pct >= 0.50:
		return "moderate"
	default:
		return "weak"
	}
}

func agilityGrade(score int) string {
	switch {
	case score >= 92:
		return "A+"
	case score >= 82:
		return "A"
	case score >= 70:
		return "B"
	case score >= 55:
		return "C"
	case score >= 40:
		return "D"
	default:
		return "F"
	}
}
