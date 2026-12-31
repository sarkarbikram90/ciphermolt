package scanner

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

// AssessDualPlanePQC produces independent, evidence-backed Post-Quantum Cryptography assessments
// for (1) Confidentiality / Key Establishment (HNDL protection) and (2) Authentication / Identity.
func AssessDualPlanePQC(
	probes []domain.TransportProbe,
	certsBySHA map[string]domain.CertificateRecord,
	now time.Time,
) domain.DualPlanePQCAssessment {
	assessment := domain.DualPlanePQCAssessment{
		EvaluatedAt: now.UTC(),
	}

	var tcpProbes, quicProbes, reachable []domain.TransportProbe
	for _, p := range probes {
		if !p.Reachable {
			continue
		}
		reachable = append(reachable, p)
		switch p.Transport {
		case domain.TransportTCPTLS:
			tcpProbes = append(tcpProbes, p)
		case domain.TransportQUICHTTP3:
			quicProbes = append(quicProbes, p)
		}
	}

	if len(reachable) == 0 {
		assessment.OverallPosture = domain.OverallUnreachable
		assessment.OverallSummary = "Endpoint unreachable over both TCP TLS and QUIC/HTTP/3."
		assessment.Confidentiality = domain.ConfidentialityAssessment{
			Status:             domain.ConfPQCUnknown,
			SupportedPQCGroups: []string{},
			TransportParity:    "UNREACHABLE",
			Findings:           []string{"No successful TLS or QUIC handshake completed."},
			Recommendations:    []string{"Verify DNS resolution, firewall rules, and port availability (TCP/443 and UDP/443)."},
		}
		assessment.Authentication = domain.AuthenticationAssessment{
			Status:          domain.AuthPQCUnknown,
			Findings:        []string{"No certificate chain could be observed."},
			Recommendations: []string{"Restore reachability before assessing X.509 authentication posture."},
		}
		return assessment
	}

	conf := evaluateConfidentialityPlane(tcpProbes, quicProbes, reachable)
	auth := evaluateAuthenticationPlane(reachable, certsBySHA)

	assessment.Confidentiality = conf
	assessment.Authentication = auth

	// Synthesize overall posture without conflating confidentiality and authentication.
	confPQC := conf.Status == domain.ConfPQCHybridDeployed || conf.Status == domain.ConfPQCQuantumReadyPure
	authPQC := auth.Status == domain.AuthPQCHybridDeployed || auth.Status == domain.AuthPQCQuantumReadyPure

	switch {
	case !auth.ChainTrusted || auth.Status == domain.AuthPQCUntrustedOrWeak || conf.Status == domain.ConfPQCWeakOrDeprecated:
		assessment.OverallPosture = domain.OverallAtRisk
		assessment.OverallSummary = "Critical TLS or certificate trust issues require immediate remediation before PQC readiness."
	case confPQC && authPQC:
		assessment.OverallPosture = domain.OverallFullyQuantumReady
		assessment.OverallSummary = "Both key establishment (confidentiality) and identity/signature (authentication) use post-quantum cryptography."
	case confPQC && !authPQC:
		assessment.OverallPosture = domain.OverallPartiallyMigratedHNDL
		assessment.OverallSummary = fmt.Sprintf(
			"Partially migrated: hybrid PQC key exchange (%s) protects confidentiality against Harvest-Now-Decrypt-Later threats, while server handshake signature (%s) and X.509 certificate chain (%s-%d) remain classical.",
			bestNegotiatedGroup(conf),
			auth.ServerSignatureScheme,
			auth.LeafKeyAlgorithm,
			auth.LeafKeyBits,
		)
	default:
		assessment.OverallPosture = domain.OverallClassicalModern
		assessment.OverallSummary = "Classical cryptography only: TLS connection is modern and trusted, but no post-quantum key exchange or PQC authentication was negotiated."
	}

	return assessment
}

func evaluateConfidentialityPlane(
	tcpProbes, quicProbes, reachable []domain.TransportProbe,
) domain.ConfidentialityAssessment {
	c := domain.ConfidentialityAssessment{
		SupportedPQCGroups: []string{},
		Findings:           []string{},
		Recommendations:    []string{},
	}

	pqcGroupSet := make(map[string]struct{})
	tcpPQC := false
	tcpPurePQC := false
	quicPQC := false
	quicPurePQC := false
	anyTLS13 := false
	anyWeakTLS := false
	anyHRR := false
	bestAEADBits := 0
	bestCipher := ""

	for _, p := range tcpProbes {
		if c.TCPNegotiatedGroup == "" {
			c.TCPNegotiatedGroup = p.KeyExchangeGroup
		}
		if p.KeyExchangeIsPQC {
			tcpPQC = true
			if !p.KeyExchangeIsHybrid {
				tcpPurePQC = true
			}
			pqcGroupSet[p.KeyExchangeGroup] = struct{}{}
		}
	}
	for _, p := range quicProbes {
		c.QUICSupported = true
		if c.QUICNegotiatedGroup == "" {
			c.QUICNegotiatedGroup = p.KeyExchangeGroup
		}
		if p.KeyExchangeIsPQC {
			quicPQC = true
			if !p.KeyExchangeIsHybrid {
				quicPurePQC = true
			}
			pqcGroupSet[p.KeyExchangeGroup] = struct{}{}
		}
	}

	for _, p := range reachable {
		if p.TLSVersion == "TLS 1.3" {
			anyTLS13 = true
		}
		if p.TLSVersion == "TLS 1.0" || p.TLSVersion == "TLS 1.1" || strings.Contains(p.KeyExchangeGroup, "NONE") {
			anyWeakTLS = true
		}
		if p.HelloRetryRequest {
			anyHRR = true
		}
		if p.CipherAEADBits > bestAEADBits {
			bestAEADBits = p.CipherAEADBits
			bestCipher = p.CipherSuite
		}
		for _, g := range p.SupportedGroups {
			if g.Supported && g.IsPQC {
				pqcGroupSet[g.GroupName] = struct{}{}
			}
		}
	}

	for g := range pqcGroupSet {
		c.SupportedPQCGroups = append(c.SupportedPQCGroups, g)
	}
	sort.Strings(c.SupportedPQCGroups)

	c.TLS13Supported = anyTLS13
	c.SymmetricCipher = bestCipher
	c.SymmetricQuantumBits = bestAEADBits / 2 // Grover's algorithm effective security reduction
	c.HRRPenaltyDetected = anyHRR

	// Evaluate transport parity between TCP TLS and QUIC/HTTP/3.
	switch {
	case len(tcpProbes) > 0 && len(quicProbes) > 0:
		switch {
		case tcpPQC == quicPQC:
			c.TransportParity = "PARITY"
		case quicPQC && !tcpPQC:
			c.TransportParity = "QUIC_AHEAD"
			c.Findings = append(c.Findings, fmt.Sprintf(
				"Transport divergence: QUIC/HTTP/3 negotiated PQC (%s) while TCP TLS fell back to classical (%s). TCP-only scanners would miss this PQC deployment.",
				c.QUICNegotiatedGroup, c.TCPNegotiatedGroup,
			))
			c.Recommendations = append(c.Recommendations, "Enable X25519MLKEM768 on TCP TLS terminators to achieve full confidentiality parity with QUIC/HTTP/3.")
		case tcpPQC && !quicPQC:
			c.TransportParity = "TCP_AHEAD"
			c.Findings = append(c.Findings, fmt.Sprintf(
				"Transport divergence: TCP TLS negotiated PQC (%s) while QUIC/HTTP/3 negotiated classical (%s). Browsers preferring HTTP/3 will lose HNDL protection!",
				c.TCPNegotiatedGroup, c.QUICNegotiatedGroup,
			))
			c.Recommendations = append(c.Recommendations, "Upgrade QUIC/HTTP/3 edge termination to negotiate X25519MLKEM768 so modern HTTP/3 browsers receive HNDL protection.")
		}
	case len(quicProbes) > 0:
		c.TransportParity = "QUIC_ONLY"
	default:
		c.TransportParity = "TCP_ONLY"
	}

	anyPQC := tcpPQC || quicPQC
	anyPurePQC := tcpPurePQC || quicPurePQC

	switch {
	case anyWeakTLS && !anyTLS13:
		c.Status = domain.ConfPQCWeakOrDeprecated
		c.Score = 15
		c.HNDLProtected = false
		c.Findings = append(c.Findings, "Deprecated TLS version or non-PFS key exchange negotiated.")
		c.Recommendations = append(c.Recommendations, "Upgrade to TLS 1.3 immediately and enable hybrid X25519MLKEM768 key exchange.")
	case anyPurePQC:
		c.Status = domain.ConfPQCQuantumReadyPure
		c.Score = 95
		c.HNDLProtected = true
		c.Findings = append(c.Findings, "Pure post-quantum ML-KEM key establishment negotiated.")
	case anyPQC:
		c.Status = domain.ConfPQCHybridDeployed
		c.HNDLProtected = true
		score := 88
		if bestAEADBits >= 256 {
			score += 7
		}
		if c.TransportParity == "PARITY" && c.QUICSupported {
			score += 5
		} else if c.TransportParity == "QUIC_AHEAD" || c.TransportParity == "TCP_AHEAD" {
			score -= 8
		}
		if anyHRR {
			score -= 4
			c.Findings = append(c.Findings, "TLS 1.3 HelloRetryRequest (HRR) observed during PQC handshake, adding 1 RTT latency.")
			c.Recommendations = append(c.Recommendations, "Align server key share preference with X25519MLKEM768 to avoid HRR round-trip overhead.")
		}
		c.Score = clampScore(score)
		c.Findings = append(c.Findings, fmt.Sprintf("Hybrid PQC key exchange deployed (%s), mitigating Harvest-Now-Decrypt-Later interception.", strings.Join(c.SupportedPQCGroups, ", ")))
		if bestAEADBits == 128 {
			c.Findings = append(c.Findings, fmt.Sprintf("Symmetric cipher %s provides 128-bit classical / ~64-bit Grover quantum security.", bestCipher))
			c.Recommendations = append(c.Recommendations, "Consider preferring AES-256-GCM or ChaCha20-Poly1305 for 128-bit post-quantum symmetric security margin.")
		}
	case anyTLS13:
		c.Status = domain.ConfPQCClassicalOnly
		c.HNDLProtected = false
		score := 45
		if bestAEADBits >= 256 {
			score += 5
		}
		if c.QUICSupported {
			score += 5
		}
		c.Score = clampScore(score)
		c.Findings = append(c.Findings, fmt.Sprintf("TLS 1.3 is active with classical key exchange (%s); traffic remains vulnerable to Harvest-Now-Decrypt-Later decryption.", bestNegotiatedGroup(c)))
		c.Recommendations = append(c.Recommendations, "Enable RFC 10024 hybrid key exchange (X25519MLKEM768) on both TCP TLS and QUIC/HTTP/3 listeners.")
	default:
		c.Status = domain.ConfPQCClassicalOnly
		c.HNDLProtected = false
		c.Score = 30
		c.Findings = append(c.Findings, "Endpoint only negotiated TLS 1.2; hybrid ML-KEM key exchange requires TLS 1.3.")
		c.Recommendations = append(c.Recommendations, "Enable TLS 1.3 and configure hybrid X25519MLKEM768 key exchange.")
	}

	if !c.QUICSupported {
		c.Findings = append(c.Findings, "QUIC/HTTP/3 was not reachable on UDP; only TCP TLS posture was observed.")
	}

	return c
}

func evaluateAuthenticationPlane(
	reachable []domain.TransportProbe,
	certsBySHA map[string]domain.CertificateRecord,
) domain.AuthenticationAssessment {
	a := domain.AuthenticationAssessment{
		Findings:        []string{},
		Recommendations: []string{},
	}

	// Pick the primary probe (preferring a trusted probe, then QUIC or TCP default).
	primary := reachable[0]
	for _, p := range reachable {
		if p.Trusted && p.ProbeProfile == "default" {
			primary = p
			break
		}
	}

	leaf, hasLeaf := certsBySHA[primary.LeafCertSHA256]
	a.ChainTrusted = primary.Trusted
	a.ServerSignatureScheme = primary.ServerSigScheme

	if !hasLeaf {
		a.Status = domain.AuthPQCUnknown
		a.Score = 0
		a.Findings = append(a.Findings, "No leaf certificate available for authentication analysis.")
		return a
	}

	a.LeafKeyAlgorithm = leaf.PubKeyAlg
	a.LeafKeyBits = leaf.PubKeyBits
	a.LeafSignatureAlgorithm = leaf.SigAlg
	a.CertLifetimeDays = leaf.LifetimeDays
	a.CABLifetimeStatus = leaf.CABLifetimeStatus
	a.AgilityReadyFor2027 = leaf.LifetimeDays <= 100

	// Evaluate CT compliance from collected SCTs.
	ctCompliant, _, distinctOps := EvaluateCTCompliance(primary.SCTs, leaf.LifetimeDays)
	a.CTCompliant = ctCompliant
	a.CTDistinctOperators = distinctOps

	// Inspect entire chain for PQC vs classical authentication.
	anyChainPQC := leaf.PubKeyPQC || leaf.SigPQC || primary.ServerSigIsPQC
	allChainPQC := leaf.PubKeyPQC && leaf.SigPQC && primary.ServerSigIsPQC
	for _, link := range primary.ChainAnalysis.Links {
		if link.PubKeyPQC || link.SigPQC {
			anyChainPQC = true
		} else if link.Role != "root" {
			allChainPQC = false
		}
	}
	a.ChainFullyClassical = !anyChainPQC

	switch {
	case !primary.Trusted || primary.ChainAnalysis.HasExpiredCert || primary.ChainAnalysis.HasWeakKey || primary.ChainAnalysis.HasWeakSignature:
		a.Status = domain.AuthPQCUntrustedOrWeak
		score := 15
		if primary.Trusted {
			score = 30
		}
		a.Score = score
		a.QuantumResistantAuth = false
		if !primary.Trusted {
			a.Findings = append(a.Findings, fmt.Sprintf("Certificate chain failed trust verification: %s", primary.VerifyError))
			a.Recommendations = append(a.Recommendations, "Deploy a publicly trusted X.509 certificate chain with all required intermediate CAs.")
		}
		if primary.ChainAnalysis.HasWeakKey || primary.ChainAnalysis.HasWeakSignature {
			a.Findings = append(a.Findings, "Weak classical cryptographic key or signature detected in certificate chain.")
			a.Recommendations = append(a.Recommendations, "Replace weak keys/signatures with ECDSA P-256/P-384, Ed25519, or RSA >= 2048 with SHA-256+.")
		}
	case allChainPQC:
		a.Status = domain.AuthPQCQuantumReadyPure
		a.QuantumResistantAuth = true
		a.Score = 98
		a.Findings = append(a.Findings, fmt.Sprintf("Pure post-quantum authentication active (%s handshake & certificate chain).", leaf.PubKeyAlg))
	case anyChainPQC:
		a.Status = domain.AuthPQCHybridDeployed
		a.QuantumResistantAuth = true
		a.Score = 82
		a.Findings = append(a.Findings, "Hybrid/transitional post-quantum signature cryptography detected in authentication plane.")
		a.Recommendations = append(a.Recommendations, "Track CA root program adoption to complete transition to full ML-DSA certificate chains.")
	default:
		// Trusted classical chain — distinguish modern vs legacy classical hygiene & CLM agility.
		a.QuantumResistantAuth = false
		if leaf.PubKeyAlg == "RSA" && leaf.PubKeyBits == 2048 && leaf.LifetimeDays > 200 {
			a.Status = domain.AuthPQCClassicalLegacy
			a.Score = 40
		} else {
			a.Status = domain.AuthPQCClassicalModern
			score := 50
			if leaf.PubKeyAlg == "ECDSA" || leaf.PubKeyAlg == "Ed25519" {
				score += 5
			}
			if a.CTCompliant {
				score += 5
			} else {
				score -= 8
			}
			if leaf.LifetimeDays <= 100 {
				score += 5
			} else if leaf.LifetimeDays <= 200 {
				score += 2
			} else if leaf.LifetimeDays > 200 {
				score -= 5
			}
			if primary.ChainAnalysis.RootSentOnWire {
				score -= 3
			}
			a.Score = clampScore(score)
		}

		a.Findings = append(a.Findings, fmt.Sprintf(
			"Authentication plane remains classical: %s-%d leaf key, %s certificate signature, and %s TLS handshake signature.",
			leaf.PubKeyAlg, leaf.PubKeyBits, leaf.SigAlg, primary.ServerSigScheme,
		))
		a.Recommendations = append(a.Recommendations, "Maintain automated CLM/ACME crypto-agility to adopt ML-DSA / composite PQC X.509 certificates once browser root programs standardize them.")
	}

	if !a.CTCompliant {
		a.Findings = append(a.Findings, fmt.Sprintf("Certificate Transparency policy not satisfied (%d distinct operators found).", distinctOps))
		a.Recommendations = append(a.Recommendations, "Ensure certificates embed SCTs from at least 2 distinct CT log operators (3 SCTs for lifetimes > 180 days).")
	} else {
		a.Findings = append(a.Findings, fmt.Sprintf("Certificate Transparency compliant (%d SCTs across %d distinct log operators).", len(primary.SCTs), distinctOps))
	}

	if leaf.LifetimeDays > 200 {
		a.Findings = append(a.Findings, fmt.Sprintf("Certificate lifetime (%d days) exceeds the CA/B Forum 200-day limit (effective March 15, 2026).", leaf.LifetimeDays))
		a.Recommendations = append(a.Recommendations, "Automate certificate issuance to target <= 100-day (March 2027) and <= 47-day (March 2029) lifetimes.")
	} else if leaf.LifetimeDays > 100 {
		a.Findings = append(a.Findings, fmt.Sprintf("Certificate lifetime (%d days) complies with 2026 (200-day) limit, but will require shorter automation before March 15, 2027 (100-day limit).", leaf.LifetimeDays))
	} else {
		a.Findings = append(a.Findings, fmt.Sprintf("Short-lived certificate (%d days) demonstrates strong CLM automation agility.", leaf.LifetimeDays))
	}

	return a
}

func bestNegotiatedGroup(c domain.ConfidentialityAssessment) string {
	if c.QUICNegotiatedGroup != "" && strings.Contains(c.QUICNegotiatedGroup, "MLKEM") {
		return c.QUICNegotiatedGroup
	}
	if c.TCPNegotiatedGroup != "" && strings.Contains(c.TCPNegotiatedGroup, "MLKEM") {
		return c.TCPNegotiatedGroup
	}
	if c.QUICNegotiatedGroup != "" {
		return c.QUICNegotiatedGroup
	}
	return c.TCPNegotiatedGroup
}

func clampScore(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}
