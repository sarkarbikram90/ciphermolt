package scanner

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

// AssessDualPlanePQC evaluates public targets using standard public-PKI + CT criteria.
func AssessDualPlanePQC(
	probes []domain.TransportProbe,
	certsBySHA map[string]domain.CertificateRecord,
	now time.Time,
) domain.DualPlanePQCAssessment {
	return AssessDualPlanePQCWithPolicy(probes, certsBySHA, domain.ExposurePublic, domain.ProtocolTLS, now)
}

// AssessDualPlanePQCWithPolicy produces independent Post-Quantum assessments for:
//   - Plane A: Confidentiality / Key Establishment (HNDL protection) across TCP TLS, QUIC/HTTP/3, STARTTLS, and SSH
//   - Plane B: Authentication / Identity, adapting cleanly for Private Enterprise PKI (no public CT penalty)
func AssessDualPlanePQCWithPolicy(
	probes []domain.TransportProbe,
	certsBySHA map[string]domain.CertificateRecord,
	exposure domain.Exposure,
	protocol domain.Protocol,
	now time.Time,
) domain.DualPlanePQCAssessment {
	assessment := domain.DualPlanePQCAssessment{
		EvaluatedAt: now.UTC(), Coverage: scanCoverage(probes, certsBySHA, exposure, now), PolicyVersion: domain.PublicValidityPolicy, CTStatus: "unverified",
	}

	if exposure == domain.ExposureInternal || protocol == domain.ProtocolSSH {
		assessment.CTStatus = "out_of_scope"
		if exposure == domain.ExposureInternal {
			assessment.PolicyVersion = domain.PrivateTrustPolicy
		}
	}
	var tcpProbes, quicProbes, reachable []domain.TransportProbe
	mtlsRequiredBlocked := false
	for _, p := range probes {
		if p.MTLSRequired && !p.Reachable {
			mtlsRequiredBlocked = true
		}
		if !p.Reachable {
			continue
		}
		reachable = append(reachable, p)
		switch p.Transport {
		case domain.TransportQUICHTTP3:
			quicProbes = append(quicProbes, p)
		default:
			tcpProbes = append(tcpProbes, p)
		}
	}

	if len(reachable) == 0 {
		assessment.OverallPosture = domain.OverallUnreachable
		if mtlsRequiredBlocked {
			assessment.OverallSummary = "Endpoint mandates mTLS client certificate authentication. Attach an mTLS profile to complete full cryptographic inspection."
		} else {
			assessment.OverallSummary = "Endpoint unreachable over configured transports."
		}
		assessment.Confidentiality = domain.ConfidentialityAssessment{
			Status:             domain.ConfPQCUnknown,
			SupportedPQCGroups: []string{},
			TransportParity:    "UNREACHABLE",
			Findings:           []string{assessment.OverallSummary},
			Recommendations:    []string{"Verify network routing, firewall rules, and mTLS profile if client certificates are required."},
		}
		assessment.Authentication = domain.AuthenticationAssessment{
			Status:          domain.AuthPQCUnknown,
			PrivatePKI:      exposure == domain.ExposureInternal,
			CTNotApplicable: exposure == domain.ExposureInternal,
			MTLSDetected:    mtlsRequiredBlocked,
			Findings:        []string{"No completed handshake available for authentication assessment."},
			Recommendations: []string{"Attach an mTLS client profile or restore reachability before reassessing."},
		}
		return assessment
	}

	// Detect plaintext STARTTLS refusal immediately as AT_RISK.
	if protocol != domain.ProtocolTLS && protocol != domain.ProtocolSSH && protocol != "" {
		anyTLSUpgraded := false
		for _, p := range reachable {
			if p.STARTTLSSupported && p.TLSVersion != "" {
				anyTLSUpgraded = true
				break
			}
		}
		if !anyTLSUpgraded {
			assessment.OverallPosture = domain.OverallAtRisk
			assessment.OverallSummary = fmt.Sprintf("CRITICAL: %s service declined STARTTLS upgrade — internal traffic is transmitted in plaintext!", strings.ToUpper(string(protocol)))
			assessment.Confidentiality = domain.ConfidentialityAssessment{
				Status:             domain.ConfPQCWeakOrDeprecated,
				Score:              0,
				HNDLProtected:      false,
				SupportedPQCGroups: []string{},
				TransportParity:    "PLAINTEXT",
				Findings:           []string{assessment.OverallSummary},
				Recommendations:    []string{fmt.Sprintf("Enable mandatory TLS 1.3 / STARTTLS on %s with hybrid PQC key exchange.", protocol)},
			}
			assessment.Authentication = domain.AuthenticationAssessment{
				Status:          domain.AuthPQCUntrustedOrWeak,
				Score:           0,
				PrivatePKI:      exposure == domain.ExposureInternal,
				CTNotApplicable: exposure == domain.ExposureInternal,
				Findings:        []string{"No server certificate presented because STARTTLS was refused."},
				Recommendations: []string{"Provision an internal CA certificate and enforce TLS on all internal database/directory/mail connections."},
			}
			return assessment
		}
	}

	conf := evaluateConfidentialityPlane(tcpProbes, quicProbes, reachable, protocol)
	// Assess every identity. The detail record is representative; the
	// decision and failures include every path, independent of probe order.
	auth := evaluateAuthenticationPlane(reachable[:1], certsBySHA, exposure, protocol)
	allCT := assessment.CTStatus != "out_of_scope"
	for _, probe := range reachable {
		single := evaluateAuthenticationPlane([]domain.TransportProbe{probe}, certsBySHA, exposure, protocol)
		auth.Score = min(auth.Score, single.Score)
		if !single.CTCompliant {
			allCT = false
		}
		if !single.QuantumResistantAuth {
			auth.QuantumResistantAuth = false
		}
		if single.MTLSDetected {
			auth.MTLSDetected = true
		}
		if !single.ChainTrusted || single.Status == domain.AuthPQCUntrustedOrWeak {
			auth.ChainTrusted = false
			auth.QuantumResistantAuth = false
			auth.Status = domain.AuthPQCUntrustedOrWeak
			auth.Score = 0
			auth.Findings = append(auth.Findings, fmt.Sprintf("Trust failed on %s %s %s (leaf %s): %s", probe.Transport, probe.RemoteIP, probe.ProbeProfile, probe.LeafCertSHA256, nonEmpty(probe.VerifyError, "chain or identity check failed")))
		}
	}
	cov := assessment.Coverage
	if allCT && cov.Unknown == 0 {
		assessment.CTStatus = "verified"
	}
	auth.CTCompliant = assessment.CTStatus == "verified"
	if cov.Unknown > 0 || cov.Untrusted > 0 {
		auth.QuantumResistantAuth = false
	}
	if cov.Untrusted > 0 {
		auth.ChainTrusted = false
		auth.Status = domain.AuthPQCUntrustedOrWeak
		auth.Score = 0
	}
	if !auth.QuantumResistantAuth && (auth.Status == domain.AuthPQCHybridDeployed || auth.Status == domain.AuthPQCQuantumReadyPure) {
		auth.Status = domain.AuthPQCUnknown
	}
	conf.HNDLProtected = conf.HNDLProtected && cov.CompletePQC()
	if !conf.HNDLProtected && (cov.Unknown+cov.Mixed+cov.Pure+cov.Hybrid > 0) && conf.Status != domain.ConfPQCWeakOrDeprecated {
		conf.Status = "PARTIAL_OR_UNKNOWN"
		conf.Score = min(45, conf.Score)
	}

	assessment.Confidentiality = conf
	assessment.Authentication = auth

	confPQC := conf.Status == domain.ConfPQCHybridDeployed || conf.Status == domain.ConfPQCQuantumReadyPure
	authPQC := auth.Status == domain.AuthPQCHybridDeployed || auth.Status == domain.AuthPQCQuantumReadyPure

	switch {
	case !auth.ChainTrusted || auth.Status == domain.AuthPQCUntrustedOrWeak || conf.Status == domain.ConfPQCWeakOrDeprecated:
		assessment.OverallPosture = domain.OverallAtRisk
		assessment.OverallSummary = "Critical TLS/SSH trust or weak cryptography issues require remediation before PQC readiness."
	case conf.Status == "PARTIAL_OR_UNKNOWN":
		assessment.OverallPosture = "INCOMPLETE_COVERAGE"
		assessment.OverallSummary = fmt.Sprintf("Hybrid on %d/%d scan paths. Classical %d, pure %d, mixed %d, unknown %d.", cov.Hybrid, cov.Required, cov.Classical, cov.Pure, cov.Mixed, cov.Unknown)
	case confPQC && authPQC:
		assessment.OverallPosture = domain.OverallFullyQuantumReady
		assessment.OverallSummary = "Both key establishment (confidentiality) and identity/signature (authentication) use post-quantum cryptography."
	case confPQC && !authPQC:
		assessment.OverallPosture = domain.OverallPartiallyMigratedHNDL
		if protocol == domain.ProtocolSSH {
			assessment.OverallSummary = fmt.Sprintf("Partially migrated SSH: hybrid PQC KEX (%s) protects sessions against HNDL, while host key authentication (%s) remains classical.", bestNegotiatedGroup(conf), auth.ServerSignatureScheme)
		} else {
			assessment.OverallSummary = fmt.Sprintf(
				"Partially migrated: hybrid PQC key exchange (%s) protects confidentiality against Harvest-Now-Decrypt-Later threats, while server handshake signature (%s) and X.509 certificate chain (%s-%d) remain classical.",
				bestNegotiatedGroup(conf),
				auth.ServerSignatureScheme,
				auth.LeafKeyAlgorithm,
				auth.LeafKeyBits,
			)
		}
	default:
		assessment.OverallPosture = domain.OverallClassicalModern
		assessment.OverallSummary = "Classical cryptography only: transport is modern and trusted, but no post-quantum key exchange or PQC authentication was negotiated."
	}

	return assessment
}

func evaluateConfidentialityPlane(
	tcpProbes, quicProbes, reachable []domain.TransportProbe,
	protocol domain.Protocol,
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
		if p.TLSVersion == "TLS 1.3" || p.TLSVersion == "SSH-2.0" {
			anyTLS13 = true
		}
		if p.TLSVersion == "TLS 1.0" || p.TLSVersion == "TLS 1.1" || strings.Contains(p.KeyExchangeGroup, "NONE") {
			anyWeakTLS = true
		}
		if p.SSHDetails != nil && len(p.SSHDetails.WeakAlgsOffered) > 0 && !p.KeyExchangeIsPQC {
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
	c.SymmetricQuantumBits = bestAEADBits / 2
	c.HRRPenaltyDetected = anyHRR

	switch {
	case protocol == domain.ProtocolSSH:
		c.TransportParity = "SSH_TCP"
	case protocol != domain.ProtocolTLS && protocol != "":
		c.TransportParity = "STARTTLS_" + strings.ToUpper(string(protocol))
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
	case anyWeakTLS:
		c.Status = domain.ConfPQCWeakOrDeprecated
		c.Score = 15
		c.HNDLProtected = false
		c.Findings = append(c.Findings, "Deprecated TLS version or non-PFS key exchange negotiated.")
		c.Recommendations = append(c.Recommendations, "Upgrade to TLS 1.3 immediately and enable hybrid X25519MLKEM768 key exchange.")
	case anyPurePQC && allPure(reachable):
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
		if (c.TransportParity == "PARITY" && c.QUICSupported) || protocol != domain.ProtocolTLS {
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
		c.Findings = append(c.Findings, fmt.Sprintf("Hybrid negotiation observed on one or more paths (%s).", strings.Join(c.SupportedPQCGroups, ", ")))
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
		c.Findings = append(c.Findings, fmt.Sprintf("Modern transport active with classical key exchange (%s); traffic remains vulnerable to HNDL decryption.", bestNegotiatedGroup(c)))
		if protocol == domain.ProtocolSSH {
			c.Recommendations = append(c.Recommendations, "Upgrade SSH to OpenSSH 9.9+ and enable mlkem768x25519-sha256.")
		} else {
			c.Recommendations = append(c.Recommendations, "Enable RFC 10024 hybrid key exchange (X25519MLKEM768) on internal/edge TLS listeners.")
		}
	default:
		c.Status = domain.ConfPQCClassicalOnly
		c.HNDLProtected = false
		c.Score = 30
		c.Findings = append(c.Findings, "Endpoint only negotiated TLS 1.2; hybrid ML-KEM key exchange requires TLS 1.3.")
		c.Recommendations = append(c.Recommendations, "Enable TLS 1.3 and configure hybrid X25519MLKEM768 key exchange.")
	}

	if protocol == domain.ProtocolTLS && !c.QUICSupported {
		c.Findings = append(c.Findings, "QUIC/HTTP/3 was not reachable on UDP; only TCP TLS posture was observed.")
	}

	return c
}

func evaluateAuthenticationPlane(
	reachable []domain.TransportProbe,
	certsBySHA map[string]domain.CertificateRecord,
	exposure domain.Exposure,
	protocol domain.Protocol,
) domain.AuthenticationAssessment {
	isInternal := exposure == domain.ExposureInternal
	a := domain.AuthenticationAssessment{
		PrivatePKI:      isInternal,
		CTNotApplicable: isInternal || protocol == domain.ProtocolSSH,
		Findings:        []string{},
		Recommendations: []string{},
	}

	primary := reachable[0]
	for _, p := range reachable {
		if p.Trusted && p.ProbeProfile == "default" {
			primary = p
			break
		}
	}
	for _, p := range reachable {
		if p.MTLSRequested || p.MTLSRequired {
			a.MTLSDetected = true
		}
	}

	// SSH authentication evaluation path.
	if protocol == domain.ProtocolSSH {
		a.ChainTrusted = true
		a.TrustSource = "ssh_host_kexinit"
		a.ServerSignatureScheme = primary.ServerSigScheme
		a.ServerSignatureSource = primary.ServerSigSource
		a.ChainFullyClassical = true
		a.CABLifetimeStatus = "SSH_HOST_KEY"
		if primary.SSHDetails != nil && len(primary.SSHDetails.WeakAlgsOffered) > 0 {
			a.Status = domain.AuthPQCClassicalLegacy
			a.Score = 35
			a.Findings = append(a.Findings, fmt.Sprintf("SSH server advertises deprecated algorithms: %s", strings.Join(primary.SSHDetails.WeakAlgsOffered, ", ")))
			a.Recommendations = append(a.Recommendations, "Disable legacy ssh-rsa/SHA-1/CBC algorithms in sshd_config and restrict to ssh-ed25519 / SSH CA certs.")
		} else {
			a.Status = domain.AuthPQCClassicalModern
			a.Score = 58
			a.Findings = append(a.Findings, fmt.Sprintf("SSH host authentication uses classical modern algorithms (%s).", primary.ServerSigScheme))
			a.Recommendations = append(a.Recommendations, "Adopt short-lived SSH CA host certificates to simplify future post-quantum SSH host-key migration.")
		}
		return a
	}

	leaf, hasLeaf := certsBySHA[primary.LeafCertSHA256]
	a.ChainTrusted = primary.Trusted
	a.TrustSource = primary.TrustSource
	a.ServerSignatureScheme = primary.ServerSigScheme
	a.ServerSignatureSource = primary.ServerSigSource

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
	a.AgilityReadyFor2027 = !isInternal && leaf.LifetimeDays > 0 && leaf.LifetimeDays <= 100

	// Evaluate CT compliance ONLY for public PKI targets; Private PKI intentionally omits public CT!
	if isInternal {
		a.CTCompliant = false
		a.CABLifetimeStatus = "out_of_scope"
		a.CTNotApplicable = true
	} else {
		ctCompliant, _, distinctOps := EvaluateCTCompliance(primary.SCTs, leaf.LifetimeDays)
		a.CTCompliant = ctCompliant
		a.CTDistinctOperators = distinctOps
	}

	anyChainPQC := leaf.PubKeyPQC || leaf.SigPQC || primary.ServerSigIsPQC
	allChainPQC := leaf.PubKeyPQC && leaf.SigPQC && primary.ServerSigIsPQC && strings.HasPrefix(primary.ServerSigSource, "observed")
	for _, link := range primary.ChainAnalysis.Links {
		if link.PubKeyPQC || link.SigPQC {
			anyChainPQC = true
		}
		if link.Role != "root" && (!link.PubKeyPQC || !link.SigPQC) {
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
			if isInternal {
				a.Recommendations = append(a.Recommendations, "Upload your Enterprise Private Root/Intermediate CA bundle and bind it to this internal target.")
			} else {
				a.Recommendations = append(a.Recommendations, "Deploy a publicly trusted X.509 certificate chain with all required intermediate CAs.")
			}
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
		a.Status = domain.AuthPQCUnknown
		a.QuantumResistantAuth = false
		a.Score = 50
		a.Findings = append(a.Findings, "Hybrid/transitional post-quantum signature cryptography detected in authentication plane.")
	default:
		a.QuantumResistantAuth = false
		if !isInternal && strings.HasPrefix(a.CABLifetimeStatus, "EXCEEDS") {
			a.Status = domain.AuthPQCClassicalLegacy
			a.Score = 38
		} else {
			a.Status = domain.AuthPQCClassicalModern
			score := 50
			if leaf.PubKeyAlg == "ECDSA" || leaf.PubKeyAlg == "Ed25519" {
				score += 5
			}
			if isInternal {
				score += 5 // Private PKI trusted via Enterprise CA bundle (no public CT requirement)
			} else if a.CTCompliant {
				score += 5
			} else {
				score -= 8
			}
			if leaf.LifetimeDays <= 47 {
				score += 8
			} else if leaf.LifetimeDays <= 100 {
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
			"Authentication plane remains classical: %s-%d leaf key, %s certificate signature, and %s TLS handshake signature (trust: %s).",
			leaf.PubKeyAlg, leaf.PubKeyBits, leaf.SigAlg, primary.ServerSigScheme, primary.TrustSource,
		))
		if isInternal {
			a.Recommendations = append(a.Recommendations, "Private PKI allows earlier ML-DSA / composite X.509 migration than public browser CAs — validate internal CA agility with short-lived automation.")
		} else {
			a.Recommendations = append(a.Recommendations, "Maintain automated CLM/ACME crypto-agility to adopt ML-DSA / composite PQC X.509 certificates once browser root programs standardize them.")
		}
	}

	if a.MTLSDetected {
		a.Findings = append(a.Findings, "Mutual TLS (mTLS) client CertificateRequest observed on this endpoint.")
	}

	if isInternal {
		a.Findings = append(a.Findings, "Internal Private PKI mode: public Certificate Transparency logging skipped to prevent internal topology leakage.")
	} else if !a.CTCompliant {
		a.Findings = append(a.Findings, fmt.Sprintf("Certificate Transparency unverified for representative leaf (%d distinct operators found).", a.CTDistinctOperators))
		a.Recommendations = append(a.Recommendations, "Ensure certificates embed SCTs from at least 2 distinct CT log operators (3 SCTs for lifetimes > 180 days).")
	} else {
		a.Findings = append(a.Findings, fmt.Sprintf("Certificate Transparency verified for representative leaf (%d SCTs across %d distinct log operators).", len(primary.SCTs), a.CTDistinctOperators))
	}

	if !isInternal {
		a.Findings = append(a.Findings, fmt.Sprintf("Public TLS lifetime %s (NotBefore issuance proxy).", a.CABLifetimeStatus))
		if strings.HasPrefix(a.CABLifetimeStatus, "EXCEEDS") {
			a.Recommendations = append(a.Recommendations, "Review issuance evidence and replace the out-of-policy certificate.")
		}
	}

	return a
}

func bestNegotiatedGroup(c domain.ConfidentialityAssessment) string {
	if c.QUICNegotiatedGroup != "" && strings.Contains(strings.ToUpper(c.QUICNegotiatedGroup), "MLKEM") {
		return c.QUICNegotiatedGroup
	}
	if c.TCPNegotiatedGroup != "" && strings.Contains(strings.ToUpper(c.TCPNegotiatedGroup), "MLKEM") {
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

func allPure(ps []domain.TransportProbe) bool {
	for _, p := range ps {
		if !p.KeyExchangeIsPQC || p.KeyExchangeIsHybrid {
			return false
		}
	}
	return true
}
