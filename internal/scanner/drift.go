package scanner

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

// DetectDriftEvents inspects the current scan run (and optional prior scan run) to identify:
//   - Multi-issuer edge serving within the same scan or across transports
//   - Transport divergence (QUIC vs TCP serving different certs or different PQC capabilities)
//   - Certificate renewal with key rotation vs. key reuse (cert_sha256 vs. spki_sha256)
//   - Issuer changes across scans
//   - PQC upgrades or regressions
//   - Imminent certificate expiration
func DetectDriftEvents(
	target domain.Target,
	current *domain.ScanRun,
	previous *domain.ScanRun,
	certsBySHA map[string]domain.CertificateRecord,
	now time.Time,
) []domain.DriftEvent {
	var events []domain.DriftEvent

	// 0. Plaintext STARTTLS refusal check on internal infrastructure protocols.
	for _, p := range current.Probes {
		if p.Reachable &&
			(p.Transport == domain.TransportSTARTTLSPostgres ||
				p.Transport == domain.TransportSTARTTLSSMTP ||
				p.Transport == domain.TransportSTARTTLSLDAP ||
				p.Transport == domain.TransportSTARTTLSMySQL) &&
			!p.STARTTLSSupported {
			events = append(events, domain.DriftEvent{
				ID:          uuid.New(),
				TargetID:    target.ID,
				Hostname:    target.Hostname,
				ScanRunID:   current.ID,
				EventType:   domain.DriftSTARTTLSDisabled,
				Severity:    domain.SeverityCritical,
				Title:       fmt.Sprintf("STARTTLS disabled on %s (%s:%d)", target.Hostname, target.Protocol, target.Port),
				Description: p.ErrorMessage,
				Details:     map[string]any{"protocol": target.Protocol, "remote_ip": p.RemoteIP, "port": p.Port},
				DetectedAt:  now.UTC(),
			})
			break
		}
	}

	// 1. Multi-issuer detection within the current scan (e.g. edge/CDN serving Amazon CA + GeoTrust CA).
	if len(current.ObservedIssuers) > 1 {
		events = append(events, domain.DriftEvent{
			ID:          uuid.New(),
			TargetID:    target.ID,
			Hostname:    target.Hostname,
			ScanRunID:   current.ID,
			EventType:   domain.DriftMultiIssuerDetected,
			Severity:    domain.SeverityMedium,
			Title:       fmt.Sprintf("Multiple certificate issuers observed for %s", target.Hostname),
			Description: fmt.Sprintf("Observed %d distinct issuing CAs across resolved IPs/transports: %s. Investigate multi-CA/CDN configuration or partial rotation.", len(current.ObservedIssuers), strings.Join(current.ObservedIssuers, ", ")),
			Details: map[string]any{
				"observed_issuers": current.ObservedIssuers,
				"resolved_ips":     current.ResolvedIPs,
			},
			DetectedAt: now.UTC(),
		})
	}

	// 2. Transport divergence between TCP TLS and QUIC/HTTP/3.
	if current.TransportDivergence {
		certDiv := false
		pqcDiv := false
		for _, r := range current.TransportDivergenceReasons {
			lower := strings.ToLower(r)
			if strings.Contains(lower, "certificate") || strings.Contains(lower, "issuer") {
				certDiv = true
			}
			if strings.Contains(lower, "pqc") || strings.Contains(lower, "key exchange") {
				pqcDiv = true
			}
		}
		if certDiv {
			events = append(events, domain.DriftEvent{
				ID:          uuid.New(),
				TargetID:    target.ID,
				Hostname:    target.Hostname,
				ScanRunID:   current.ID,
				EventType:   domain.DriftTransportCertDivergence,
				Severity:    domain.SeverityMedium,
				Title:       fmt.Sprintf("TCP TLS vs QUIC/HTTP/3 certificate mismatch on %s", target.Hostname),
				Description: strings.Join(current.TransportDivergenceReasons, "; "),
				Details:     map[string]any{"reasons": current.TransportDivergenceReasons},
				DetectedAt:  now.UTC(),
			})
		}
		if pqcDiv {
			events = append(events, domain.DriftEvent{
				ID:          uuid.New(),
				TargetID:    target.ID,
				Hostname:    target.Hostname,
				ScanRunID:   current.ID,
				EventType:   domain.DriftTransportPQCDivergence,
				Severity:    domain.SeverityHigh,
				Title:       fmt.Sprintf("TCP TLS vs QUIC/HTTP/3 PQC negotiation divergence on %s", target.Hostname),
				Description: strings.Join(current.TransportDivergenceReasons, "; "),
				Details: map[string]any{
					"tcp_group":  current.PQCAssessment.Confidentiality.TCPNegotiatedGroup,
					"quic_group": current.PQCAssessment.Confidentiality.QUICNegotiatedGroup,
					"parity":     current.PQCAssessment.Confidentiality.TransportParity,
				},
				DetectedAt: now.UTC(),
			})
		}
	}

	// 3. Imminent expiry check on observed leaf certificates.
	seenLeaf := make(map[string]struct{})
	for _, p := range current.Probes {
		if !p.Reachable || p.LeafCertSHA256 == "" {
			continue
		}
		if _, dup := seenLeaf[p.LeafCertSHA256]; dup {
			continue
		}
		seenLeaf[p.LeafCertSHA256] = struct{}{}

		leaf, ok := certsBySHA[p.LeafCertSHA256]
		if !ok {
			continue
		}
		daysLeft := int(leaf.NotAfter.Sub(now).Hours() / 24)
		if daysLeft <= 14 {
			sev := domain.SeverityHigh
			title := fmt.Sprintf("Certificate expiring in %d days for %s", daysLeft, target.Hostname)
			if daysLeft <= 0 {
				sev = domain.SeverityCritical
				title = fmt.Sprintf("Certificate EXPIRED for %s", target.Hostname)
			} else if daysLeft <= 7 {
				sev = domain.SeverityCritical
			}
			events = append(events, domain.DriftEvent{
				ID:                uuid.New(),
				TargetID:          target.ID,
				Hostname:          target.Hostname,
				ScanRunID:         current.ID,
				EventType:         domain.DriftCertExpiringSoon,
				Severity:          sev,
				Title:             title,
				Description:       fmt.Sprintf("Leaf certificate %s (Issuer: %s) expires on %s.", shortHash(leaf.CertSHA256), leaf.IssuerCN, leaf.NotAfter.Format(time.RFC3339)),
				CurrentCertSHA256: leaf.CertSHA256,
				CurrentSPKISHA256: leaf.SPKISHA256,
				Details: map[string]any{
					"days_remaining": daysLeft,
					"not_after":      leaf.NotAfter,
					"issuer_cn":      leaf.IssuerCN,
				},
				DetectedAt: now.UTC(),
			})
		}
	}

	// 4. Historical comparison against previous scan (certificate rotation, key reuse, issuer change, PQC drift).
	if previous != nil {
		prevLeaf := primaryLeafCert(previous)
		currLeaf := primaryLeafCert(current)

		if prevLeaf != nil && currLeaf != nil && prevLeaf.CertSHA256 != currLeaf.CertSHA256 {
			if prevLeaf.SPKISHA256 == currLeaf.SPKISHA256 {
				events = append(events, domain.DriftEvent{
					ID:                 uuid.New(),
					TargetID:           target.ID,
					Hostname:           target.Hostname,
					ScanRunID:          current.ID,
					EventType:          domain.DriftRenewalKeyReused,
					Severity:           domain.SeverityMedium,
					Title:              fmt.Sprintf("Certificate renewed WITHOUT key rotation on %s", target.Hostname),
					Description:        fmt.Sprintf("Certificate fingerprint changed (%s -> %s), but SPKI public key fingerprint remained identical (%s). Private key was reused across renewal.", shortHash(prevLeaf.CertSHA256), shortHash(currLeaf.CertSHA256), shortHash(currLeaf.SPKISHA256)),
					PreviousCertSHA256: prevLeaf.CertSHA256,
					CurrentCertSHA256:  currLeaf.CertSHA256,
					PreviousSPKISHA256: prevLeaf.SPKISHA256,
					CurrentSPKISHA256:  currLeaf.SPKISHA256,
					Details: map[string]any{
						"key_rotated": false,
						"issuer_cn":   currLeaf.IssuerCN,
					},
					DetectedAt: now.UTC(),
				})
			} else {
				events = append(events, domain.DriftEvent{
					ID:                 uuid.New(),
					TargetID:           target.ID,
					Hostname:           target.Hostname,
					ScanRunID:          current.ID,
					EventType:          domain.DriftRenewalKeyRotated,
					Severity:           domain.SeverityInfo,
					Title:              fmt.Sprintf("Certificate renewed with new keypair on %s", target.Hostname),
					Description:        fmt.Sprintf("Clean key rotation detected: cert (%s -> %s) and SPKI (%s -> %s) both rotated.", shortHash(prevLeaf.CertSHA256), shortHash(currLeaf.CertSHA256), shortHash(prevLeaf.SPKISHA256), shortHash(currLeaf.SPKISHA256)),
					PreviousCertSHA256: prevLeaf.CertSHA256,
					CurrentCertSHA256:  currLeaf.CertSHA256,
					PreviousSPKISHA256: prevLeaf.SPKISHA256,
					CurrentSPKISHA256:  currLeaf.SPKISHA256,
					Details: map[string]any{
						"key_rotated": true,
						"issuer_cn":   currLeaf.IssuerCN,
					},
					DetectedAt: now.UTC(),
				})
			}

			if prevLeaf.IssuerCN != currLeaf.IssuerCN {
				events = append(events, domain.DriftEvent{
					ID:                 uuid.New(),
					TargetID:           target.ID,
					Hostname:           target.Hostname,
					ScanRunID:          current.ID,
					EventType:          domain.DriftIssuerChanged,
					Severity:           domain.SeverityHigh,
					Title:              fmt.Sprintf("Issuing CA changed on %s", target.Hostname),
					Description:        fmt.Sprintf("Primary certificate issuer changed from '%s' to '%s'. Verify authorized CA transition.", prevLeaf.IssuerCN, currLeaf.IssuerCN),
					PreviousCertSHA256: prevLeaf.CertSHA256,
					CurrentCertSHA256:  currLeaf.CertSHA256,
					Details: map[string]any{
						"previous_issuer": prevLeaf.IssuerCN,
						"current_issuer":  currLeaf.IssuerCN,
					},
					DetectedAt: now.UTC(),
				})
			}
		}

		// PQC posture regression or upgrade.
		prevConfRank := confStatusRank(previous.PQCAssessment.Confidentiality.Status)
		currConfRank := confStatusRank(current.PQCAssessment.Confidentiality.Status)
		if prevConfRank > 0 && currConfRank > 0 && prevConfRank != currConfRank {
			if currConfRank < prevConfRank {
				events = append(events, domain.DriftEvent{
					ID:          uuid.New(),
					TargetID:    target.ID,
					Hostname:    target.Hostname,
					ScanRunID:   current.ID,
					EventType:   domain.DriftPQCRegression,
					Severity:    domain.SeverityHigh,
					Title:       fmt.Sprintf("Post-Quantum confidentiality regression on %s", target.Hostname),
					Description: fmt.Sprintf("Confidentiality PQC posture regressed from %s to %s.", previous.PQCAssessment.Confidentiality.Status, current.PQCAssessment.Confidentiality.Status),
					Details: map[string]any{
						"previous_status": previous.PQCAssessment.Confidentiality.Status,
						"current_status":  current.PQCAssessment.Confidentiality.Status,
					},
					DetectedAt: now.UTC(),
				})
			} else {
				events = append(events, domain.DriftEvent{
					ID:          uuid.New(),
					TargetID:    target.ID,
					Hostname:    target.Hostname,
					ScanRunID:   current.ID,
					EventType:   domain.DriftPQCUpgrade,
					Severity:    domain.SeverityInfo,
					Title:       fmt.Sprintf("Post-Quantum confidentiality upgraded on %s", target.Hostname),
					Description: fmt.Sprintf("Confidentiality PQC posture upgraded from %s to %s.", previous.PQCAssessment.Confidentiality.Status, current.PQCAssessment.Confidentiality.Status),
					Details: map[string]any{
						"previous_status": previous.PQCAssessment.Confidentiality.Status,
						"current_status":  current.PQCAssessment.Confidentiality.Status,
					},
					DetectedAt: now.UTC(),
				})
			}
		}
	}

	return events
}

func primaryLeafCert(run *domain.ScanRun) *domain.CertificateRecord {
	if run == nil {
		return nil
	}
	certMap := make(map[string]domain.CertificateRecord, len(run.Certificates))
	for _, c := range run.Certificates {
		certMap[c.CertSHA256] = c
	}
	for _, p := range run.Probes {
		if p.Reachable && p.LeafCertSHA256 != "" {
			if c, ok := certMap[p.LeafCertSHA256]; ok {
				return &c
			}
			if len(p.Certificates) > 0 {
				c := p.Certificates[0]
				return &c
			}
		}
	}
	return nil
}

func confStatusRank(s domain.ConfidentialityPQCStatus) int {
	switch s {
	case domain.ConfPQCWeakOrDeprecated:
		return 1
	case domain.ConfPQCClassicalOnly:
		return 2
	case domain.ConfPQCHybridDeployed:
		return 3
	case domain.ConfPQCQuantumReadyPure:
		return 4
	default:
		return 0
	}
}

func shortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}

// ComputeTransportDivergence compares TCP TLS and QUIC/HTTP/3 probes within the same scan run.
func ComputeTransportDivergence(probes []domain.TransportProbe, certsBySHA map[string]domain.CertificateRecord) (bool, []string) {
	var tcpLeaves, quicLeaves = make(map[string]struct{}), make(map[string]struct{})
	var tcpIssuers, quicIssuers = make(map[string]struct{}), make(map[string]struct{})
	tcpReached, quicReached := false, false
	tcpPQC, quicPQC := false, false
	var tcpGroup, quicGroup string

	for _, p := range probes {
		if !p.Reachable {
			continue
		}
		switch p.Transport {
		case domain.TransportTCPTLS:
			tcpReached = true
			if p.KeyExchangeIsPQC {
				tcpPQC = true
			}
			if tcpGroup == "" {
				tcpGroup = p.KeyExchangeGroup
			}
			if p.LeafCertSHA256 != "" {
				tcpLeaves[p.LeafCertSHA256] = struct{}{}
				if c, ok := certsBySHA[p.LeafCertSHA256]; ok && c.IssuerCN != "" {
					tcpIssuers[c.IssuerCN] = struct{}{}
				}
			}
		case domain.TransportQUICHTTP3:
			quicReached = true
			if p.KeyExchangeIsPQC {
				quicPQC = true
			}
			if quicGroup == "" {
				quicGroup = p.KeyExchangeGroup
			}
			if p.LeafCertSHA256 != "" {
				quicLeaves[p.LeafCertSHA256] = struct{}{}
				if c, ok := certsBySHA[p.LeafCertSHA256]; ok && c.IssuerCN != "" {
					quicIssuers[c.IssuerCN] = struct{}{}
				}
			}
		}
	}

	if !tcpReached || !quicReached {
		return false, nil
	}

	var reasons []string
	if tcpPQC != quicPQC {
		reasons = append(reasons, fmt.Sprintf("Key exchange PQC divergence: TCP TLS negotiated %s (PQC=%t) vs QUIC/HTTP/3 negotiated %s (PQC=%t)", tcpGroup, tcpPQC, quicGroup, quicPQC))
	}
	if !setsOverlap(tcpIssuers, quicIssuers) && len(tcpIssuers) > 0 && len(quicIssuers) > 0 {
		reasons = append(reasons, fmt.Sprintf("Certificate issuer divergence: TCP TLS served [%s] vs QUIC/HTTP/3 served [%s]", joinSet(tcpIssuers), joinSet(quicIssuers)))
	} else if !setsOverlap(tcpLeaves, quicLeaves) && len(tcpLeaves) > 0 && len(quicLeaves) > 0 {
		reasons = append(reasons, "Different leaf certificates served over TCP TLS vs QUIC/HTTP/3")
	}

	return len(reasons) > 0, reasons
}

func setsOverlap(a, b map[string]struct{}) bool {
	for k := range a {
		if _, ok := b[k]; ok {
			return true
		}
	}
	return false
}

func joinSet(s map[string]struct{}) string {
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ", ")
}
