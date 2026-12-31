package cbom

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

func TestGenerateCycloneDX16CBOM(t *testing.T) {
	now := time.Now().UTC()
	leafSHA := "deadbeef0000111122223333444455556666777788889999aaaabbbbccccdddd"
	run := &domain.ScanRun{
		ID:            uuid.New(),
		TargetID:      uuid.New(),
		Hostname:      "www.amazon.in",
		Port:          443,
		TCPReachable:  true,
		QUICReachable: true,
		CTCompliant:   true,
		PQCAssessment: domain.DualPlanePQCAssessment{
			OverallPosture: domain.OverallPartiallyMigratedHNDL,
			OverallSummary: "Hybrid PQC key exchange deployed; authentication remains classical.",
			Confidentiality: domain.ConfidentialityAssessment{
				Status:          domain.ConfPQCHybridDeployed,
				Score:           93,
				TransportParity: "PARITY",
			},
			Authentication: domain.AuthenticationAssessment{
				Status: domain.AuthPQCClassicalModern,
				Score:  57,
			},
		},
		Certificates: []domain.CertificateRecord{
			{
				CertSHA256:        leafSHA,
				SPKISHA256:        "spki0000111122223333444455556666777788889999aaaabbbbccccddddeeee",
				SubjectCN:         "www.amazon.in",
				SubjectDN:         "CN=www.amazon.in",
				IssuerCN:          "Amazon RSA 2048 M04",
				IssuerDN:          "CN=Amazon RSA 2048 M04,O=Amazon,C=US",
				NotBefore:         now.Add(-10 * 24 * time.Hour),
				NotAfter:          now.Add(188 * 24 * time.Hour),
				LifetimeDays:      198,
				ValidationLevel:   "DV",
				PubKeyAlg:         "RSA",
				PubKeyBits:        2048,
				SigAlg:            "SHA256-RSA",
				CABLifetimeStatus: "COMPLIANT_200D",
				EmbeddedSCTCount:  3,
			},
		},
		Probes: []domain.TransportProbe{
			{
				ID:                  uuid.New(),
				Transport:           domain.TransportQUICHTTP3,
				Reachable:           true,
				TLSVersion:          "TLS 1.3",
				CipherSuite:         "TLS_AES_128_GCM_SHA256",
				KeyExchangeGroup:    "X25519MLKEM768",
				KeyExchangeIsPQC:    true,
				KeyExchangeIsHybrid: true,
				NegotiatedALPN:      "h3",
				ServerSigScheme:     "RSA-PSS (SHA-256/384)",
				Trusted:             true,
				LeafCertSHA256:      leafSHA,
				ChainSHA256Order:    []string{leafSHA},
			},
		},
	}

	doc := GenerateFromScanRuns("www.amazon.in", []*domain.ScanRun{run})
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.6" {
		t.Fatalf("expected CycloneDX 1.6, got %s %s", doc.BOMFormat, doc.SpecVersion)
	}

	foundMLKEM := false
	foundCert := false
	foundQUIC := false
	for _, c := range doc.Components {
		if c.Name == "ML-KEM-768" && c.CryptoProperties != nil && c.CryptoProperties.AlgorithmProperties != nil {
			if c.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel != 3 {
				t.Fatalf("expected ML-KEM-768 NIST quantum level 3, got %d", c.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel)
			}
			foundMLKEM = true
		}
		if c.CryptoProperties != nil && c.CryptoProperties.AssetType == "certificate" {
			foundCert = true
		}
		if c.CryptoProperties != nil && c.CryptoProperties.AssetType == "protocol" && c.CryptoProperties.ProtocolProperties.Type == "quic" {
			foundQUIC = true
		}
	}
	if !foundMLKEM || !foundCert || !foundQUIC {
		t.Fatalf("missing expected CBOM assets: mlkem=%t cert=%t quic=%t", foundMLKEM, foundCert, foundQUIC)
	}
	if len(doc.Dependencies) == 0 {
		t.Fatalf("expected non-empty dependency graph")
	}
}
