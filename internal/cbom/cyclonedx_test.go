package cbom

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/santhosh-tekuri/jsonschema/v6"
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
				ServerSigScheme:     "RSA-PSS (hash unknown)",
				Trusted:             true,
				LeafCertSHA256:      leafSHA,
				ChainSHA256Order:    []string{leafSHA},
			},
		},
	}

	other := run.Certificates[0]
	other.CertSHA256 = strings.Repeat("f", 64)
	run.Certificates = append(run.Certificates, other)
	run.Probes[0].ProbedAt = now
	run.Probes[0].ServerSigSource = "protocol_derived_rfc8446"
	probe := run.Probes[0]
	probe.ID = uuid.New()
	probe.LeafCertSHA256 = other.CertSHA256
	probe.ChainSHA256Order = []string{other.CertSHA256}
	probe.ServerSigSource = "observed"
	probe.ServerSigScheme = "RSA-PSS SHA-256"
	run.Probes = append(run.Probes, probe)
	doc := GenerateFromScanRuns("www.amazon.in", []*domain.ScanRun{run})
	validateDocument(t, doc)
	if len(doc.Services) != 1 {
		t.Fatal("missing services")
	}
	leaves := map[string]string{}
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
		if c.CryptoProperties != nil && c.CryptoProperties.AssetType == "protocol" && c.CryptoProperties.ProtocolProperties.Type == "tls" {
			var leaf, source string
			for _, prop := range c.Properties {
				switch prop.Name {
				case "keypath:transport":
					foundQUIC = prop.Value == "quic_http3"
				case "keypath:leaf_sha256":
					leaf = prop.Value
				case "keypath:signature_source":
					source = prop.Value
				}
			}
			leaves[leaf] = source
		}
	}
	if leaves[leafSHA] != "protocol_derived_rfc8446" || leaves[other.CertSHA256] != "observed" {
		t.Fatalf("lost provenance %v", leaves)
	}
	if !foundMLKEM || !foundCert || !foundQUIC {
		t.Fatalf("missing expected CBOM assets: mlkem=%t cert=%t quic=%t", foundMLKEM, foundCert, foundQUIC)
	}
	if len(doc.Dependencies) == 0 {
		t.Fatalf("expected non-empty dependency graph")
	}
}

func validateDocument(t *testing.T, doc Document) {
	t.Helper()
	compiler := jsonschema.NewCompiler()
	for _, name := range []string{"spdx.schema.json", "jsf-0.82.schema.json", "bom-1.6.schema.json"} {
		raw, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		var data any
		if err = json.Unmarshal(raw, &data); err != nil {
			t.Fatal(err)
		}
		if err = compiler.AddResource("http://cyclonedx.org/schema/"+name, data); err != nil {
			t.Fatal(err)
		}
	}
	schema, err := compiler.Compile(doc.Schema)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var actual any
	if err = json.Unmarshal(b, &actual); err != nil {
		t.Fatal(err)
	}
	if err = schema.Validate(actual); err != nil {
		t.Fatal(err)
	}
}
