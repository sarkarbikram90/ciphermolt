# Keypath Discovery — System Architecture

## 1. Design Principles

1. **Dual-Transport Parity (TCP TLS + QUIC/HTTP/3):** Modern browsers prefer HTTP/3 over QUIC (UDP) whenever advertised via `Alt-Svc` or HTTPS DNS records. Edge proxies and CDNs frequently enable hybrid post-quantum key exchange (`X25519MLKEM768`) or serve distinct certificate chains differently across TCP and QUIC listeners. Keypath Discovery probes **both** transports concurrently for every resolved IP and explicitly reports transport parity and divergence.
2. **Dual-Plane Post-Quantum Assessment:** Never conflate key exchange with certificate authentication. Every scan computes two independent scores and classifications:
   - **Confidentiality Plane (HNDL Protection):** Negotiated key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024` vs classical ECDHE), TLS 1.3 version, HelloRetryRequest (HRR) overhead, and post-Grover symmetric AEAD margin.
   - **Authentication Plane (Identity & Trust Chain):** Server TLS handshake signature scheme (RFC 8446 §4.2.3), leaf public key algorithm, CA signature algorithms across the chain, system root trust verification, Certificate Transparency (RFC 6962) policy compliance, and CA/B Forum short-lived lifetime readiness (200d / 100d / 47d).
3. **Zero-Secret Posture:** Keypath Discovery only inspects public wire handshakes, public X.509 certificates, public SCTs, and public CT logs. It never reads or stores private keys or session secrets.
4. **Horizontal Scalability with Minimal Operational Footprint:** Built on stateless Go binaries (`api`, `worker`), PostgreSQL 16/17 (`FOR UPDATE SKIP LOCKED` job queue + `LISTEN/NOTIFY` multi-replica SSE fan-out + content-addressed X.509 storage), and a React TypeScript console.

---

## 2. High-Level Component Topology

```mermaid
flowchart LR
    UI["React TypeScript Console<br/>(Nginx + Vite)"] -->|REST + SSE| API["Stateless Go API<br/>(chi v5 + /metrics)"]
    CLI["Standalone Go CLI<br/>(keypath-cli)"] -->|Direct Scan & CBOM| NET
    API -->|CRUD / Queries / Enqueue| PG[("PostgreSQL 17<br/>Content-Addressed Certs<br/>SKIP LOCKED Job Queue<br/>LISTEN/NOTIFY")]
    PG -.->|LISTEN keypath_events| API
    W1["Go Worker Replica 1<br/>(Concurrent Pool)"] -->|FOR UPDATE SKIP LOCKED| PG
    W2["Go Worker Replica N<br/>(HPA Autoscale)"] -->|FOR UPDATE SKIP LOCKED| PG
    W1 --> NET["Dual-Transport Engine<br/>TCP TLS 1.3 + QUIC/HTTP/3<br/>Active PQC Matrix + X.509/SCT"]
    W2 --> NET
    W1 --> CT["Public CT Aggregator<br/>(crt.sh Monitor)"]
    PROM["Prometheus"] -->|Scrape /metrics| API
    PROM -->|Scrape :9090/metrics| W1
```

---

## 3. Dual-Transport Probing Pipeline

For each target scan (`internal/scanner/engine.go`):

1. **Multi-IP DNS Resolution:** Resolves both `A` (IPv4) and `AAAA` (IPv6) records up to `KEYPATH_MAX_IPS_PER_TARGET` so CDN/anycast edge discrepancies and multi-CA serving are surfaced.
2. **HTTP/3 `Alt-Svc` Discovery:** Sends a lightweight `HEAD` probe over TCP HTTPS to detect non-443 UDP HTTP/3 ports (`h3=":port"`).
3. **Concurrent TCP TLS + QUIC/HTTP/3 Handshakes:**
   - Uses Go 1.27's native `crypto/tls` hybrid PQC curves (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`) across both TCP (`tls.Dialer`) and QUIC/HTTP/3 (`quic-go` over UDP with ALPN `h3`).
   - Dials with `InsecureSkipVerify: true` so broken, expired, or self-signed chains are **still captured**, then runs explicit `x509.Certificate.Verify` against system roots inside `AnalyzeChain`.
4. **Active PQC Group Capability Matrix:** Probes individual PQC and classical groups on both TCP and QUIC to distinguish *negotiated* from *supported* groups and detect `HelloRetryRequest` penalties.
5. **X.509, RFC 6962 SCT & Chain Analysis:** Computes both `cert_sha256` and `spki_sha256`, extracts SANs/AIA/OCSP/CRL/Policy OIDs, classifies CA/B Forum lifetime compliance, decodes binary RFC 6962 SCTs across all three delivery channels (X.509 extension `1.3.6.1.4.1.11129.2.4.2`, TLS extension, and OCSP stapling `1.3.6.1.4.1.11129.2.4.5`).
6. **Drift & Rotation Detection:** Compares against the previous `ScanRun` to emit typed `drift_events`:
   - `RENEWAL_KEY_REUSED` (`cert_sha256` changed, `spki_sha256` unchanged)
   - `RENEWAL_KEY_ROTATED` (both `cert_sha256` and `spki_sha256` changed)
   - `MULTI_ISSUER_DETECTED`
   - `TRANSPORT_PQC_DIVERGENCE` / `TRANSPORT_CERT_DIVERGENCE`
   - `ISSUER_CHANGED`, `PQC_REGRESSION`, `PQC_UPGRADE`, `CERT_EXPIRING_SOON`, `UNEXPECTED_CA_IN_CT`

---

## 4. PostgreSQL Scaling & Data Model

- **Content-Addressed Certificates (`certificates`):** Primary key is `cert_sha256`. Repeated scans across thousands of hosts update `last_seen_at` without duplicating PEM or metadata rows; indexed on `spki_sha256`, `not_after`, `issuer_cn`, and `GIN(san_dns)`.
- **Crash-Safe Distributed Queue (`scan_jobs`):** Workers claim jobs via `FOR UPDATE SKIP LOCKED` with lease timestamps (`locked_until`) renewed via heartbeat goroutines. If a worker pod dies mid-scan, expired leases are automatically reclaimed by healthy peers, with exponential retry backoff.
- **Multi-Replica SSE (`LISTEN/NOTIFY`):** Database triggers on `scan_runs` and `drift_events` emit `pg_notify('keypath_events', ...)`, enabling every stateless API replica to stream live updates to connected browsers with zero Redis/Kafka dependency.
