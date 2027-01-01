# CipherMolt

**See where cryptography is used. Decide what needs to change. Prove you can change it safely.**

CipherMolt tracks key establishment and authentication independently. Its [governance guide](docs/GOVERNANCE.md) explains service policies, dependency imports, approvals, rehearsals and evidence for production changes. Existing Keypath installations keep the same command names, module path, API routes and environment variables.

Built with **Go (1.27+)**, **PostgreSQL 17**, and **React + TypeScript**.

---

## Why CipherMolt?

Most certificate and TLS scanners only probe TCP port 443 and stop at X.509 metadata. In production, modern browsers negotiate **QUIC/HTTP/3** with **hybrid post-quantum key exchange (`X25519MLKEM768`)** while server authentication remains classical (RSA-2048 / ECDSA).

- A **certificate-only inventory** sees RSA-2048 and misses deployed hybrid PQC key exchange.
- A **TCP-only scanner** misses QUIC/HTTP/3 configurations and transport divergence between TCP and UDP edges.
- A **handshake-only PQC check** overlooks classical authentication dependencies, multi-CA edge discrepancies, key reuse across renewals, and CA/B Forum short-lived certificate deadlines.

**CipherMolt captures all of them in a single horizontally scalable platform.**

---

## Core Capabilities

| # | Capability | Implementation Highlights |
|---|---|---|
| **1** | **X.509 Certificate Discovery & Inventory** | Content-addressed PostgreSQL inventory keyed by `cert_sha256` with `spki_sha256` public-key genealogy, SANs, AIA/OCSP/CRL, DV/OV/EV inference, PEM archival, and CA/B Forum lifetime readiness (`200d` Mar 2026 / `100d` Mar 2027 / `47d` Mar 2029). |
| **2** | **TLS 1.3 & QUIC/HTTP/3 Assessment** | Concurrent dual-transport engine probing **both TCP TLS** (`crypto/tls`) and **QUIC/HTTP/3 over UDP** (`quic-go`) across resolved IPv4/IPv6 addresses, with automatic HTTP `Alt-Svc` QUIC port discovery and transport parity/divergence alerting. |
| **3** | **Hybrid Post-Quantum Negotiation Detection** | Native Go 1.27 RFC 10024 hybrid & pure PQC group negotiation + active capability matrix (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`) with TLS 1.3 `HelloRetryRequest` (HRR) penalty tracking. |
| **4** | **Certificate Chain Analysis** | Always-capture peer chain inspection with explicit system root verification, ordered leaf → intermediate → root graph, missing-intermediate detection, root-on-wire flags, weak crypto checks, and soonest-expiring link tracking. |
| **5** | **Multi-Issuer & Certificate Rotation Detection** | Detects multi-CA edge deployments across IPs/transports (e.g., CDN split-CA serving), and distinguishes **key rotation** (`cert_sha256` + `spki_sha256` both changed) from **key reuse** (`cert_sha256` changed, `spki_sha256` unchanged). |
| **6** | **Certificate Transparency Monitoring** | Full RFC 6962 binary SCT decoding across all 3 delivery channels (X.509 embedded OID `1.3.6.1.4.1.11129.2.4.2`, TLS extension, and OCSP stapling), per-leaf SCT signature checks with a signed Chrome log list and a conservative CT policy, plus an active `crt.sh` CT log monitor flagging unexpected CAs and shadow subdomains. |
| **7** | **Cryptographic Bill of Materials (CBOM)** | Per-target and enterprise portfolio-wide **CycloneDX 1.6 CBOM** JSON export modeling services, TCP/QUIC protocols, algorithms with `classicalSecurityLevel` & `nistQuantumSecurityLevel`, X.509 certificates, and dependency graphs. |
| **8** | **Separate PQC Assessments (Confidentiality vs. Authentication)** | Independent 0–100 scorecards and classifications for **Confidentiality / Key Establishment (HNDL Protection)** and **Authentication / Identity (TLS/SSH Handshake Signature & X.509 Chain)** — preventing false "quantum-safe" claims. |
| **9** | **Enterprise Internal Crypto-Agility & Private PKI** | Dedicated `internal` vs `public` PKI mode with custom Enterprise Root/Intermediate CA bundles (rejects private keys), zero public-CT penalty or `crt.sh` leakage for internal hosts, and a **five-dimension estimated readiness score (`A+`–`F`, 0–100)**. |
| **10** | **mTLS, STARTTLS (PostgreSQL/SMTP/LDAP/MySQL) & SSH-2.0** | Detects mTLS `CertificateRequest` & Acceptable CAs (including ML-DSA client-sig support), supports zero-secret `file:`/`env:` mTLS client profiles, negotiates real wire STARTTLS upgrades, and inspects SSH-2.0 `SSH_MSG_KEXINIT` for `mlkem768x25519-sha256` & weak algorithms. |
| **11** | **Internal CIDR Discovery, Bulk Import & Blast Radius** | Bounded IPv4 CIDR subnet discovery (`/22` max), bulk CMDB/K8s target import, and CA / Owner Team / Environment / Protocol blast-radius analytics. |
| **12** | **SSRF Guardrails & RBAC Auth** | DNS-rebinding-safe SSRF & cloud-metadata blocking (`169.254.169.254`, `fd00:ec2::254`), `KEYPATH_ALLOWED_CIDRS` scoping, and optional API Key or HS256 JWT RBAC (`viewer`, `operator`, `admin`). |

---

## Service evidence and staging rehearsals

Use **Services & rehearsals** to declare owners and required paths, review missing or conflicting observations, and record an approved baseline, canary and recovery. Read the [pilot guide](docs/PILOT.md) before connecting an environment. It covers private networking, identity verification, evidence expiry and deployment checks.

## Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full architecture diagrams, scaling model, and database design.

- **`cmd/api`**: Stateless REST + SSE + Prometheus (`/metrics`) server backed by PostgreSQL `pgxpool` and `LISTEN/NOTIFY` real-time updates.
- **`cmd/worker`**: Horizontally scalable worker pool claiming scan & CT jobs via PostgreSQL `FOR UPDATE SKIP LOCKED` with lease heartbeats, automatic dead-worker recovery, and recurring scheduling.
- **`cmd/cli`**: Standalone zero-DB CLI (`keypath-cli`) for instant local/CI dual-transport probes and CycloneDX 1.6 CBOM generation.
- **`web/`**: React 19 + TypeScript + Vite + Tailwind CSS + Recharts security operations console.

---

## Quick Start

### Option 1 — Local development with Docker Compose (PostgreSQL 17 + API + Workers + React + Prometheus)

```bash
docker compose -f deploy/docker-compose.yml up --build -d
```

- **Web Console:** http://localhost:3000
- **REST API & Metrics:** http://localhost:8080/healthz · http://localhost:8080/metrics
- **Prometheus:** http://localhost:9091

### Option 2 — Standalone CLI (Zero Dependencies)

```bash
# Public dual-transport scan + CycloneDX 1.6 CBOM
go run ./cmd/cli scan www.amazon.in --depth standard --cbom amazon.cbom.json

# Internal Enterprise Private PKI + mTLS + PostgreSQL STARTTLS scan
go run ./cmd/cli scan payments-db.corp.local:5432 \
  --exposure internal --protocol postgres \
  --ca-bundle /etc/pki/corp-root.pem \
  --owner payments-core

# Internal SSH-2.0 PQC KEX (mlkem768x25519-sha256) assessment
go run ./cmd/cli scan bastion-01.corp.local:22 --exposure internal --protocol ssh

# Internal subnet CIDR discovery sweep (SSRF-guarded)
go run ./cmd/cli discover 10.20.0.0/24 --ports 443,8443,6443,5432,636,389,22
```

**Synthetic four-path example**

Ten hybrid samples on one QUIC path and a hybrid TCP observation on another path count as two hybrid paths. A classical client adds a third observation. The untested origin remains in scope.

| Required paths | Observed | Hybrid | Classical | Unknown |
| --- | --- | --- | --- | --- |
| 4 | 3 (75%) | 2 of 4 (50%) | 1 | 1 |

These counts describe the assessed paths. They do not estimate traffic share. Check each identity separately, including the certificate signature, handshake signature source and chain verification result.

### Option 3 — Local Dev Mode (Go API + Vite React)

```bash
# Terminal 1 — API in local dev mode (production fails closed unless KEYPATH_AUTH_MODE=apikey|jwt)
KEYPATH_ENV=development KEYPATH_ALLOW_INSECURE_NO_AUTH=true \
KEYPATH_STORAGE_MODE=memory KEYPATH_EMBEDDED_WORKER=true go run ./cmd/api

# Terminal 2 — React Dev Server (proxies /api -> localhost:8080)
cd web && npm install && npm run dev
```

---

## Security Hardening

- **Fail-Closed Production Auth:** When `KEYPATH_ENV=production`, `keypath-api` refuses to start with `KEYPATH_AUTH_MODE=none` unless `KEYPATH_ALLOW_INSECURE_NO_AUTH=true` is explicitly set. Use `KEYPATH_AUTH_MODE=apikey` or `KEYPATH_AUTH_MODE=jwt` (HS256, >=32-byte secret, mandatory `exp` claim).
- **Zero-Secret mTLS Confinement:** `file:` mTLS references are confined inside `KEYPATH_MTLS_ALLOWED_DIR` (with symlink resolution & 64 KB cap) and `env:` references require the `KEYPATH_MTLS_` prefix; raw paths and keys are redacted in API responses.
- **SSRF & Rate-Limit Protection:** Cloud metadata & link-local CIDRs (`169.254.0.0/16`, `fd00:ec2::254/128`, `100.100.100.200/32`) are blocked after DNS resolution; `X-Forwarded-For` is only honored from `KEYPATH_TRUSTED_PROXIES`; rate limiter evicts expired buckets and caps map growth.
- **Hardened Containers & K8s:** Distroless non-root Go binaries, unprivileged non-root Nginx (`nginxinc/nginx-unprivileged`, port `8080`, strict CSP), separate internal Prometheus metrics port (`:9092`), and Kubernetes `NetworkPolicy` manifests in [`deploy/k8s/deployment.yaml`](deploy/k8s/deployment.yaml).

---

## REST & SSE API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/v1/dashboard` | Fleet KPIs, dual-plane PQC averages, CA/algorithm distributions, recent drift alerts |
| `GET` / `POST` | `/api/v1/targets` | List or register monitored TLS/QUIC endpoints |
| `POST` | `/api/v1/targets/{id}/scan?sync=true` | Run immediate scan (inline with `sync=true`, or enqueued to workers) |
| `POST` | `/api/v1/targets/{id}/ct-sync?sync=true` | Sync public Certificate Transparency logs (`crt.sh`) for domain & subdomains |
| `POST` | `/api/v1/scans/instant` | Ad-hoc dual-transport TCP TLS + QUIC/HTTP/3 probe |
| `GET` | `/api/v1/scans/{id}` | Full scan detail (TCP & QUIC probes, PQC group matrix, chain, SCTs, dual-plane PQC) |
| `GET` | `/api/v1/certificates` | Searchable/filterable X.509 certificate inventory |
| `GET` | `/api/v1/certificates/{sha256}` | Full X.509 details, PEM, and SPKI public-key reuse genealogy |
| `GET` | `/api/v1/drift` | Rotation, key-reuse, multi-issuer, transport divergence & PQC drift events |
| `POST` | `/api/v1/drift/{id}/ack` | Acknowledge a drift event |
| `GET` | `/api/v1/targets/{id}/cbom` | Target-scoped CycloneDX 1.6 CBOM JSON |
| `GET` | `/api/v1/cbom/export` | Portfolio-wide CycloneDX 1.6 CBOM JSON (`?download=true`) |
| `GET` / `POST` / `DELETE` | `/api/v1/ca-bundles` | Manage Enterprise Private PKI Root/Intermediate CA bundles (Admin) |
| `GET` / `POST` / `DELETE` | `/api/v1/mtls-profiles` | Manage zero-secret `file:`/`env:` mTLS client profiles (Admin) |
| `POST` | `/api/v1/discovery/cidr` | Bounded internal CIDR discovery sweep + auto-registration (Operator) |
| `POST` | `/api/v1/targets/bulk` | Bulk import CMDB/Kubernetes internal endpoints (Operator) |
| `GET` | `/api/v1/analytics/blast-radius` | CA, Owner Team, Environment & Protocol migration blast-radius report |
| `GET` | `/api/v1/security/policy` | Active RBAC mode, caller role & SSRF/CIDR guardrail summary |
| `GET` / `POST` | `/api/v1/services` | Read current coverage or register a service |
| `POST` | `/api/v1/services/{id}/changes` | Propose an owned staging change with an approved recovery target |
| `POST` | `/api/v1/services/{id}/changes/{change}/{stage}` | Approve, then collect baseline, canary and rollback evidence |
| `GET` | `/api/v1/events/stream` | Real-time Server-Sent Events backed by PostgreSQL `LISTEN/NOTIFY` |
| `GET` | `/metrics` | Prometheus metrics (`keypath_scans_total`, `keypath_probe_duration_seconds`, `keypath_drift_events_total`) |

---

## Kubernetes Deployment

Render the [private pilot profile](docs/PILOT.md) with approved subnets and pinned images before applying it. The template uses documentation-only networks. Kubernetes manifests with non-root distroless containers, `readOnlyRootFilesystem`, liveness/readiness probes, and HorizontalPodAutoscalers for both `keypath-api` and `keypath-worker` are located in [`deploy/k8s/deployment.yaml`](deploy/k8s/deployment.yaml).

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
