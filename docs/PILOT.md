# CipherMolt staging pilot

## What the numbers mean

A scan summarizes the IPs, client profiles and transports that CipherMolt attempted. A service has its own list of required paths. Register that list before testing. Each path counts once, even when multiple samples or addresses match it. A failed, missing, stale or undated observation makes its path unknown. Contradictory negotiated groups across classical and post-quantum categories make a path mixed. Trust failures are reported separately and block a rehearsal.

Service coverage selects the latest run by target and declared region and route. A failed run supersedes success for its scope. Use explicit region and route labels for multiple collectors. Evidence expires by criticality, with shorter limits available through policy. The UI defaults to the CipherMolt Go client. An approved SDK, browser or region that has no matching evidence stays unknown. Do not label the Go client as a browser or attach traffic percentages to path counts. The API can narrow paths by IP, port, region, route and client version. Set `KEYPATH_PROBE_REGION` and `KEYPATH_PROBE_ROUTE` on the API and worker to label their actual collection points. Runtime version comes from Go.

The scan score estimates readiness. A short-lived certificate alone cannot establish automated renewal. An observed hybrid group describes key establishment for the sampled connection. Inspect the TLS handshake signature, the CA signature and the chain independently. Go's inferred TLS 1.3 RSA-PSS family leaves the exact hash unknown. Historical observations without the new metadata should be refreshed before a decision.

## Approvals and rehearsal

1. Create staging endpoints under **Endpoints**. In **Services & rehearsals**, enter both owners, criticality, environment, confidentiality period and required transports. Use a staging system that the customer controls. Include any dependencies via `dependencies` on `POST /api/v1/services`.
2. Submit a plan as an operator. Choose hybrid key exchange or certificate renewal, record the change ticket and give distinct canary and recovery configuration references. Do not include credentials. Choose an approved window of up to 24 hours, a minimum sample count and a recovery time limit. For hybrid tests the default approved group is `X25519MLKEM768`.
3. A separate administrator reviews and approves the plan, including recovery. Use individual credentials with stable identities. In local unauthenticated mode everyone is the same principal, so a second approver is unavailable. API keys identify configured slots. Prefer JWT subjects for named approval records.
4. Collect a fresh scan of every required path after approval and within the window. Record the baseline alongside the customer load-test reference, sample count, handshake failures, p95 latency in ms and business transaction outcome per path. Customer metrics are attestations. CipherMolt reads handshake evidence from its store.
5. The operator applies the limited change in staging. Repeat the scans and record the canary using comparable load. Policy `staging-v2` blocks incomplete trust, public CT or validity evidence, a failed business transaction, inadequate samples, an increase above 0.1 percentage point in handshake failures or over 10% in p95. Hybrid tests require the approved new group and unchanged leaf fingerprints. Renewal requires one replacement leaf with unchanged group selection.
6. Restore the baseline, rescan and record actual elapsed recovery seconds from the decision to restored service. CipherMolt checks groups, identities, policy, health and time. A failed canary followed by successful recovery remains `blocked_recovered`. A passing drill expires after 90 days. The current posture still reflects the latest scan. A later production rollout requires separate customer authorization and fresh evidence.
7. Export the service JSON for a dated readout. Include the customer measurement reports, identify the owner of each blocker and retain the recovery configuration securely. The exported history records the stage actors, evidence IDs, timestamps and outcomes. CipherMolt does not deploy changes, attest business transactions independently or submit external tickets.

### API contract

Read `GET /api/v1/services` as a viewer. Register with `POST /api/v1/services` as an operator. A typical service contains the following fields.

```json
{
  "name": "Partner payments",
  "owner": "gateway-team",
  "business_owner": "payments",
  "environment": "staging",
  "criticality": "critical",
  "data_lifetime_days": 3650,
  "dependencies": ["edge gateway"],
  "paths": [
    {"id":"edge-tcp","target_id":"11111111-1111-1111-1111-111111111111","profile":"default","transport":"tcp_tls"},
    {"id":"edge-quic","target_id":"11111111-1111-1111-1111-111111111111","profile":"default","transport":"quic_http3"}
  ]
}
```

Replace the illustrative UUID with the actual target ID. Send `If-Match` with the current service revision on each change action. Re-read the service after a conflict. Each successful action appends one revision. Historical service definitions are fixed. Register a new service when changing the required scope.

| POST suffix under `/api/v1/services/{id}` | Role | Body |
| --- | --- | --- |
| `/changes` | Operator | `ticket`, `owner`, `kind` (`hybrid_kex` or `certificate_renewal`), `expected_group` for hybrid, `config`, `rollback`, RFC 3339 `window_start` and `window_end`, `min_samples`, `recovery_seconds` |
| `/changes/{change}/approve` | Separate admin | Empty object |
| `/changes/{change}/baseline` | Operator | Measurement reference and health by path |
| `/changes/{change}/canary` | Operator | New evidence and measurements |
| `/changes/{change}/rollback` | Operator | New evidence and measurements plus elapsed `recovery_seconds` |

```json
{
  "reference": "load-report-42",
  "health": {
    "edge-tcp": {"samples":1000,"failures":0,"p95_ms":35,"transaction_ok":true},
    "edge-quic": {"samples":1000,"failures":0,"p95_ms":32,"transaction_ok":true}
  },
  "recovery_seconds": 540
}
```

## Private deployment

The Compose file is for local development. For authenticated testing use `KEYPATH_ENV=production` and either `KEYPATH_AUTH_MODE=apikey` with `KEYPATH_API_KEYS` as comma-separated role and key pairs, or `KEYPATH_AUTH_MODE=jwt` with `KEYPATH_JWT_SECRET`, `KEYPATH_JWT_ISSUER` and `KEYPATH_JWT_AUDIENCE`. Inject secrets at runtime. Never put them in Vite variables. The UI holds a bearer credential in memory and sends it in headers for JSON, streaming and downloads. Terminate HTTPS at a trusted private gateway. Restrict the internal metrics listeners to the monitoring network.

The Kubernetes example uses documentation networks. Supply the customer-approved HTTPS subnet, database destination and three built image digests. Render locally before review.

```bash
python3 deploy/k8s/render_pilot.py \
  --targets "$APPROVED_HTTPS_CIDR" --database "$DATABASE_CIDR" \
  --api "$API_IMAGE_DIGEST" --worker "$WORKER_IMAGE_DIGEST" --web "$WEB_IMAGE_DIGEST" \
  > pilot.yaml
```

The private profile permits cluster DNS, PostgreSQL TCP 5432 and scoped TCP/UDP 443. Confirm the cluster's DNS labels, NetworkPolicy support, monitoring namespace, egress NAT, trusted proxy ranges and database TLS settings. Add other approved private ports explicitly. Public CT monitor traffic is intentionally outside this profile. Select internal exposure for private services. Confirm the API refuses a public CT sync and the worker skips such jobs. Validate the manifests against the intended cluster before rollout.

Provision `keypath-db-secret` with `database_url` and `keypath-auth-secret` with `api_keys` in the `keypath-discovery` namespace. Mount the optional `keypath-mtls` Secret read-only in both API and worker pods. Compose uses `KEYPATH_MTLS_HOST_DIR`. Configure identities with `file:/etc/keypath/mtls/client.crt` and `file:/etc/keypath/mtls/client.key`. Keep keys out of source control and build contexts. A missing configured identity fails the scan. With client credentials installed, the TLS stack verifies server trust before offering the identity. For negotiated HTTP/1.1 or HTTP/2, a 2xx response to HEAD / on that connection confirms a successful request with the presented identity. Verify with the service owner that the endpoint actually enforces client authentication. Other protocols and unsuccessful requests stay unconfirmed.

## Evidence maintenance and release checks

- Public validity uses `NotBefore` as an issuance proxy under `CABF-6.3.2/SC081-v1`. Confirm actual issuance with the CA when it straddles a cutoff. Internal trust uses `private-pki-v1` and excludes public lifetime and CT requirements.
- The signed [Chrome v3 list](https://www.gstatic.com/ct/log_list/v3/log_list.json) is bundled under `internal/scanner/ctdata`. Refresh the JSON and matching base64-encoded [signature](https://www.gstatic.com/ct/log_list/v3/log_list.sig) together before 70 days, review changes and rerun the signed evidence test. The pinned public key is a separate trust input. A failed or stale list stops new CT passes. The verifier checks each leaf using embedded and TLS-delivered SCTs separately, excludes OCSP from the pass criteria and applies conservative log state and operator checks. This is a local policy check. It does not establish inclusion in a log or browser acceptance.
- Run `go vet ./...` and `go test -race -cover ./...` with `KEYPATH_TEST_DATABASE_URL` pointing at an isolated PostgreSQL database that allows test schemas. The restart test checks fencing, notification count and retention of acknowledgements. The CycloneDX test validates full outputs against the bundled [1.6 schema](https://github.com/CycloneDX/specification/tree/1.6/schema) and local references.
- Build the API at `bin/keypath-api`. In `web`, run `npm ci` and `npm run build`. With Python Playwright and Chromium installed, run `python tests/session.py`. Set `TEST_SESSION_DB` to a disposable PostgreSQL database. Without it the smoke test uses memory. It creates a fixture and verifies authentication, role denial, failure before dialing, event delivery and download.
- Before partner sign-off, test the actual gateway, approved network paths, mounted client identity and recovery in the customer's staging environment. A local fixture cannot establish customer readiness.
