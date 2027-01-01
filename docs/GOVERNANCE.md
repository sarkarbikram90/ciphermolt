# CipherMolt governance guide

Use the [staging pilot](PILOT.md) to register a service and collect baseline observations. **Migration governance** shows a dated portfolio snapshot. Refresh it before a decision. **Services & rehearsals** handles change requests, approvals, measurement entry and service evidence export.

## Deployment boundary

Run one installation and database per trust boundary. The API and worker must both run the same build. Back up PostgreSQL and trial the upgrade on a copy first. Migration 4 changes deletion constraints, backfills service target links and protects revisions and verdicts against updates and deletes. A previously deleted target cannot be recovered from this migration. A database owner can still change schema or truncate tables. Use a restricted runtime database account and retain independent exports for audit.

Keep the original GitHub URL, Go module, commands, metric names, CBOM properties and `KEYPATH_*` settings during the rename. Use separate identities for requesters, approvers, operators and reviewers. Do not share credentials. API keys have positional identities and are suitable for fixtures. For stable individual identity use a dedicated identity provider and short-lived credentials.

In `KEYPATH_AUTH_MODE=oidc` set `KEYPATH_JWT_ISSUER` to the exact HTTPS issuer, `KEYPATH_JWT_AUDIENCE` to a dedicated single audience and `KEYPATH_OIDC_JWKS_URL` to the provider's HTTPS signing-key endpoint. Permit the API to read that endpoint. Supply a bearer JWT from the identity provider with `sub`, `exp` and an administrator-controlled `ciphermolt_role` claim of `viewer`, `operator` or `admin`. The verifier accepts RS256 or ES256. It rejects unassigned roles, multiple audiences and future `nbf` values. The console accepts a pasted bearer token. Hosted sign-in, refresh, direct SAML federation and shared-database tenant isolation remain separate deployment work. Existing HS256 tokens now require a nonempty subject.

## Collection and policy

| Tier | Default interval for a new target | Default maximum age |
|---|---:|---:|
| Critical | 15 minutes | 1 hour |
| High | 1 hour | 4 hours |
| Medium | 6 hours | 24 hours |
| Low | 24 hours | 72 hours |

Intervals follow target criticality. Existing schedules and explicit intervals remain in place. Service freshness follows service criticality and its versioned policy. Set target intervals below the shortest applicable age. Pause disables future scheduled scans. An existing job can still complete. Delete is restricted once a target has history, jobs or service references. Bound CA and mTLS profiles are protected.

Use explicit region and route in the required path for each collector. Workers claim jobs from a shared queue. Labels identify where a measurement happened and do not guarantee that every region will receive a job. Run each required collection point under an approved schedule. A newer failed run replaces success in its scope. A failure without origin information is treated conservatively. A path cannot silently fall back to an old IP. The endpoint dashboard summarizes the latest run per target. The service report counts declared paths, including missing ones.

The built-in policy checks evidence, trust, TLS 1.3, allowed key exchange, public CT and certificate lifetime. `PASS`, `FAIL`, `UNKNOWN` and `OUT_OF_SCOPE` refer to individual checks. Private PKI omits public CT and lifetime requirements. SSH advertisements cannot verify a negotiated TLS session. Hybrid key exchange says nothing about the quantum resistance of server authentication. Inspect the server signature, issuer signature, chain and key algorithm separately. The handshake signature migration exercise requires an observed signature.

The administrator can publish service overrides. Start with `controls` from the current service and increment `version` by one. Set `groups`, `exercises`, `max_age_minutes`, `lead_days`, `min_samples`, `max_recovery_seconds`, `max_error_bps` and `max_p95_percent`. Shorter evidence limits are allowed. Defaults of 10 basis points and 10 percent mean a 0.1 percentage point increase in the failure rate and a relative 10 percent increase in p95. The default sample floor of one is for compatibility. Set a meaningful minimum for the customer's transaction volume before running a pilot.

The worker evaluates services on each scheduling cycle. It appends a decision when the service revision or findings change, including new scan IDs, expiry and overdue transitions. Service mutations retain the previous revision. A new policy invalidates older approvals and exceptions. Replan old staging-v1 exercises. Recovery may still be recorded for an active v2 plan after a policy change. The worker persists invalidation for drift it observes. A transient change between observations can escape detection.

## API and evidence exchange

All routes below are under `/api/v1`. Use authenticated requests over the private HTTPS gateway. Send JSON, and include `If-Match` with the current service revision on every service mutation. Read the latest revision after a 409 or 412 and review competing changes. Times use RFC 3339.

| Method and path | Role | Use |
|---|---|---|
| GET `/portfolio` | Viewer | Services, rules, evidence IDs, reverse dependency index, scores, exercise levels and counts |
| GET `/portfolio/metrics` | Admin | Prometheus text exposition, aggregate `ciphermolt_*` gauges without service labels |
| GET `/services/{id}/history` | Viewer | Latest 100 worker evaluations in reverse order |
| GET `/services/{id}/revisions/{number}` | Viewer | Exact historical service document including actor and time |
| POST `/services/{id}/policy` | Admin | Publish the next service policy |
| POST `/services/{id}/inventory` | Operator | Replace one source and scope with a newer metadata snapshot |
| POST `/services/{id}/events` | Operator | Send `kind` and `reference` for deployment, dependency, policy or renewal. Mark enabled targets due on the next scheduling cycle |
| POST `/services/{id}/tasks` | Operator | Set `path`, `rule`, `owner`, `ticket`, `due`, `status` and an optional matching `change_id` |
| POST `/services/{id}/exceptions` | Operator | Supply `path`, `rule`, `owner`, `ticket`, `reason`, `mitigation` and `expires` within 90 days |
| POST `/services/{id}/exceptions/{exception}/approve` or `/revoke` | Admin | A different principal approves. Revocation takes effect immediately |

Only assigned, planned and blocked are operator-set task states. Linked changes drive approval, testing and deployment status. Trust and evidence cannot be waived. Exceptions to group, TLS version and lifetime remain visible on the failing rule and never make a gate pass.

### Metadata imports

The standard-library [exchange tool](../tools/exchange.py) reads one JSON document on stdin and writes JSON on stdout. Use approved exports, omit secrets and keep the original evidence in the customer's repository. The tool never calls provider APIs. Example with an authorized build artifact and its actual observation time supplied by the pipeline.

```sh
python3 tools/exchange.py cyclonedx --scope payments-build \
  --observed-at "$OBSERVED_AT" --reference "$BUILD_ID" < bom.json > snapshot.json
```

Submit the resulting object to the inventory route. The same source and scope replace the previous set. Use a stable scope per cluster, account or build. The API accepts up to 2,000 assets per snapshot within a 2 MiB request. An empty or stale registered source is unknown. Declare every required source during onboarding. Unregistered sources do not enter the denominator.

| Format | Input |
|---|---|
| `kubernetes`, `istio` | Lists of Ingress, Gateway, cert-manager Certificate, PeerAuthentication, DestinationRule or VirtualService resources. Secret objects are rejected |
| `cyclonedx` | CycloneDX component lists, including Java dependencies and crypto assets |
| `source` | Python package arrays, Go module arrays, .NET project.assets.json or npm package-lock packages. Package presence alone cannot establish runtime use |
| `aws-kms`, `gcp-kms`, `azure-kv`, `vault` | AWS Keys or KeyMetadata, GCP cryptoKeys list, Azure key list or Vault list response |
| `adcs`, `keyfactor`, `venafi`, `digicert` | Pre-mapped JSON rows with fingerprint, issuer and optional algorithm |
| `hsm`, `ci`, `cmdb` | Metadata rows with kind, name and optional version and algorithm. Use signer or storage for build signing or encryption-at-rest dependencies |

`python3 tools/exchange.py servicenow < portfolio.json` emits draft incident fields with a stable correlation ID. `jira`, `github` and `gitlab` emit draft work items. Use the customer's integration layer to map and deduplicate drafts. These commands neither create tickets nor close them. `python3 tools/exchange.py gate < portfolio.json` is a strict pipeline gate for a freshly fetched portfolio. It exits nonzero for failures, unknowns, incomplete coverage, empty portfolios or a snapshot at least 60 seconds old. Source the snapshot directly from the authenticated API for that job.

## Exercise and verify

1. Create a staging plan as described in the pilot. Pick a kind below. Use a window of up to 24 hours, distinct candidate and recovery references and customer-approved health limits. A second principal approves. The customer controls all deployments and rollback actions.
2. Collect fresh scans and per-path health for the baseline and limited canary. After the canary, restore the baseline in staging and repeat measurement with actual recovery seconds. A failed canary with successful recovery remains blocked. A passing recovery has a 90-day ceiling and depends on fresh matching observations.
3. Register a separate `production` or `prod` service with the same name, technical owner, path IDs, transports, profiles, client versions and mTLS expectations. Use distinct production target IDs. Submit the production plan with `rehearsal_id` pointing to the verified staging change, matching configuration and recovery references, transition and limits covered by the drill. Obtain a separate approval.
4. Repeat the production baseline and canary. After approved rollout, an operator records the deployment reference at `POST /services/{id}/changes/{change}/deploy`. A different administrator from the requester and deployer records `/verify` with fresh scans and measurements. Verification requires a clean service policy and agreement with the canary. If recovery is needed, restore through the customer change process and record `/rollback`. This system cannot issue a deployment command.
5. Retain measurement sources with the exported report. Health inputs are attestations. For Prometheus, provide one successful instant vector with one timestamp within five minutes and one series per `path` and `signal`. Signals are `samples`, `failures`, `p95_ms` and `transaction_ok` (0 or 1). Use `python3 tools/exchange.py prometheus --reference "$RUN_ID" < vector.json` to prepare a stage payload. Add `--recovery` with seconds for rollback.

| Exercise ID | Required transition |
|---|---|
| `hybrid_kex` | New negotiated hybrid `expected_group` approved by policy |
| `certificate_renewal`, `emergency_replacement` | Single replacement leaf while retaining trust and group settings |
| `key_rotation` | New leaf and new public key fingerprint |
| `ca_migration` | Changed presented chain and new issuer matching `expected` |
| `signing_migration` | New observed handshake signature matching `expected` and replacement certificate |
| `algorithm_retirement` | Previously negotiated `component` replaced by an approved `expected` group on all declared paths |
| `library_upgrade` | Fresh inventory at each stage for `component` with the `expected` new version, followed by restoration in staging |

Rollback compares the endpoint, negotiated protocol, cipher, group, trust source, mTLS context, leaf, public key, issuer, presented chain, reported root and signatures as a set of associated observations. Plan separate exercises for compound changes. A report describes the monitored paths only.

## Reading the executive report

Urgent trust failures and missing critical path evidence sort first. The score is a local prioritization heuristic. Criticality contributes up to 25, confidentiality duration 20, open policy exposure 20, public or unresolved reachability 15, shared dependency impact 10 and lead time 10. Each contribution appears in the export.

The current level is calculated for each required service and exercise pair. L1 indicates registration without observed paths, L2 an observed and governed service, L3 an approved plan in progress, L4 a valid recovery drill and L5 a verified production change backed by current staging proof. The latest plan for a kind takes precedence. The production denominator counts required production pairs. Recovery medians use current staging samples. A readiness estimate never counts as demonstrated recovery.

Before wider rollout, rehearse a customer-owned change, check real collector coverage, test restoration of a database backup and agree data retention, access restrictions, scaling limits and alert routing. This release has no native vendor polling, source-code call analysis, writable ticket sync, real-time chat delivery, automatic production execution or multi-tenant authorization.
