-- Keypath Discovery — Production PostgreSQL Schema (v1)
-- Designed for horizontal scalability:
--   * Content-addressed X.509 certificate storage keyed by cert_sha256
--   * Transactional distributed worker queue via FOR UPDATE SKIP LOCKED
--   * Real-time multi-replica SSE fan-out via PostgreSQL LISTEN/NOTIFY
--   * Separate confidentiality and authentication PQC posture tracking
--   * Dual-transport (TCP TLS + QUIC/HTTP/3) parity and drift detection

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------------------
-- 1. Monitored Targets
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS targets (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    hostname              TEXT NOT NULL,
    port                  INTEGER NOT NULL DEFAULT 443 CHECK (port > 0 AND port <= 65535),
    sni                   TEXT NOT NULL DEFAULT '',
    tags                  TEXT[] NOT NULL DEFAULT '{}',
    expected_issuers      TEXT[] NOT NULL DEFAULT '{}',
    enable_tcp            BOOLEAN NOT NULL DEFAULT TRUE,
    enable_quic           BOOLEAN NOT NULL DEFAULT TRUE,
    enable_ct             BOOLEAN NOT NULL DEFAULT TRUE,
    probe_depth           TEXT NOT NULL DEFAULT 'standard' CHECK (probe_depth IN ('standard', 'deep')),
    sample_count          INTEGER NOT NULL DEFAULT 1 CHECK (sample_count >= 1 AND sample_count <= 10),
    scan_interval_seconds INTEGER NOT NULL DEFAULT 3600 CHECK (scan_interval_seconds >= 60),
    next_scan_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_scan_at          TIMESTAMPTZ,
    last_ct_sync_at       TIMESTAMPTZ,
    enabled               BOOLEAN NOT NULL DEFAULT TRUE,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT targets_host_port_sni_uniq UNIQUE (hostname, port, sni)
);

CREATE INDEX IF NOT EXISTS idx_targets_next_scan
    ON targets (next_scan_at)
    WHERE enabled = TRUE;

CREATE INDEX IF NOT EXISTS idx_targets_tags_gin
    ON targets USING GIN (tags);

-- ---------------------------------------------------------------------------
-- 2. Content-Addressed X.509 Certificate Inventory
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS certificates (
    cert_sha256         TEXT PRIMARY KEY,
    spki_sha256         TEXT NOT NULL,
    serial_number       TEXT NOT NULL,
    version             INTEGER NOT NULL,
    subject_cn          TEXT NOT NULL DEFAULT '',
    subject_org         TEXT NOT NULL DEFAULT '',
    subject_ou          TEXT NOT NULL DEFAULT '',
    subject_dn          TEXT NOT NULL DEFAULT '',
    issuer_cn           TEXT NOT NULL DEFAULT '',
    issuer_org          TEXT NOT NULL DEFAULT '',
    issuer_ou           TEXT NOT NULL DEFAULT '',
    issuer_dn           TEXT NOT NULL DEFAULT '',
    not_before          TIMESTAMPTZ NOT NULL,
    not_after           TIMESTAMPTZ NOT NULL,
    lifetime_days       INTEGER NOT NULL,
    validation_level    TEXT NOT NULL DEFAULT 'UNKNOWN',
    pub_key_alg         TEXT NOT NULL,
    pub_key_bits        INTEGER NOT NULL DEFAULT 0,
    pub_key_curve       TEXT NOT NULL DEFAULT '',
    pub_key_pqc         BOOLEAN NOT NULL DEFAULT FALSE,
    sig_alg             TEXT NOT NULL,
    sig_pqc             BOOLEAN NOT NULL DEFAULT FALSE,
    is_ca               BOOLEAN NOT NULL DEFAULT FALSE,
    max_path_len        INTEGER NOT NULL DEFAULT -1,
    san_dns             TEXT[] NOT NULL DEFAULT '{}',
    san_ips             TEXT[] NOT NULL DEFAULT '{}',
    key_usage           TEXT[] NOT NULL DEFAULT '{}',
    ext_key_usage       TEXT[] NOT NULL DEFAULT '{}',
    authority_key_id    TEXT NOT NULL DEFAULT '',
    subject_key_id      TEXT NOT NULL DEFAULT '',
    aia_issuers         TEXT[] NOT NULL DEFAULT '{}',
    ocsp_urls           TEXT[] NOT NULL DEFAULT '{}',
    crl_urls            TEXT[] NOT NULL DEFAULT '{}',
    policy_oids         TEXT[] NOT NULL DEFAULT '{}',
    cab_lifetime_status TEXT NOT NULL DEFAULT 'UNKNOWN',
    embedded_sct_count  INTEGER NOT NULL DEFAULT 0,
    raw_pem             TEXT NOT NULL DEFAULT '',
    first_seen_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_certificates_spki_sha256
    ON certificates (spki_sha256);

CREATE INDEX IF NOT EXISTS idx_certificates_not_after
    ON certificates (not_after);

CREATE INDEX IF NOT EXISTS idx_certificates_issuer_cn
    ON certificates (issuer_cn);

CREATE INDEX IF NOT EXISTS idx_certificates_subject_cn
    ON certificates (subject_cn);

CREATE INDEX IF NOT EXISTS idx_certificates_san_dns_gin
    ON certificates USING GIN (san_dns);

-- ---------------------------------------------------------------------------
-- 3. Scan Runs (Aggregated Dual-Transport + Dual-Plane PQC Assessment)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS scan_runs (
    id                           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id                    UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    trigger_source               TEXT NOT NULL DEFAULT 'manual',
    status                       TEXT NOT NULL DEFAULT 'completed' CHECK (status IN ('running', 'completed', 'failed')),
    started_at                   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at                 TIMESTAMPTZ,
    duration_ms                  INTEGER NOT NULL DEFAULT 0,
    resolved_ips                 TEXT[] NOT NULL DEFAULT '{}',
    alt_svc_header               TEXT NOT NULL DEFAULT '',
    alt_svc_quic_port            INTEGER NOT NULL DEFAULT 0,
    tcp_reachable                BOOLEAN NOT NULL DEFAULT FALSE,
    quic_reachable               BOOLEAN NOT NULL DEFAULT FALSE,
    transport_divergence         BOOLEAN NOT NULL DEFAULT FALSE,
    transport_divergence_reasons TEXT[] NOT NULL DEFAULT '{}',
    multi_issuer_detected        BOOLEAN NOT NULL DEFAULT FALSE,
    observed_issuers             TEXT[] NOT NULL DEFAULT '{}',
    ct_compliant                 BOOLEAN NOT NULL DEFAULT FALSE,
    conf_pqc_status              TEXT NOT NULL DEFAULT 'UNKNOWN',
    conf_pqc_score               INTEGER NOT NULL DEFAULT 0,
    auth_pqc_status              TEXT NOT NULL DEFAULT 'UNKNOWN',
    auth_pqc_score               INTEGER NOT NULL DEFAULT 0,
    overall_pqc_posture          TEXT NOT NULL DEFAULT 'UNKNOWN',
    pqc_assessment_json          JSONB NOT NULL DEFAULT '{}'::jsonb,
    error_message                TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_scan_runs_target_started
    ON scan_runs (target_id, started_at DESC);

CREATE INDEX IF NOT EXISTS idx_scan_runs_posture
    ON scan_runs (overall_pqc_posture, started_at DESC);

-- ---------------------------------------------------------------------------
-- 4. Individual Transport Probes (TCP TLS & QUIC/HTTP/3 per IP/Profile)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS transport_probes (
    id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_run_id            UUID NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    target_id              UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    transport              TEXT NOT NULL CHECK (transport IN ('tcp_tls', 'quic_http3')),
    probe_profile          TEXT NOT NULL DEFAULT 'default',
    remote_ip              TEXT NOT NULL DEFAULT '',
    port                   INTEGER NOT NULL DEFAULT 443,
    reachable              BOOLEAN NOT NULL DEFAULT FALSE,
    handshake_ms           INTEGER NOT NULL DEFAULT 0,
    tls_version            TEXT NOT NULL DEFAULT '',
    cipher_suite           TEXT NOT NULL DEFAULT '',
    cipher_aead_bits       INTEGER NOT NULL DEFAULT 0,
    key_exchange_group     TEXT NOT NULL DEFAULT '',
    key_exchange_is_pqc    BOOLEAN NOT NULL DEFAULT FALSE,
    key_exchange_is_hybrid BOOLEAN NOT NULL DEFAULT FALSE,
    negotiated_alpn        TEXT NOT NULL DEFAULT '',
    hello_retry_request    BOOLEAN NOT NULL DEFAULT FALSE,
    ech_accepted           BOOLEAN NOT NULL DEFAULT FALSE,
    server_sig_scheme      TEXT NOT NULL DEFAULT '',
    server_sig_is_pqc      BOOLEAN NOT NULL DEFAULT FALSE,
    server_sig_source      TEXT NOT NULL DEFAULT '',
    ocsp_stapled           BOOLEAN NOT NULL DEFAULT FALSE,
    ocsp_status            TEXT NOT NULL DEFAULT 'NONE',
    trusted                BOOLEAN NOT NULL DEFAULT FALSE,
    verify_error           TEXT NOT NULL DEFAULT '',
    leaf_cert_sha256       TEXT REFERENCES certificates(cert_sha256),
    chain_sha256_order     TEXT[] NOT NULL DEFAULT '{}',
    chain_analysis_json    JSONB NOT NULL DEFAULT '{}'::jsonb,
    supported_groups_json  JSONB NOT NULL DEFAULT '[]'::jsonb,
    scts_json              JSONB NOT NULL DEFAULT '[]'::jsonb,
    error_message          TEXT NOT NULL DEFAULT '',
    probed_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_transport_probes_scan_run
    ON transport_probes (scan_run_id);

CREATE INDEX IF NOT EXISTS idx_transport_probes_target_transport
    ON transport_probes (target_id, transport, probed_at DESC);

CREATE INDEX IF NOT EXISTS idx_transport_probes_leaf_cert
    ON transport_probes (leaf_cert_sha256);

-- ---------------------------------------------------------------------------
-- 5. Normalized Signed Certificate Timestamps (RFC 6962)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS scan_scts (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_run_id    UUID NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    probe_id       UUID NOT NULL REFERENCES transport_probes(id) ON DELETE CASCADE,
    cert_sha256    TEXT NOT NULL REFERENCES certificates(cert_sha256),
    source         TEXT NOT NULL CHECK (source IN ('x509_embedded', 'tls_extension', 'ocsp_stapled')),
    version        INTEGER NOT NULL DEFAULT 1,
    log_id_base64  TEXT NOT NULL,
    log_name       TEXT NOT NULL DEFAULT 'Unknown CT Log',
    log_operator   TEXT NOT NULL DEFAULT 'Unknown',
    sct_timestamp  TIMESTAMPTZ NOT NULL,
    signature_alg  TEXT NOT NULL DEFAULT '',
    recognized_log BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_scan_scts_scan_run
    ON scan_scts (scan_run_id);

CREATE INDEX IF NOT EXISTS idx_scan_scts_cert
    ON scan_scts (cert_sha256);

-- ---------------------------------------------------------------------------
-- 6. Drift, Rotation, Multi-Issuer & PQC Regression Events
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS drift_events (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id            UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    scan_run_id          UUID NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    event_type           TEXT NOT NULL,
    severity             TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    title                TEXT NOT NULL,
    description          TEXT NOT NULL,
    previous_cert_sha256 TEXT NOT NULL DEFAULT '',
    current_cert_sha256  TEXT NOT NULL DEFAULT '',
    previous_spki_sha256 TEXT NOT NULL DEFAULT '',
    current_spki_sha256  TEXT NOT NULL DEFAULT '',
    details_json         JSONB NOT NULL DEFAULT '{}'::jsonb,
    acknowledged         BOOLEAN NOT NULL DEFAULT FALSE,
    detected_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_drift_events_target_detected
    ON drift_events (target_id, detected_at DESC);

CREATE INDEX IF NOT EXISTS idx_drift_events_unacked
    ON drift_events (severity, detected_at DESC)
    WHERE acknowledged = FALSE;

-- ---------------------------------------------------------------------------
-- 7. Active Certificate Transparency Log Monitor Entries
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ct_log_entries (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id         UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    domain_queried    TEXT NOT NULL,
    ct_entry_id       BIGINT NOT NULL,
    issuer_ca_id      BIGINT NOT NULL DEFAULT 0,
    issuer_name       TEXT NOT NULL DEFAULT '',
    common_name       TEXT NOT NULL DEFAULT '',
    name_values       TEXT[] NOT NULL DEFAULT '{}',
    serial_number     TEXT NOT NULL DEFAULT '',
    not_before        TIMESTAMPTZ,
    not_after         TIMESTAMPTZ,
    entry_timestamp   TIMESTAMPTZ,
    unexpected_issuer BOOLEAN NOT NULL DEFAULT FALSE,
    discovered_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ct_log_entries_target_entry_uniq UNIQUE (target_id, ct_entry_id)
);

CREATE INDEX IF NOT EXISTS idx_ct_log_entries_target_ts
    ON ct_log_entries (target_id, entry_timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_ct_log_entries_unexpected
    ON ct_log_entries (target_id, discovered_at DESC)
    WHERE unexpected_issuer = TRUE;

-- ---------------------------------------------------------------------------
-- 8. Distributed PostgreSQL Job Queue (FOR UPDATE SKIP LOCKED)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS scan_jobs (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id    UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    job_type     TEXT NOT NULL DEFAULT 'endpoint_scan' CHECK (job_type IN ('endpoint_scan', 'ct_sync')),
    status       TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'completed', 'failed')),
    priority     INTEGER NOT NULL DEFAULT 0,
    attempts     INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    run_after    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    locked_by    TEXT NOT NULL DEFAULT '',
    locked_until TIMESTAMPTZ,
    last_error   TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scan_jobs_claim
    ON scan_jobs (priority DESC, run_after ASC)
    WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS idx_scan_jobs_running_lease
    ON scan_jobs (locked_until)
    WHERE status = 'running';

-- ---------------------------------------------------------------------------
-- 9. PostgreSQL LISTEN/NOTIFY Triggers for Real-Time Multi-Replica SSE
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION notify_keypath_event() RETURNS TRIGGER AS $$
DECLARE
    payload JSONB;
BEGIN
    IF TG_TABLE_NAME = 'scan_runs' THEN
        payload := jsonb_build_object(
            'type', 'scan_completed',
            'scan_run_id', NEW.id,
            'target_id', NEW.target_id,
            'status', NEW.status,
            'overall_pqc_posture', NEW.overall_pqc_posture,
            'conf_pqc_status', NEW.conf_pqc_status,
            'auth_pqc_status', NEW.auth_pqc_status,
            'transport_divergence', NEW.transport_divergence,
            'multi_issuer_detected', NEW.multi_issuer_detected,
            'timestamp', COALESCE(NEW.completed_at, NOW())
        );
    ELSIF TG_TABLE_NAME = 'drift_events' THEN
        payload := jsonb_build_object(
            'type', 'drift_detected',
            'event_id', NEW.id,
            'target_id', NEW.target_id,
            'scan_run_id', NEW.scan_run_id,
            'event_type', NEW.event_type,
            'severity', NEW.severity,
            'title', NEW.title,
            'timestamp', NEW.detected_at
        );
    END IF;
    PERFORM pg_notify('keypath_events', payload::text);
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_notify_scan_completed ON scan_runs;
CREATE TRIGGER trg_notify_scan_completed
    AFTER INSERT OR UPDATE OF status ON scan_runs
    FOR EACH ROW
    WHEN (NEW.status IN ('completed', 'failed'))
    EXECUTE FUNCTION notify_keypath_event();

DROP TRIGGER IF EXISTS trg_notify_drift_event ON drift_events;
CREATE TRIGGER trg_notify_drift_event
    AFTER INSERT ON drift_events
    FOR EACH ROW
    EXECUTE FUNCTION notify_keypath_event();
