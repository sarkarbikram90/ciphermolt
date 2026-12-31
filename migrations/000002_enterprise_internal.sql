-- Keypath Discovery — Enterprise Internal Crypto-Agility Migration (v2)
-- Adds:
--   * Custom Enterprise Root/Intermediate CA Bundles (Private PKI trust)
--   * Zero-Secret mTLS Client-Certificate Profiles (file/env key references)
--   * Internal vs Public exposure mode, STARTTLS/SSH protocol support, Owner/Environment/Criticality
--   * Crypto-Agility Score & Grade per scan run
--   * mTLS CertificateRequest & SSH KEX telemetry on transport_probes

-- ---------------------------------------------------------------------------
-- 1. Enterprise Custom CA Bundles (Private PKI Roots & Intermediates)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ca_bundles (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    pem_bundle  TEXT NOT NULL,
    cert_count  INTEGER NOT NULL DEFAULT 0,
    subjects    TEXT[] NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ---------------------------------------------------------------------------
-- 2. Zero-Secret mTLS Client Certificate Profiles
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS mtls_profiles (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    cert_source TEXT NOT NULL, -- file:/path/to/client.crt or env:VAR_NAME
    key_source  TEXT NOT NULL, -- file:/path/to/client.key or env:VAR_NAME (never exposed via API)
    subject_cn  TEXT NOT NULL DEFAULT '',
    issuer_cn   TEXT NOT NULL DEFAULT '',
    not_after   TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ---------------------------------------------------------------------------
-- 3. Extend Targets for Internal Enterprise & Multi-Protocol Discovery
-- ---------------------------------------------------------------------------
ALTER TABLE targets
    ADD COLUMN IF NOT EXISTS exposure        TEXT NOT NULL DEFAULT 'public'
        CHECK (exposure IN ('public', 'internal')),
    ADD COLUMN IF NOT EXISTS protocol        TEXT NOT NULL DEFAULT 'tls'
        CHECK (protocol IN ('tls', 'postgres', 'smtp', 'ldap', 'mysql', 'ssh')),
    ADD COLUMN IF NOT EXISTS ca_bundle_id    UUID REFERENCES ca_bundles(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS mtls_profile_id UUID REFERENCES mtls_profiles(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS owner_team      TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS environment     TEXT NOT NULL DEFAULT 'production',
    ADD COLUMN IF NOT EXISTS criticality     TEXT NOT NULL DEFAULT 'medium'
        CHECK (criticality IN ('low', 'medium', 'high', 'critical'));

CREATE INDEX IF NOT EXISTS idx_targets_exposure_env
    ON targets (exposure, environment);

CREATE INDEX IF NOT EXISTS idx_targets_owner_team
    ON targets (owner_team)
    WHERE owner_team <> '';

-- ---------------------------------------------------------------------------
-- 4. Extend Scan Runs with Crypto-Agility Score & Context
-- ---------------------------------------------------------------------------
ALTER TABLE scan_runs
    ADD COLUMN IF NOT EXISTS exposure                TEXT NOT NULL DEFAULT 'public',
    ADD COLUMN IF NOT EXISTS protocol                TEXT NOT NULL DEFAULT 'tls',
    ADD COLUMN IF NOT EXISTS agility_score           INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS agility_grade           TEXT NOT NULL DEFAULT 'UNKNOWN',
    ADD COLUMN IF NOT EXISTS agility_assessment_json JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS idx_scan_runs_agility
    ON scan_runs (agility_score, started_at DESC);

-- ---------------------------------------------------------------------------
-- 5. Extend Transport Probes for STARTTLS, SSH & mTLS Telemetry
-- ---------------------------------------------------------------------------
ALTER TABLE transport_probes
    DROP CONSTRAINT IF EXISTS transport_probes_transport_check;

ALTER TABLE transport_probes
    ADD CONSTRAINT transport_probes_transport_check
        CHECK (transport IN ('tcp_tls', 'quic_http3', 'starttls_postgres', 'starttls_smtp', 'starttls_ldap', 'starttls_mysql', 'ssh'));

ALTER TABLE transport_probes
    ADD COLUMN IF NOT EXISTS starttls_supported  BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS trust_source        TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS mtls_requested      BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS mtls_required       BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS mtls_authenticated  BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS mtls_details_json   JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS ssh_details_json    JSONB NOT NULL DEFAULT '{}'::jsonb;
