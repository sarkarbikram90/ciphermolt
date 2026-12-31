-- One append per action. Concurrent writers compete for the next revision.
CREATE TABLE IF NOT EXISTS service_versions (
 service_id UUID NOT NULL,
 revision BIGINT NOT NULL CHECK (revision > 0),
 document JSONB NOT NULL,
 PRIMARY KEY(service_id, revision)
);

ALTER TABLE transport_probes
 ADD COLUMN IF NOT EXISTS probe_region TEXT NOT NULL DEFAULT '',
 ADD COLUMN IF NOT EXISTS probe_route TEXT NOT NULL DEFAULT '',
 ADD COLUMN IF NOT EXISTS client_version TEXT NOT NULL DEFAULT '',
 ADD COLUMN IF NOT EXISTS require_mtls BOOLEAN NOT NULL DEFAULT false;
