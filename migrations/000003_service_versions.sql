-- One append per action. Concurrent writers compete for the next revision.
CREATE TABLE IF NOT EXISTS service_versions (
 service_id UUID NOT NULL,
 revision BIGINT NOT NULL CHECK (revision > 0),
 document JSONB NOT NULL,
 PRIMARY KEY(service_id, revision)
);
