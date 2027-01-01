-- Keep retired endpoints and their audit trail. A never-used endpoint may
-- still be deleted. Restrict database cascades even outside the API.
DO $$
DECLARE rel text;
BEGIN
  FOREACH rel IN ARRAY ARRAY['scan_runs','transport_probes','drift_events','ct_log_entries','scan_jobs'] LOOP
    IF EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = rel::regclass AND conname = rel || '_target_id_fkey' AND confdeltype = 'c') THEN
      EXECUTE format('ALTER TABLE %I DROP CONSTRAINT %I, ADD FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE RESTRICT', rel, rel || '_target_id_fkey');
    END IF;
  END LOOP;
  FOREACH rel IN ARRAY ARRAY['ca_bundle','mtls_profile'] LOOP
    IF EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'targets'::regclass AND conname = 'targets_' || rel || '_id_fkey' AND confdeltype = 'n') THEN
      EXECUTE format('ALTER TABLE targets DROP CONSTRAINT %I, ADD FOREIGN KEY (%I) REFERENCES %I(id) ON DELETE RESTRICT', 'targets_' || rel || '_id_fkey', rel || '_id', rel || 's');
    END IF;
  END LOOP;
END $$;

CREATE TABLE IF NOT EXISTS service_targets (
  service_id uuid NOT NULL,
  target_id uuid NOT NULL REFERENCES targets(id) ON DELETE RESTRICT,
  PRIMARY KEY(service_id,target_id)
);
INSERT INTO service_targets
 SELECT DISTINCT v.service_id, t.id
 FROM service_versions v CROSS JOIN LATERAL jsonb_array_elements(NULLIF(v.document->'paths','null')) p
 JOIN targets t ON t.id::text = p->>'target_id'
 WHERE v.revision=1 ON CONFLICT DO NOTHING;
CREATE INDEX IF NOT EXISTS scope_run_idx ON transport_probes(scan_run_id,probe_region,probe_route);
CREATE INDEX IF NOT EXISTS service_targets_target_idx ON service_targets(target_id);

-- Revision and decision history can be appended through the application only.
CREATE OR REPLACE FUNCTION deny_history_edits() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'Evidence history is append-only';
END $$;
CREATE OR REPLACE TRIGGER immutable_revisions BEFORE UPDATE OR DELETE ON service_versions
 FOR EACH ROW EXECUTE FUNCTION deny_history_edits();

CREATE TABLE IF NOT EXISTS service_evaluations (
 service_id uuid NOT NULL,
 revision bigint NOT NULL,
 evaluated_at timestamptz NOT NULL,
 document jsonb NOT NULL,
 PRIMARY KEY(service_id,evaluated_at),
 FOREIGN KEY(service_id,revision) REFERENCES service_versions(service_id,revision)
);
CREATE OR REPLACE TRIGGER immutable_evaluations BEFORE UPDATE OR DELETE ON service_evaluations
 FOR EACH ROW EXECUTE FUNCTION deny_history_edits();
