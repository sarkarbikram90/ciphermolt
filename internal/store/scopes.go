package store

import (
	"context"
	"errors"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

// Origin is the collector scope. Select the newest run in that scope before
// filtering by client/endpoint: a vanished endpoint must not look healthy.
type Origin struct {
	TargetID      uuid.UUID
	Region, Route string
}

func (s *PostgresStore) LatestAt(ctx context.Context, o Origin) (*domain.ScanRun, error) {
	var id uuid.UUID
	err := s.pool.QueryRow(ctx, `SELECT r.id FROM scan_runs r WHERE r.target_id=$1 AND (
   ($2='' AND $3='') OR EXISTS (
     SELECT 1 FROM transport_probes p WHERE p.scan_run_id=r.id AND ($2='' OR p.probe_region=$2) AND ($3='' OR p.probe_route=$3))
   OR (NOT EXISTS (SELECT 1 FROM transport_probes p WHERE p.scan_run_id=r.id)
    AND ($2='' OR COALESCE(r.pqc_assessment_json->>'region','') IN ('',$2))
    AND ($3='' OR COALESCE(r.pqc_assessment_json->>'route','') IN ('',$3))))
 ORDER BY started_at DESC,id DESC LIMIT 1`, o.TargetID, o.Region, o.Route).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return s.GetScanRun(ctx, id)
}

func (m *MemoryStore) LatestAt(_ context.Context, o Origin) (*domain.ScanRun, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var best *domain.ScanRun
	for _, r := range m.scans {
		if r.TargetID != o.TargetID || best != nil && (r.StartedAt.Before(best.StartedAt) || r.StartedAt.Equal(best.StartedAt) && r.ID.String() <= best.ID.String()) {
			continue
		}
		if len(r.Probes) == 0 {
			a := r.PQCAssessment
			if (o.Region == "" || a.Region == "" || a.Region == o.Region) && (o.Route == "" || a.Route == "" || a.Route == o.Route) {
				best = r
			}
		}
		for _, p := range r.Probes {
			if (o.Region == "" || o.Region == p.Region) && (o.Route == "" || o.Route == p.Route) {
				best = r
				break
			}
		}
	}
	if best == nil {
		return nil, ErrNotFound
	}
	v := *best
	return &v, nil
}
