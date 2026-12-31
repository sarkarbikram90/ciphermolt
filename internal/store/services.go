package store

import (
	"context"
	"encoding/json"
	"sort"

	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

// AppendService never overwrites the evidence an approver saw.
func (s *PostgresStore) AppendService(ctx context.Context, v domain.Service) error {
	doc, err := json.Marshal(v)
	if err != nil {
		return err
	}
	row, err := s.pool.Exec(ctx, `INSERT INTO service_versions(service_id,revision,document)
 SELECT $1,$2,$3 WHERE $2::bigint = 1 + (SELECT COALESCE(max(revision),0) FROM service_versions WHERE service_id=$1)
 ON CONFLICT DO NOTHING`, v.ID, v.Revision, doc)
	if err != nil {
		return err
	}
	if row.RowsAffected() != 1 {
		return ErrConflict
	}
	return nil
}
func (s *PostgresStore) ListServices(ctx context.Context) ([]domain.Service, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT ON(service_id) document FROM service_versions ORDER BY service_id,revision DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Service{}
	for rows.Next() {
		var v domain.Service
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
func (m *MemoryStore) AppendService(_ context.Context, v domain.Service) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v.Revision != len(m.services[v.ID])+1 {
		return ErrConflict
	}
	doc, err := json.Marshal(v)
	if err != nil {
		return err
	}
	m.services[v.ID] = append(m.services[v.ID], doc)
	return nil
}
func (m *MemoryStore) ListServices(_ context.Context) ([]domain.Service, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []domain.Service{}
	for _, versions := range m.services {
		var v domain.Service
		if err := json.Unmarshal(versions[len(versions)-1], &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID.String() < out[j].ID.String() })
	return out, nil
}
