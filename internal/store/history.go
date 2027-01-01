package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

func (s *PostgresStore) Revision(ctx context.Context, id uuid.UUID, n int) (domain.Service, error) {
	var v domain.Service
	err := s.pool.QueryRow(ctx, `SELECT document FROM service_versions WHERE service_id=$1 AND revision=$2`, id, n).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return v, err
}
func (m *MemoryStore) Revision(_ context.Context, id uuid.UUID, n int) (domain.Service, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var v domain.Service
	if n <= 0 || n > len(m.services[id]) {
		return v, ErrNotFound
	}
	err := json.Unmarshal(m.services[id][n-1], &v)
	return v, err
}

func (m *MemoryStore) History(_ context.Context, id uuid.UUID) ([]domain.Evaluation, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Clone(m.history[id]), nil
}
func (s *PostgresStore) History(ctx context.Context, id uuid.UUID) ([]domain.Evaluation, error) {
	rows, err := s.pool.Query(ctx, `SELECT document FROM service_evaluations WHERE service_id=$1 ORDER BY evaluated_at DESC LIMIT 100`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[domain.Evaluation])
}

func changed(e, prior domain.Evaluation) bool {
	return e.At.After(prior.At) && (e.Revision != prior.Revision || !slices.Equal(e.Findings, prior.Findings))
}

func (m *MemoryStore) RecordEvaluation(_ context.Context, e domain.Evaluation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.history[e.ServiceID]
	if len(m.services[e.ServiceID]) != e.Revision || len(list) > 0 && !changed(e, list[0]) {
		return nil
	}
	m.history[e.ServiceID] = append([]domain.Evaluation{e}, list...)
	return nil
}

func (s *PostgresStore) RecordEvaluation(ctx context.Context, e domain.Evaluation) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var revision int
	if err = tx.QueryRow(ctx, `SELECT revision FROM service_versions WHERE service_id=$1 ORDER BY revision DESC LIMIT 1 FOR UPDATE`, e.ServiceID).Scan(&revision); err != nil || revision != e.Revision {
		return err
	}
	var prior domain.Evaluation
	err = tx.QueryRow(ctx, `SELECT document FROM service_evaluations WHERE service_id=$1 ORDER BY evaluated_at DESC LIMIT 1`, e.ServiceID).Scan(&prior)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if !changed(e, prior) {
		return nil
	}
	if _, err = tx.Exec(ctx, `INSERT INTO service_evaluations(service_id,revision,evaluated_at,document) VALUES($1,$2,$3,$4)`, e.ServiceID, e.Revision, e.At, e); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
