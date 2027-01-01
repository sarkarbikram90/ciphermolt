package store

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
	"github.com/sarkarbikram90/keypath-discovery/internal/scanner"
)

// MemoryStore is a thread-safe in-memory implementation of Repository for unit/HTTP tests
// and zero-dependency local previews. Production deployments use PostgresStore.
type MemoryStore struct {
	mu           sync.RWMutex
	history      map[uuid.UUID][]domain.Evaluation
	services     map[uuid.UUID][][]byte
	caBundles    map[uuid.UUID]domain.CABundle
	mtlsProfiles map[uuid.UUID]domain.MTLSProfile
	targets      map[uuid.UUID]domain.Target
	certs        map[string]domain.CertificateRecord
	scans        map[uuid.UUID]*domain.ScanRun
	drift        map[uuid.UUID]domain.DriftEvent
	ctEntries    map[uuid.UUID]map[int64]domain.CTLogEntry
	jobs         map[uuid.UUID]domain.ScanJob
	subscribers  map[chan string]struct{}
}

// NewMemoryStore initializes an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		history:      make(map[uuid.UUID][]domain.Evaluation),
		services:     make(map[uuid.UUID][][]byte),
		caBundles:    make(map[uuid.UUID]domain.CABundle),
		mtlsProfiles: make(map[uuid.UUID]domain.MTLSProfile),
		targets:      make(map[uuid.UUID]domain.Target),
		certs:        make(map[string]domain.CertificateRecord),
		scans:        make(map[uuid.UUID]*domain.ScanRun),
		drift:        make(map[uuid.UUID]domain.DriftEvent),
		ctEntries:    make(map[uuid.UUID]map[int64]domain.CTLogEntry),
		jobs:         make(map[uuid.UUID]domain.ScanJob),
		subscribers:  make(map[chan string]struct{}),
	}
}

func (m *MemoryStore) Migrate(context.Context) error { return nil }
func (m *MemoryStore) Ping(context.Context) error    { return nil }
func (m *MemoryStore) Close()                        {}

func (m *MemoryStore) broadcast(payload map[string]any) {
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	msg := string(b)
	for ch := range m.subscribers {
		select {
		case ch <- msg:
		default:
		}
	}
}

// ---------------------------------------------------------------------------
// Enterprise CA Bundles & mTLS Profiles
// ---------------------------------------------------------------------------

func (m *MemoryStore) CreateCABundle(_ context.Context, b domain.CABundle) (domain.CABundle, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	name := strings.TrimSpace(b.Name)
	for _, existing := range m.caBundles {
		if strings.EqualFold(existing.Name, name) {
			return domain.CABundle{}, fmt.Errorf("CA bundle %q already exists", name)
		}
	}
	if b.ID == uuid.Nil {
		b.ID = uuid.New()
	}
	now := time.Now().UTC()
	b.Name = name
	b.CreatedAt = now
	b.UpdatedAt = now
	m.caBundles[b.ID] = b
	return b, nil
}

func (m *MemoryStore) GetCABundle(_ context.Context, id uuid.UUID) (domain.CABundle, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	b, ok := m.caBundles[id]
	if !ok {
		return domain.CABundle{}, ErrNotFound
	}
	return b, nil
}

func (m *MemoryStore) ListCABundles(_ context.Context) ([]domain.CABundle, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]domain.CABundle, 0, len(m.caBundles))
	for _, b := range m.caBundles {
		b.PEMBundle = "" // Omit raw PEM from list views
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *MemoryStore) DeleteCABundle(_ context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.caBundles[id]; !ok {
		return ErrNotFound
	}
	for _, t := range m.targets {
		if t.CABundleID != nil && *t.CABundleID == id {
			return ErrConflict
		}
	}
	delete(m.caBundles, id)
	return nil
}

func (m *MemoryStore) CreateMTLSProfile(_ context.Context, p domain.MTLSProfile) (domain.MTLSProfile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	name := strings.TrimSpace(p.Name)
	for _, existing := range m.mtlsProfiles {
		if strings.EqualFold(existing.Name, name) {
			return domain.MTLSProfile{}, fmt.Errorf("mTLS profile %q already exists", name)
		}
	}
	if p.ID == uuid.Nil {
		p.ID = uuid.New()
	}
	now := time.Now().UTC()
	p.Name = name
	p.CertSourceRedacted = scanner.RedactSource(p.CertSource)
	p.KeySourceID = scanner.RedactSource(p.KeySource)
	p.CreatedAt = now
	p.UpdatedAt = now
	m.mtlsProfiles[p.ID] = p
	return p, nil
}

func (m *MemoryStore) GetMTLSProfile(_ context.Context, id uuid.UUID) (domain.MTLSProfile, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.mtlsProfiles[id]
	if !ok {
		return domain.MTLSProfile{}, ErrNotFound
	}
	return p, nil
}

func (m *MemoryStore) ListMTLSProfiles(_ context.Context) ([]domain.MTLSProfile, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]domain.MTLSProfile, 0, len(m.mtlsProfiles))
	for _, p := range m.mtlsProfiles {
		p.CertSourceRedacted = scanner.RedactSource(p.CertSource)
		p.KeySourceID = scanner.RedactSource(p.KeySource)
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *MemoryStore) DeleteMTLSProfile(_ context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.mtlsProfiles[id]; !ok {
		return ErrNotFound
	}
	for _, t := range m.targets {
		if t.MTLSProfileID != nil && *t.MTLSProfileID == id {
			return ErrConflict
		}
	}
	delete(m.mtlsProfiles, id)
	return nil
}

// ---------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------

func (m *MemoryStore) CreateTarget(_ context.Context, t domain.Target) (domain.Target, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	t.Hostname = strings.ToLower(strings.TrimSpace(t.Hostname))
	t.SNI = strings.ToLower(strings.TrimSpace(t.SNI))
	normalizeTargetDefaults(&t)

	for _, existing := range m.targets {
		if existing.Hostname == t.Hostname && existing.Port == t.Port && existing.SNI == t.SNI {
			return domain.Target{}, fmt.Errorf("target %s:%d already exists", t.Hostname, t.Port)
		}
	}
	now := time.Now().UTC()
	t.CreatedAt = now
	t.UpdatedAt = now
	if t.NextScanAt.IsZero() {
		t.NextScanAt = now
	}
	m.targets[t.ID] = t
	return t, nil
}

func (m *MemoryStore) GetTarget(_ context.Context, id uuid.UUID) (domain.Target, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.targets[id]
	if !ok {
		return domain.Target{}, ErrNotFound
	}
	t.LatestScan = m.latestSummaryLocked(t.ID)
	return t, nil
}

func (m *MemoryStore) GetTargetByHostPort(_ context.Context, hostname string, port int, sni string) (domain.Target, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	h := strings.ToLower(strings.TrimSpace(hostname))
	s := strings.ToLower(strings.TrimSpace(sni))
	for _, t := range m.targets {
		if t.Hostname == h && t.Port == port && t.SNI == s {
			t.LatestScan = m.latestSummaryLocked(t.ID)
			return t, nil
		}
	}
	return domain.Target{}, ErrNotFound
}

func (m *MemoryStore) ListTargets(_ context.Context) ([]domain.Target, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]domain.Target, 0, len(m.targets))
	for _, t := range m.targets {
		t.LatestScan = m.latestSummaryLocked(t.ID)
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateTarget(_ context.Context, t domain.Target) (domain.Target, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.targets[t.ID]
	if !ok {
		return domain.Target{}, ErrNotFound
	}
	if !existing.UpdatedAt.Equal(t.UpdatedAt) {
		return domain.Target{}, ErrConflict
	}
	normalizeTargetDefaults(&t)
	existing.Exposure = t.Exposure
	existing.Protocol = t.Protocol
	existing.CABundleID = t.CABundleID
	existing.MTLSProfileID = t.MTLSProfileID
	existing.OwnerTeam = t.OwnerTeam
	existing.Environment = t.Environment
	existing.Criticality = t.Criticality
	existing.Tags = t.Tags
	existing.ExpectedIssuers = t.ExpectedIssuers
	existing.EnableTCP = t.EnableTCP
	existing.EnableQUIC = t.EnableQUIC
	existing.EnableCT = t.EnableCT
	existing.ProbeDepth = t.ProbeDepth
	existing.SampleCount = t.SampleCount
	existing.ScanIntervalSeconds = t.ScanIntervalSeconds
	existing.Enabled = t.Enabled
	existing.UpdatedAt = time.Now().UTC()
	m.targets[t.ID] = existing
	return existing, nil
}

func (m *MemoryStore) DeleteTarget(_ context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.targets[id]; !ok {
		return ErrNotFound
	}
	for _, r := range m.scans {
		if r.TargetID == id {
			return ErrConflict
		}
	}
	for _, r := range m.drift {
		if r.TargetID == id {
			return ErrConflict
		}
	}
	for _, r := range m.jobs {
		if r.TargetID == id {
			return ErrConflict
		}
	}
	if len(m.ctEntries[id]) != 0 {
		return ErrConflict
	}
	for _, versions := range m.services {
		var v domain.Service
		if err := json.Unmarshal(versions[0], &v); err != nil {
			return err
		}
		for _, p := range v.Paths {
			if p.TargetID == id {
				return ErrConflict
			}
		}
	}
	delete(m.targets, id)
	return nil
}

func (m *MemoryStore) latestSummaryLocked(targetID uuid.UUID) *domain.ScanSummary {
	var best *domain.ScanRun
	for _, sr := range m.scans {
		if sr.TargetID == targetID {
			if best == nil || sr.StartedAt.After(best.StartedAt) {
				best = sr
			}
		}
	}
	if best == nil {
		return nil
	}
	primaryKEX := best.PQCAssessment.Confidentiality.QUICNegotiatedGroup
	if primaryKEX == "" {
		primaryKEX = best.PQCAssessment.Confidentiality.TCPNegotiatedGroup
	}
	var leafNotAfter *time.Time
	for _, p := range best.Probes {
		if p.Reachable && p.LeafCertSHA256 != "" {
			if c, ok := m.certs[p.LeafCertSHA256]; ok {
				t := c.NotAfter
				leafNotAfter = &t
				break
			}
		}
	}
	return &domain.ScanSummary{
		ScanRunID:           best.ID,
		StartedAt:           best.StartedAt,
		CompletedAt:         best.CompletedAt,
		TCPReachable:        best.TCPReachable,
		QUICReachable:       best.QUICReachable,
		TransportDivergence: best.TransportDivergence,
		MultiIssuerDetected: best.MultiIssuerDetected,
		CTCompliant:         best.CTCompliant,
		ConfPQCStatus:       best.PQCAssessment.Confidentiality.Status,
		ConfPQCScore:        best.PQCAssessment.Confidentiality.Score,
		AuthPQCStatus:       best.PQCAssessment.Authentication.Status,
		AuthPQCScore:        best.PQCAssessment.Authentication.Score,
		AgilityScore:        best.AgilityAssessment.Score,
		AgilityGrade:        best.AgilityAssessment.Grade,
		OverallPQCPosture:   best.PQCAssessment.OverallPosture,
		ObservedIssuers:     best.ObservedIssuers,
		PrimaryKEX:          primaryKEX,
		LeafNotAfter:        leafNotAfter,
	}
}

func (m *MemoryStore) SaveScanRun(_ context.Context, run *domain.ScanRun) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.saveScanLocked(run)
}
func (m *MemoryStore) saveScanLocked(run *domain.ScanRun) error {
	for _, c := range run.Certificates {
		if existing, ok := m.certs[c.CertSHA256]; ok {
			c.FirstSeenAt = existing.FirstSeenAt
		}
		m.certs[c.CertSHA256] = c
	}

	copied := *run
	m.scans[run.ID] = &copied

	for _, ev := range run.DriftEvents {
		m.drift[ev.ID] = ev
		m.broadcast(map[string]any{
			"type":       "drift_detected",
			"event_id":   ev.ID,
			"target_id":  ev.TargetID,
			"event_type": ev.EventType,
			"severity":   ev.Severity,
			"title":      ev.Title,
			"timestamp":  ev.DetectedAt,
		})
	}

	if t, ok := m.targets[run.TargetID]; ok {
		now := time.Now().UTC()
		t.LastScanAt = &now
		t.NextScanAt = now.Add(time.Duration(t.ScanIntervalSeconds) * time.Second)
		m.targets[run.TargetID] = t
	}

	m.broadcast(map[string]any{
		"type":                "scan_completed",
		"scan_run_id":         run.ID,
		"target_id":           run.TargetID,
		"status":              run.Status,
		"overall_pqc_posture": run.PQCAssessment.OverallPosture,
		"agility_score":       run.AgilityAssessment.Score,
		"timestamp":           time.Now().UTC(),
	})
	return nil
}

func (m *MemoryStore) GetScanRun(_ context.Context, id uuid.UUID) (*domain.ScanRun, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	sr, ok := m.scans[id]
	if !ok {
		return nil, ErrNotFound
	}
	copied := *sr
	return &copied, nil
}

func (m *MemoryStore) GetLatestScanRun(_ context.Context, targetID uuid.UUID) (*domain.ScanRun, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var best *domain.ScanRun
	for _, sr := range m.scans {
		if sr.TargetID == targetID {
			if best == nil || sr.StartedAt.After(best.StartedAt) {
				best = sr
			}
		}
	}
	if best == nil {
		return nil, ErrNotFound
	}
	copied := *best
	return &copied, nil
}

func (m *MemoryStore) ListScanRuns(_ context.Context, targetID uuid.UUID, limit int) ([]domain.ScanRun, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 {
		limit = 25
	}
	var out []domain.ScanRun
	for _, sr := range m.scans {
		if sr.TargetID == targetID {
			out = append(out, *sr)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	if out == nil {
		out = []domain.ScanRun{}
	}
	return out, nil
}

func (m *MemoryStore) ListAllLatestScanRuns(_ context.Context) ([]*domain.ScanRun, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	bestByTarget := make(map[uuid.UUID]*domain.ScanRun)
	for _, sr := range m.scans {
		if prev, ok := bestByTarget[sr.TargetID]; !ok || sr.StartedAt.After(prev.StartedAt) {
			copied := *sr
			bestByTarget[sr.TargetID] = &copied
		}
	}
	out := make([]*domain.ScanRun, 0, len(bestByTarget))
	for _, sr := range bestByTarget {
		out = append(out, sr)
	}
	return out, nil
}

func (m *MemoryStore) ListCertificates(_ context.Context, filter CertificateFilter) ([]domain.CertificateRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	q := strings.ToLower(strings.TrimSpace(filter.Query))
	iss := strings.ToLower(strings.TrimSpace(filter.Issuer))
	now := time.Now().UTC()

	var out []domain.CertificateRecord
	for _, c := range m.certs {
		if !filter.IncludeCA && c.IsCA {
			continue
		}
		if filter.PQCOnly && !c.PubKeyPQC && !c.SigPQC {
			continue
		}
		if filter.ExpiringDays > 0 && c.NotAfter.After(now.Add(time.Duration(filter.ExpiringDays)*24*time.Hour)) {
			continue
		}
		if iss != "" && !strings.Contains(strings.ToLower(c.IssuerCN+" "+c.IssuerOrg), iss) {
			continue
		}
		if q != "" {
			haystack := strings.ToLower(c.SubjectCN + " " + c.IssuerCN + " " + c.CertSHA256 + " " + c.SPKISHA256 + " " + strings.Join(c.SANDNS, " "))
			if !strings.Contains(haystack, q) {
				continue
			}
		}
		c.DaysRemaining = int(c.NotAfter.Sub(now).Hours() / 24)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NotAfter.Before(out[j].NotAfter) })
	if filter.Limit > 0 && len(out) > filter.Limit {
		out = out[:filter.Limit]
	}
	if out == nil {
		out = []domain.CertificateRecord{}
	}
	return out, nil
}

func (m *MemoryStore) GetCertificate(_ context.Context, certSHA256 string) (domain.CertificateRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.certs[strings.ToLower(certSHA256)]
	if !ok {
		return domain.CertificateRecord{}, ErrNotFound
	}
	c.DaysRemaining = int(time.Until(c.NotAfter).Hours() / 24)
	return c, nil
}

func (m *MemoryStore) ListCertificatesBySPKI(_ context.Context, spkiSHA256 string) ([]domain.CertificateRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	target := strings.ToLower(spkiSHA256)
	var out []domain.CertificateRecord
	for _, c := range m.certs {
		if strings.ToLower(c.SPKISHA256) == target {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FirstSeenAt.After(out[j].FirstSeenAt) })
	if out == nil {
		out = []domain.CertificateRecord{}
	}
	return out, nil
}

func (m *MemoryStore) SaveDriftEvents(_ context.Context, events []domain.DriftEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ev := range events {
		if ev.ID == uuid.Nil {
			ev.ID = uuid.New()
		}
		m.drift[ev.ID] = ev
	}
	return nil
}

func (m *MemoryStore) ListDriftEvents(_ context.Context, targetID *uuid.UUID, unackedOnly bool, limit int) ([]domain.DriftEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 {
		limit = 100
	}
	var out []domain.DriftEvent
	for _, ev := range m.drift {
		if targetID != nil && ev.TargetID != *targetID {
			continue
		}
		if unackedOnly && ev.Acknowledged {
			continue
		}
		out = append(out, ev)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DetectedAt.After(out[j].DetectedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	if out == nil {
		out = []domain.DriftEvent{}
	}
	return out, nil
}

func (m *MemoryStore) AcknowledgeDriftEvent(_ context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ev, ok := m.drift[id]
	if !ok {
		return ErrNotFound
	}
	ev.Acknowledged = true
	m.drift[id] = ev
	return nil
}

func (m *MemoryStore) UpsertCTLogEntries(_ context.Context, targetID uuid.UUID, entries []domain.CTLogEntry) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.saveCTLocked(targetID, entries, nil)
}
func (m *MemoryStore) saveCTLocked(targetID uuid.UUID, entries []domain.CTLogEntry, alerts map[int64]domain.DriftEvent) (int, error) {
	if _, ok := m.ctEntries[targetID]; !ok {
		m.ctEntries[targetID] = make(map[int64]domain.CTLogEntry)
	}
	added := 0
	for _, e := range entries {
		if _, exists := m.ctEntries[targetID][e.CTEntryID]; !exists {
			m.ctEntries[targetID][e.CTEntryID] = e
			if ev, ok := alerts[e.CTEntryID]; ok {
				m.drift[ev.ID] = ev
				m.broadcast(map[string]any{"type": "drift_detected", "event_id": ev.ID})
			}
			added++
		}
	}
	if t, ok := m.targets[targetID]; ok {
		now := time.Now().UTC()
		t.LastCTSyncAt = &now
		m.targets[targetID] = t
	}
	return added, nil
}

func (m *MemoryStore) ListCTLogEntries(_ context.Context, targetID uuid.UUID, unexpectedOnly bool, limit int) ([]domain.CTLogEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 {
		limit = 100
	}
	var out []domain.CTLogEntry
	for _, e := range m.ctEntries[targetID] {
		if unexpectedOnly && !e.UnexpectedIssuer {
			continue
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CTEntryID > out[j].CTEntryID })
	if len(out) > limit {
		out = out[:limit]
	}
	if out == nil {
		out = []domain.CTLogEntry{}
	}
	return out, nil
}

func (m *MemoryStore) EnqueueJob(_ context.Context, targetID uuid.UUID, jobType domain.JobType, priority int) (domain.ScanJob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	job := domain.ScanJob{
		ID:          uuid.New(),
		TargetID:    targetID,
		JobType:     jobType,
		Status:      domain.JobStatusPending,
		Priority:    priority,
		MaxAttempts: 3,
		RunAfter:    now,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	m.jobs[job.ID] = job
	return job, nil
}

func (m *MemoryStore) EnqueueDueScans(_ context.Context) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	added := 0
	for _, t := range m.targets {
		if !t.Enabled || t.NextScanAt.After(now) {
			continue
		}
		busy := false
		for _, j := range m.jobs {
			if j.TargetID == t.ID && j.JobType == domain.JobTypeEndpointScan && (j.Status == domain.JobStatusPending || j.Status == domain.JobStatusRunning) {
				busy = true
				break
			}
		}
		if !busy {
			job := domain.ScanJob{
				ID:          uuid.New(),
				TargetID:    t.ID,
				JobType:     domain.JobTypeEndpointScan,
				Status:      domain.JobStatusPending,
				MaxAttempts: 3,
				RunAfter:    now,
				CreatedAt:   now,
				UpdatedAt:   now,
			}
			m.jobs[job.ID] = job
			added++
		}
	}
	return added, nil
}

func (m *MemoryStore) ClaimNextJob(_ context.Context, workerID string, leaseDuration time.Duration) (*domain.ScanJob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	var candidate *domain.ScanJob
	for _, j := range m.jobs {
		if j.Status == domain.JobStatusRunning && j.LockedUntil != nil && j.LockedUntil.Before(now) {
			j.Status = domain.JobStatusPending
			j.LockedBy = ""
			j.LockedUntil = nil
			m.jobs[j.ID] = j
		}
		if j.Status == domain.JobStatusPending && !j.RunAfter.After(now) {
			if candidate == nil || j.Priority > candidate.Priority || (j.Priority == candidate.Priority && j.CreatedAt.Before(candidate.CreatedAt)) {
				cp := j
				candidate = &cp
			}
		}
	}
	if candidate == nil {
		return nil, nil
	}
	lease := now.Add(leaseDuration)
	candidate.Status = domain.JobStatusRunning
	candidate.LockedBy = workerID
	candidate.LockedUntil = &lease
	candidate.Attempts++
	candidate.UpdatedAt = now
	m.jobs[candidate.ID] = *candidate
	return candidate, nil
}

func (m *MemoryStore) checkClaim(j domain.ScanJob) bool {
	old := m.jobs[j.ID]
	return old.Status == domain.JobStatusRunning && old.LockedBy == j.LockedBy && old.Attempts == j.Attempts && old.TargetID == j.TargetID && old.JobType == j.JobType && old.LockedUntil != nil && old.LockedUntil.After(time.Now())
}
func (m *MemoryStore) ExtendJobLease(_ context.Context, j domain.ScanJob, lease time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.checkClaim(j) {
		return ErrLease
	}
	until := time.Now().UTC().Add(lease)
	j.LockedUntil = &until
	m.jobs[j.ID] = j
	return nil
}
func (m *MemoryStore) FinishJob(_ context.Context, j domain.ScanJob, run *domain.ScanRun, entries []domain.CTLogEntry, alerts map[int64]domain.DriftEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.checkClaim(j) {
		return ErrLease
	}
	if run != nil {
		if j.TargetID != run.TargetID || j.JobType != domain.JobTypeEndpointScan {
			return ErrConflict
		}
		if err := m.saveScanLocked(run); err != nil {
			return err
		}
	} else if j.JobType == domain.JobTypeCTSync && entries != nil {
		if _, err := m.saveCTLocked(j.TargetID, entries, alerts); err != nil {
			return err
		}
	}
	j.Status = domain.JobStatusCompleted
	j.LockedUntil = nil
	j.UpdatedAt = time.Now().UTC()
	m.jobs[j.ID] = j
	return nil
}
func (m *MemoryStore) FailJob(_ context.Context, j domain.ScanJob, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.checkClaim(j) {
		return ErrLease
	}
	j.LastError = reason
	j.LockedBy = ""
	j.LockedUntil = nil
	j.UpdatedAt = time.Now().UTC()
	if j.Attempts >= j.MaxAttempts {
		j.Status = domain.JobStatusFailed
	} else {
		j.Status = domain.JobStatusPending
		j.RunAfter = j.UpdatedAt.Add(time.Duration(j.Attempts*30) * time.Second)
	}
	m.jobs[j.ID] = j
	return nil
}

func (m *MemoryStore) GetDashboardOverview(_ context.Context) (domain.DashboardOverview, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	ov := domain.DashboardOverview{
		TotalTargets:             len(m.targets),
		PostureBreakdown:         map[string]int{},
		ConfidentialityBreakdown: map[string]int{},
		AuthenticationBreakdown:  map[string]int{},
		IssuerDistribution:       map[string]int{},
		KeyAlgorithmDistribution: map[string]int{},
		ProtocolDistribution:     map[string]int{},
		RecentDriftEvents:        []domain.DriftEvent{},
	}

	for _, t := range m.targets {
		if t.Exposure == domain.ExposureInternal {
			ov.InternalTargets++
		} else {
			ov.PublicTargets++
		}
		proto := string(t.Protocol)
		if proto == "" {
			proto = "tls"
		}
		ov.ProtocolDistribution[proto]++
	}

	now := time.Now().UTC()
	for _, c := range m.certs {
		if c.IsCA {
			continue
		}
		ov.TotalCertificates++
		if c.NotAfter.Before(now.Add(30 * 24 * time.Hour)) {
			ov.ExpiringWithin30Days++
		}
		iss := c.IssuerCN
		if iss == "" {
			iss = c.IssuerOrg
		}
		ov.IssuerDistribution[iss]++
		alg := c.PubKeyAlg
		if c.PubKeyBits > 0 {
			alg = fmt.Sprintf("%s-%d", c.PubKeyAlg, c.PubKeyBits)
		}
		ov.KeyAlgorithmDistribution[alg]++
	}

	for _, sr := range m.scans {
		if sr.StartedAt.After(now.Add(-24 * time.Hour)) {
			ov.TotalScans24h++
		}
	}

	var latestCount, confSum, authSum, agSum int
	for tid := range m.targets {
		sum := m.latestSummaryLocked(tid)
		t := m.targets[tid]
		if sum == nil || sum.StartedAt.After(now) || !now.Before(sum.StartedAt.Add(t.Criticality.Freshness())) || m.scans[sum.ScanRunID].Status == "failed" {
			ov.UnknownTarget()
			continue
		}
		latestCount++
		confSum += sum.ConfPQCScore
		authSum += sum.AuthPQCScore
		agSum += sum.AgilityScore
		if sum.QUICReachable {
			ov.QUICEnabledTargets++
		}
		if sum.TransportDivergence {
			ov.TransportDivergenceCount++
		}
		if sum.MultiIssuerDetected {
			ov.MultiIssuerCount++
		}
		if !sum.CTCompliant && t.Exposure == domain.ExposurePublic && t.Protocol != domain.ProtocolSSH && m.scans[sum.ScanRunID].PQCAssessment.CTStatus != "out_of_scope" {
			ov.CTNonCompliantCount++
		}
		if sum.ConfPQCStatus == domain.ConfPQCHybridDeployed || sum.ConfPQCStatus == domain.ConfPQCQuantumReadyPure {
			ov.HybridPQCCapableTargets++
		}
		ov.PostureBreakdown[string(sum.OverallPQCPosture)]++
		ov.ConfidentialityBreakdown[string(sum.ConfPQCStatus)]++
		ov.AuthenticationBreakdown[string(sum.AuthPQCStatus)]++
	}
	if latestCount > 0 {
		ov.AvgConfidentialityPQCScore = float64(confSum) / float64(latestCount)
		ov.AvgAuthenticationPQCScore = float64(authSum) / float64(latestCount)
		ov.AvgCryptoAgilityScore = float64(agSum) / float64(latestCount)
	}

	for _, ev := range m.drift {
		if !ev.Acknowledged {
			ov.UnacknowledgedDriftEvents++
		}
		ov.RecentDriftEvents = append(ov.RecentDriftEvents, ev)
	}
	sort.Slice(ov.RecentDriftEvents, func(i, j int) bool {
		return ov.RecentDriftEvents[i].DetectedAt.After(ov.RecentDriftEvents[j].DetectedAt)
	})
	if len(ov.RecentDriftEvents) > 15 {
		ov.RecentDriftEvents = ov.RecentDriftEvents[:15]
	}

	return ov, nil
}

func (m *MemoryStore) GetBlastRadiusReport(ctx context.Context) (domain.BlastRadiusReport, error) {
	targets, err := m.ListTargets(ctx)
	if err != nil {
		return domain.BlastRadiusReport{}, err
	}
	return ComputeBlastRadiusReport(targets), nil
}

func (m *MemoryStore) SubscribeEvents(ctx context.Context) (<-chan string, error) {
	ch := make(chan string, 32)
	m.mu.Lock()
	m.subscribers[ch] = struct{}{}
	m.mu.Unlock()

	go func() {
		<-ctx.Done()
		m.mu.Lock()
		delete(m.subscribers, ch)
		m.mu.Unlock()
		close(ch)
	}()
	return ch, nil
}
