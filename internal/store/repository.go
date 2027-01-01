package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

// ErrNotFound is returned when a requested entity does not exist.
var ErrConflict = errors.New("revision conflict")
var ErrLease = errors.New("worker claim expired or superseded")
var ErrNotFound = errors.New("record not found")

// CertificateFilter narrows certificate inventory queries.
type CertificateFilter struct {
	Query        string
	Issuer       string
	ExpiringDays int
	PQCOnly      bool
	IncludeCA    bool
	Limit        int
}

// Repository defines the persistence, distributed queue, Enterprise PKI, and pub/sub contract.
type Repository interface {
	Migrate(ctx context.Context) error
	Ping(ctx context.Context) error
	Close()

	// Enterprise Private PKI CA Bundles & Zero-Secret mTLS Profiles
	CreateCABundle(ctx context.Context, b domain.CABundle) (domain.CABundle, error)
	GetCABundle(ctx context.Context, id uuid.UUID) (domain.CABundle, error)
	ListCABundles(ctx context.Context) ([]domain.CABundle, error)
	DeleteCABundle(ctx context.Context, id uuid.UUID) error

	CreateMTLSProfile(ctx context.Context, p domain.MTLSProfile) (domain.MTLSProfile, error)
	GetMTLSProfile(ctx context.Context, id uuid.UUID) (domain.MTLSProfile, error)
	ListMTLSProfiles(ctx context.Context) ([]domain.MTLSProfile, error)
	DeleteMTLSProfile(ctx context.Context, id uuid.UUID) error

	History(ctx context.Context, id uuid.UUID) ([]domain.Evaluation, error)
	RecordEvaluation(ctx context.Context, e domain.Evaluation) error
	Revision(ctx context.Context, id uuid.UUID, n int) (domain.Service, error)
	AppendService(ctx context.Context, v domain.Service) error
	ListServices(ctx context.Context) ([]domain.Service, error)

	// Targets
	CreateTarget(ctx context.Context, t domain.Target) (domain.Target, error)
	GetTarget(ctx context.Context, id uuid.UUID) (domain.Target, error)
	GetTargetByHostPort(ctx context.Context, hostname string, port int, sni string) (domain.Target, error)
	ListTargets(ctx context.Context) ([]domain.Target, error)
	UpdateTarget(ctx context.Context, t domain.Target) (domain.Target, error)
	DeleteTarget(ctx context.Context, id uuid.UUID) error

	// Scans & Certificates
	SaveScanRun(ctx context.Context, run *domain.ScanRun) error
	GetScanRun(ctx context.Context, id uuid.UUID) (*domain.ScanRun, error)
	LatestAt(ctx context.Context, origin Origin) (*domain.ScanRun, error)
	GetLatestScanRun(ctx context.Context, targetID uuid.UUID) (*domain.ScanRun, error)
	ListScanRuns(ctx context.Context, targetID uuid.UUID, limit int) ([]domain.ScanRun, error)
	ListAllLatestScanRuns(ctx context.Context) ([]*domain.ScanRun, error)

	ListCertificates(ctx context.Context, filter CertificateFilter) ([]domain.CertificateRecord, error)
	GetCertificate(ctx context.Context, certSHA256 string) (domain.CertificateRecord, error)
	ListCertificatesBySPKI(ctx context.Context, spkiSHA256 string) ([]domain.CertificateRecord, error)

	// Drift Events
	SaveDriftEvents(ctx context.Context, events []domain.DriftEvent) error
	ListDriftEvents(ctx context.Context, targetID *uuid.UUID, unackedOnly bool, limit int) ([]domain.DriftEvent, error)
	AcknowledgeDriftEvent(ctx context.Context, id uuid.UUID) error

	// Certificate Transparency Monitor
	UpsertCTLogEntries(ctx context.Context, targetID uuid.UUID, entries []domain.CTLogEntry) (int, error)
	ListCTLogEntries(ctx context.Context, targetID uuid.UUID, unexpectedOnly bool, limit int) ([]domain.CTLogEntry, error)

	// Distributed Worker Job Queue
	EnqueueJob(ctx context.Context, targetID uuid.UUID, jobType domain.JobType, priority int) (domain.ScanJob, error)
	EnqueueDueScans(ctx context.Context) (int, error)
	ClaimNextJob(ctx context.Context, workerID string, leaseDuration time.Duration) (*domain.ScanJob, error)
	ExtendJobLease(ctx context.Context, job domain.ScanJob, lease time.Duration) error
	FinishJob(ctx context.Context, job domain.ScanJob, run *domain.ScanRun, entries []domain.CTLogEntry, alerts map[int64]domain.DriftEvent) error
	FailJob(ctx context.Context, job domain.ScanJob, reason string) error

	// Fleet Overview, Blast Radius & Real-Time Events
	GetDashboardOverview(ctx context.Context) (domain.DashboardOverview, error)
	GetBlastRadiusReport(ctx context.Context) (domain.BlastRadiusReport, error)
	SubscribeEvents(ctx context.Context) (<-chan string, error)
}
