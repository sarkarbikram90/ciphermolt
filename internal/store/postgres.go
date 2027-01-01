package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
	"github.com/sarkarbikram90/keypath-discovery/internal/scanner"
	"github.com/sarkarbikram90/keypath-discovery/migrations"
)

// PostgresStore implements Repository backed by PostgreSQL 16+ via pgxpool.
type PostgresStore struct {
	pool   *pgxpool.Pool
	dbURL  string
	logger *slog.Logger
}

// NewPostgresStore creates a pooled PostgreSQL connection ready for multi-replica workloads.
func NewPostgresStore(ctx context.Context, dbURL string, minConns, maxConns int32, logger *slog.Logger) (*PostgresStore, error) {
	cfg, err := pgxpool.ParseConfig(dbURL)
	if err != nil {
		return nil, fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	if maxConns > 0 {
		cfg.MaxConns = maxConns
	}
	if minConns > 0 {
		cfg.MinConns = minConns
	}
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnIdleTime = 5 * time.Minute
	cfg.HealthCheckPeriod = 30 * time.Second

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}

	if logger == nil {
		logger = slog.Default()
	}
	return &PostgresStore{
		pool:   pool,
		dbURL:  dbURL,
		logger: logger,
	}, nil
}

func (s *PostgresStore) Migrate(ctx context.Context) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(7790400351)"); err != nil {
		return err
	}
	for idx, sqlStmt := range migrations.All() {
		if _, err := tx.Exec(ctx, sqlStmt); err != nil {
			return fmt.Errorf("apply postgres migration #%d: %w", idx+1, err)
		}
	}
	return tx.Commit(ctx)
}

func (s *PostgresStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

func (s *PostgresStore) Close() {
	s.pool.Close()
}

// ---------------------------------------------------------------------------
// Enterprise Private PKI CA Bundles
// ---------------------------------------------------------------------------

func (s *PostgresStore) CreateCABundle(ctx context.Context, b domain.CABundle) (domain.CABundle, error) {
	if b.ID == uuid.Nil {
		b.ID = uuid.New()
	}
	now := time.Now().UTC()
	err := s.pool.QueryRow(ctx, `
		INSERT INTO ca_bundles (id, name, description, pem_bundle, cert_count, subjects, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
		RETURNING id, name, description, pem_bundle, cert_count, subjects, created_at, updated_at
	`, b.ID, strings.TrimSpace(b.Name), b.Description, b.PEMBundle, b.CertCount, nonNilStrSlice(b.Subjects), now).Scan(
		&b.ID, &b.Name, &b.Description, &b.PEMBundle, &b.CertCount, &b.Subjects, &b.CreatedAt, &b.UpdatedAt,
	)
	return b, err
}

func (s *PostgresStore) GetCABundle(ctx context.Context, id uuid.UUID) (domain.CABundle, error) {
	var b domain.CABundle
	err := s.pool.QueryRow(ctx, `
		SELECT id, name, description, pem_bundle, cert_count, subjects, created_at, updated_at
		FROM ca_bundles WHERE id = $1
	`, id).Scan(&b.ID, &b.Name, &b.Description, &b.PEMBundle, &b.CertCount, &b.Subjects, &b.CreatedAt, &b.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.CABundle{}, ErrNotFound
	}
	return b, err
}

func (s *PostgresStore) ListCABundles(ctx context.Context) ([]domain.CABundle, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, description, cert_count, subjects, created_at, updated_at
		FROM ca_bundles ORDER BY name ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.CABundle
	for rows.Next() {
		var b domain.CABundle
		if err := rows.Scan(&b.ID, &b.Name, &b.Description, &b.CertCount, &b.Subjects, &b.CreatedAt, &b.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	if out == nil {
		out = []domain.CABundle{}
	}
	return out, rows.Err()
}

func (s *PostgresStore) DeleteCABundle(ctx context.Context, id uuid.UUID) error {
	ct, err := s.pool.Exec(ctx, `DELETE FROM ca_bundles WHERE id = $1`, id)
	var fk *pgconn.PgError
	if errors.As(err, &fk) && (fk.Code == "23503" || fk.Code == "23001") {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------------------------------------------------------------------------
// Zero-Secret mTLS Profiles
// ---------------------------------------------------------------------------

func (s *PostgresStore) CreateMTLSProfile(ctx context.Context, p domain.MTLSProfile) (domain.MTLSProfile, error) {
	if p.ID == uuid.Nil {
		p.ID = uuid.New()
	}
	now := time.Now().UTC()
	err := s.pool.QueryRow(ctx, `
		INSERT INTO mtls_profiles (id, name, description, cert_source, key_source, subject_cn, issuer_cn, not_after, created_at, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9)
		RETURNING id, name, description, cert_source, key_source, subject_cn, issuer_cn, not_after, created_at, updated_at
	`, p.ID, strings.TrimSpace(p.Name), p.Description, p.CertSource, p.KeySource, p.SubjectCN, p.IssuerCN, p.NotAfter, now).Scan(
		&p.ID, &p.Name, &p.Description, &p.CertSource, &p.KeySource, &p.SubjectCN, &p.IssuerCN, &p.NotAfter, &p.CreatedAt, &p.UpdatedAt,
	)
	p.CertSourceRedacted = scanner.RedactSource(p.CertSource)
	p.KeySourceID = scanner.RedactSource(p.KeySource)
	return p, err
}

func (s *PostgresStore) GetMTLSProfile(ctx context.Context, id uuid.UUID) (domain.MTLSProfile, error) {
	var p domain.MTLSProfile
	err := s.pool.QueryRow(ctx, `
		SELECT id, name, description, cert_source, key_source, subject_cn, issuer_cn, not_after, created_at, updated_at
		FROM mtls_profiles WHERE id = $1
	`, id).Scan(&p.ID, &p.Name, &p.Description, &p.CertSource, &p.KeySource, &p.SubjectCN, &p.IssuerCN, &p.NotAfter, &p.CreatedAt, &p.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.MTLSProfile{}, ErrNotFound
	}
	p.CertSourceRedacted = scanner.RedactSource(p.CertSource)
	p.KeySourceID = scanner.RedactSource(p.KeySource)
	return p, err
}

func (s *PostgresStore) ListMTLSProfiles(ctx context.Context) ([]domain.MTLSProfile, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, description, cert_source, key_source, subject_cn, issuer_cn, not_after, created_at, updated_at
		FROM mtls_profiles ORDER BY name ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.MTLSProfile
	for rows.Next() {
		var p domain.MTLSProfile
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.CertSource, &p.KeySource, &p.SubjectCN, &p.IssuerCN, &p.NotAfter, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		p.CertSourceRedacted = scanner.RedactSource(p.CertSource)
		p.KeySourceID = scanner.RedactSource(p.KeySource)
		out = append(out, p)
	}
	if out == nil {
		out = []domain.MTLSProfile{}
	}
	return out, rows.Err()
}

func (s *PostgresStore) DeleteMTLSProfile(ctx context.Context, id uuid.UUID) error {
	ct, err := s.pool.Exec(ctx, `DELETE FROM mtls_profiles WHERE id = $1`, id)
	var fk *pgconn.PgError
	if errors.As(err, &fk) && (fk.Code == "23503" || fk.Code == "23001") {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------

const targetCols = `
	id, hostname, port, sni, exposure, protocol, ca_bundle_id, mtls_profile_id,
	owner_team, environment, criticality, tags, expected_issuers,
	enable_tcp, enable_quic, enable_ct, probe_depth, sample_count,
	scan_interval_seconds, next_scan_at, last_scan_at, last_ct_sync_at,
	enabled, created_at, updated_at
`

func scanTargetRow(row pgx.Row) (domain.Target, error) {
	var t domain.Target
	err := row.Scan(
		&t.ID, &t.Hostname, &t.Port, &t.SNI, &t.Exposure, &t.Protocol, &t.CABundleID, &t.MTLSProfileID,
		&t.OwnerTeam, &t.Environment, &t.Criticality, &t.Tags, &t.ExpectedIssuers,
		&t.EnableTCP, &t.EnableQUIC, &t.EnableCT, &t.ProbeDepth, &t.SampleCount,
		&t.ScanIntervalSeconds, &t.NextScanAt, &t.LastScanAt, &t.LastCTSyncAt,
		&t.Enabled, &t.CreatedAt, &t.UpdatedAt,
	)
	return t, err
}

func normalizeTargetDefaults(t *domain.Target) {
	if t.ID == uuid.Nil {
		t.ID = uuid.New()
	}
	if t.Exposure == "" {
		t.Exposure = domain.ExposurePublic
	}
	if t.Protocol == "" {
		t.Protocol = domain.ProtocolTLS
	}
	if t.Port <= 0 {
		t.Port = 443
	}
	if t.Environment == "" {
		t.Environment = "production"
	}
	if t.Criticality == "" {
		t.Criticality = domain.CriticalityMedium
	}
	if t.ProbeDepth == "" {
		t.ProbeDepth = domain.ProbeDepthStandard
	}
	if t.SampleCount <= 0 {
		t.SampleCount = 1
	}
	if t.ScanIntervalSeconds < 60 {
		t.ScanIntervalSeconds = t.Criticality.Interval()
	}
	if t.Tags == nil {
		t.Tags = []string{}
	}
	if t.ExpectedIssuers == nil {
		t.ExpectedIssuers = []string{}
	}
	if t.Exposure == domain.ExposureInternal {
		t.EnableCT = false
	}
}

func (s *PostgresStore) CreateTarget(ctx context.Context, t domain.Target) (domain.Target, error) {
	normalizeTargetDefaults(&t)
	now := time.Now().UTC()
	if t.NextScanAt.IsZero() {
		t.NextScanAt = now
	}

	row := s.pool.QueryRow(ctx, `
		INSERT INTO targets (
			id, hostname, port, sni, exposure, protocol, ca_bundle_id, mtls_profile_id,
			owner_team, environment, criticality, tags, expected_issuers,
			enable_tcp, enable_quic, enable_ct, probe_depth, sample_count,
			scan_interval_seconds, next_scan_at, enabled, created_at, updated_at
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,
			$9,$10,$11,$12,$13,
			$14,$15,$16,$17,$18,
			$19,$20,$21,$22,$22
		)
		RETURNING `+targetCols,
		t.ID, strings.ToLower(strings.TrimSpace(t.Hostname)), t.Port, strings.ToLower(strings.TrimSpace(t.SNI)),
		string(t.Exposure), string(t.Protocol), t.CABundleID, t.MTLSProfileID,
		strings.TrimSpace(t.OwnerTeam), strings.TrimSpace(t.Environment), string(t.Criticality),
		t.Tags, t.ExpectedIssuers,
		t.EnableTCP, t.EnableQUIC, t.EnableCT, string(t.ProbeDepth), t.SampleCount,
		t.ScanIntervalSeconds, t.NextScanAt, t.Enabled, now,
	)
	return scanTargetRow(row)
}

func (s *PostgresStore) GetTarget(ctx context.Context, id uuid.UUID) (domain.Target, error) {
	t, err := scanTargetRow(s.pool.QueryRow(ctx, `SELECT `+targetCols+` FROM targets WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Target{}, ErrNotFound
	}
	if err != nil {
		return domain.Target{}, err
	}
	if latest, err := s.getLatestSummary(ctx, t.ID); err == nil {
		t.LatestScan = latest
	}
	return t, nil
}

func (s *PostgresStore) GetTargetByHostPort(ctx context.Context, hostname string, port int, sni string) (domain.Target, error) {
	t, err := scanTargetRow(s.pool.QueryRow(ctx,
		`SELECT `+targetCols+` FROM targets WHERE hostname = $1 AND port = $2 AND sni = $3`,
		strings.ToLower(strings.TrimSpace(hostname)), port, strings.ToLower(strings.TrimSpace(sni)),
	))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Target{}, ErrNotFound
	}
	return t, err
}

func (s *PostgresStore) ListTargets(ctx context.Context) ([]domain.Target, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+targetCols+` FROM targets ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var targets []domain.Target
	for rows.Next() {
		t, err := scanTargetRow(rows)
		if err != nil {
			return nil, err
		}
		targets = append(targets, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for i := range targets {
		if summary, err := s.getLatestSummary(ctx, targets[i].ID); err == nil {
			targets[i].LatestScan = summary
		}
	}
	if targets == nil {
		targets = []domain.Target{}
	}
	return targets, nil
}

func (s *PostgresStore) UpdateTarget(ctx context.Context, t domain.Target) (domain.Target, error) {
	normalizeTargetDefaults(&t)
	row := s.pool.QueryRow(ctx, `
		UPDATE targets SET
			exposure = $2,
			protocol = $3,
			ca_bundle_id = $4,
			mtls_profile_id = $5,
			owner_team = $6,
			environment = $7,
			criticality = $8,
			tags = $9,
			expected_issuers = $10,
			enable_tcp = $11,
			enable_quic = $12,
			enable_ct = $13,
			probe_depth = $14,
			sample_count = $15,
			scan_interval_seconds = $16,
			enabled = $17,
 updated_at = GREATEST(clock_timestamp(),updated_at+interval '1 microsecond')
 WHERE id=$1 AND updated_at=$18
		RETURNING `+targetCols,
		t.ID, string(t.Exposure), string(t.Protocol), t.CABundleID, t.MTLSProfileID,
		strings.TrimSpace(t.OwnerTeam), strings.TrimSpace(t.Environment), string(t.Criticality),
		t.Tags, t.ExpectedIssuers,
		t.EnableTCP, t.EnableQUIC, t.EnableCT, string(t.ProbeDepth), t.SampleCount,
		t.ScanIntervalSeconds, t.Enabled, t.UpdatedAt,
	)
	updated, err := scanTargetRow(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Target{}, ErrConflict
	}
	return updated, err
}

func (s *PostgresStore) DeleteTarget(ctx context.Context, id uuid.UUID) error {
	ct, err := s.pool.Exec(ctx, `DELETE FROM targets WHERE id = $1`, id)
	var fk *pgconn.PgError
	if errors.As(err, &fk) && (fk.Code == "23503" || fk.Code == "23001") {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) getLatestSummary(ctx context.Context, targetID uuid.UUID) (*domain.ScanSummary, error) {
	var sum domain.ScanSummary
	var pqcJSON []byte
	err := s.pool.QueryRow(ctx, `
		SELECT id, started_at, completed_at, tcp_reachable, quic_reachable,
			transport_divergence, multi_issuer_detected, ct_compliant,
			conf_pqc_status, conf_pqc_score, auth_pqc_status, auth_pqc_score,
			agility_score, agility_grade,
			overall_pqc_posture, observed_issuers, pqc_assessment_json
		FROM scan_runs
		WHERE target_id = $1
		ORDER BY started_at DESC
		LIMIT 1
	`, targetID).Scan(
		&sum.ScanRunID, &sum.StartedAt, &sum.CompletedAt, &sum.TCPReachable, &sum.QUICReachable,
		&sum.TransportDivergence, &sum.MultiIssuerDetected, &sum.CTCompliant,
		&sum.ConfPQCStatus, &sum.ConfPQCScore, &sum.AuthPQCStatus, &sum.AuthPQCScore,
		&sum.AgilityScore, &sum.AgilityGrade,
		&sum.OverallPQCPosture, &sum.ObservedIssuers, &pqcJSON,
	)
	if err != nil {
		return nil, err
	}
	var pqc domain.DualPlanePQCAssessment
	if json.Unmarshal(pqcJSON, &pqc) == nil {
		if pqc.Confidentiality.QUICNegotiatedGroup != "" {
			sum.PrimaryKEX = pqc.Confidentiality.QUICNegotiatedGroup
		} else {
			sum.PrimaryKEX = pqc.Confidentiality.TCPNegotiatedGroup
		}
	}
	var leafNotAfter *time.Time
	_ = s.pool.QueryRow(ctx, `
		SELECT c.not_after
		FROM transport_probes tp
		JOIN certificates c ON c.cert_sha256 = tp.leaf_cert_sha256
		WHERE tp.scan_run_id = $1 AND tp.reachable = TRUE
		ORDER BY tp.probed_at ASC
		LIMIT 1
	`, sum.ScanRunID).Scan(&leafNotAfter)
	sum.LeafNotAfter = leafNotAfter
	return &sum, nil
}

// ---------------------------------------------------------------------------
// Scans, Content-Addressed Certificates, Probes, SCTs & Drift
// ---------------------------------------------------------------------------

func (s *PostgresStore) SaveScanRun(ctx context.Context, run *domain.ScanRun) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err = saveScanTx(ctx, tx, run); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func saveScanTx(ctx context.Context, tx pgx.Tx, run *domain.ScanRun) error {
	for _, cert := range run.Certificates {
		if err := upsertCertificateTx(ctx, tx, cert); err != nil {
			return fmt.Errorf("upsert cert %s: %w", cert.CertSHA256, err)
		}
	}

	pqcJSON, err := json.Marshal(run.PQCAssessment)
	if err != nil {
		return fmt.Errorf("marshal pqc assessment: %w", err)
	}
	agilityJSON, err := json.Marshal(run.AgilityAssessment)
	if err != nil {
		return fmt.Errorf("marshal agility assessment: %w", err)
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO scan_runs (
			id, target_id, exposure, protocol, trigger_source, status, started_at, completed_at, duration_ms,
			resolved_ips, alt_svc_header, alt_svc_quic_port,
			tcp_reachable, quic_reachable, transport_divergence, transport_divergence_reasons,
			multi_issuer_detected, observed_issuers, ct_compliant,
			conf_pqc_status, conf_pqc_score, auth_pqc_status, auth_pqc_score,
			agility_score, agility_grade, agility_assessment_json,
			overall_pqc_posture, pqc_assessment_json, error_message
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,$9,
			$10,$11,$12,
			$13,$14,$15,$16,
			$17,$18,$19,
			$20,$21,$22,$23,
			$24,$25,$26,
			$27,$28,$29
		)
	`,
		run.ID, run.TargetID, string(run.Exposure), string(run.Protocol), run.TriggerSource, run.Status, run.StartedAt, run.CompletedAt, run.DurationMS,
		nonNilStrSlice(run.ResolvedIPs), run.AltSvcHeader, run.AltSvcQUICPort,
		run.TCPReachable, run.QUICReachable, run.TransportDivergence, nonNilStrSlice(run.TransportDivergenceReasons),
		run.MultiIssuerDetected, nonNilStrSlice(run.ObservedIssuers), run.CTCompliant,
		string(run.PQCAssessment.Confidentiality.Status), run.PQCAssessment.Confidentiality.Score,
		string(run.PQCAssessment.Authentication.Status), run.PQCAssessment.Authentication.Score,
		run.AgilityAssessment.Score, run.AgilityAssessment.Grade, agilityJSON,
		string(run.PQCAssessment.OverallPosture), pqcJSON, run.ErrorMessage,
	)
	if err != nil {
		return fmt.Errorf("insert scan_run: %w", err)
	}

	for _, p := range run.Probes {
		chainJSON, _ := json.Marshal(p.ChainAnalysis)
		groupsJSON, _ := json.Marshal(p.SupportedGroups)
		sctsJSON, _ := json.Marshal(p.SCTs)
		mtlsJSON := []byte("{}")
		if p.MTLSDetails != nil {
			mtlsJSON, _ = json.Marshal(p.MTLSDetails)
		}
		sshJSON := []byte("{}")
		if p.SSHDetails != nil {
			sshJSON, _ = json.Marshal(p.SSHDetails)
		}

		var leafRef *string
		if p.LeafCertSHA256 != "" {
			v := p.LeafCertSHA256
			leafRef = &v
		}

		_, err = tx.Exec(ctx, `
			INSERT INTO transport_probes (
				id, scan_run_id, target_id, transport, probe_profile, remote_ip, port,
				reachable, handshake_ms, starttls_supported, tls_version, cipher_suite, cipher_aead_bits,
				key_exchange_group, key_exchange_is_pqc, key_exchange_is_hybrid,
				negotiated_alpn, hello_retry_request, ech_accepted,
				server_sig_scheme, server_sig_is_pqc, server_sig_source,
				ocsp_stapled, ocsp_status, trusted, trust_source, verify_error,
				mtls_requested, mtls_required, mtls_authenticated, mtls_details_json, ssh_details_json,
				leaf_cert_sha256, chain_sha256_order, chain_analysis_json,
				supported_groups_json, scts_json, error_message, probed_at, probe_region, probe_route, client_version, require_mtls
			) VALUES (
				$1,$2,$3,$4,$5,$6,$7,
				$8,$9,$10,$11,$12,$13,
				$14,$15,$16,
				$17,$18,$19,
				$20,$21,$22,
				$23,$24,$25,$26,$27,
				$28,$29,$30,$31,$32,
				$33,$34,$35,
				$36,$37,$38,$39,$40,$41,$42,$43
			)
		`,
			p.ID, run.ID, run.TargetID, string(p.Transport), p.ProbeProfile, p.RemoteIP, p.Port,
			p.Reachable, p.HandshakeMS, p.STARTTLSSupported, p.TLSVersion, p.CipherSuite, p.CipherAEADBits,
			p.KeyExchangeGroup, p.KeyExchangeIsPQC, p.KeyExchangeIsHybrid,
			p.NegotiatedALPN, p.HelloRetryRequest, p.ECHAccepted,
			p.ServerSigScheme, p.ServerSigIsPQC, p.ServerSigSource,
			p.OCSPStapled, p.OCSPStatus, p.Trusted, p.TrustSource, p.VerifyError,
			p.MTLSRequested, p.MTLSRequired, p.MTLSAuthenticated, mtlsJSON, sshJSON,
			leafRef, nonNilStrSlice(p.ChainSHA256Order), chainJSON,
			groupsJSON, sctsJSON, p.ErrorMessage, p.ProbedAt, p.Region, p.Route, p.ClientVersion, p.RequireMTLS,
		)
		if err != nil {
			return fmt.Errorf("insert transport_probe: %w", err)
		}

		for _, sct := range p.SCTs {
			sctID := sct.ID
			if sctID == uuid.Nil {
				sctID = uuid.New()
			}
			_, err = tx.Exec(ctx, `
				INSERT INTO scan_scts (
					id, scan_run_id, probe_id, cert_sha256, source, version,
					log_id_base64, log_name, log_operator, sct_timestamp, signature_alg, recognized_log
				) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
			`,
				sctID, run.ID, p.ID, sct.CertSHA256, sct.Source, sct.Version,
				sct.LogIDBase64, sct.LogName, sct.LogOperator, sct.SCTTimestamp, sct.SignatureAlg, sct.RecognizedLog,
			)
			if err != nil {
				return fmt.Errorf("insert scan_sct: %w", err)
			}
		}
	}

	for _, ev := range run.DriftEvents {
		if err := insertDriftEventTx(ctx, tx, ev); err != nil {
			return fmt.Errorf("insert drift_event: %w", err)
		}
	}

	_, err = tx.Exec(ctx, `
		UPDATE targets
		SET last_scan_at = NOW(),
		    next_scan_at = NOW() + make_interval(secs => scan_interval_seconds)
		WHERE id = $1
	`, run.TargetID)
	if err != nil {
		return fmt.Errorf("update target scan timestamps: %w", err)
	}

	return nil
}

func upsertCertificateTx(ctx context.Context, tx pgx.Tx, c domain.CertificateRecord) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO certificates (
			cert_sha256, spki_sha256, serial_number, version,
			subject_cn, subject_org, subject_ou, subject_dn,
			issuer_cn, issuer_org, issuer_ou, issuer_dn,
			not_before, not_after, lifetime_days, validation_level,
			pub_key_alg, pub_key_bits, pub_key_curve, pub_key_pqc,
			sig_alg, sig_pqc, is_ca, max_path_len,
			san_dns, san_ips, key_usage, ext_key_usage,
			authority_key_id, subject_key_id, aia_issuers, ocsp_urls, crl_urls, policy_oids,
			cab_lifetime_status, embedded_sct_count, raw_pem, first_seen_at, last_seen_at
		) VALUES (
			$1,$2,$3,$4,
			$5,$6,$7,$8,
			$9,$10,$11,$12,
			$13,$14,$15,$16,
			$17,$18,$19,$20,
			$21,$22,$23,$24,
			$25,$26,$27,$28,
			$29,$30,$31,$32,$33,$34,
			$35,$36,$37,$38,$39
		)
		ON CONFLICT (cert_sha256) DO UPDATE SET
			last_seen_at = EXCLUDED.last_seen_at,
			embedded_sct_count = GREATEST(certificates.embedded_sct_count, EXCLUDED.embedded_sct_count)
	`,
		c.CertSHA256, c.SPKISHA256, c.SerialNumber, c.Version,
		c.SubjectCN, c.SubjectOrg, c.SubjectOU, c.SubjectDN,
		c.IssuerCN, c.IssuerOrg, c.IssuerOU, c.IssuerDN,
		c.NotBefore, c.NotAfter, c.LifetimeDays, c.ValidationLevel,
		c.PubKeyAlg, c.PubKeyBits, c.PubKeyCurve, c.PubKeyPQC,
		c.SigAlg, c.SigPQC, c.IsCA, c.MaxPathLen,
		nonNilStrSlice(c.SANDNS), nonNilStrSlice(c.SANIPs), nonNilStrSlice(c.KeyUsage), nonNilStrSlice(c.ExtKeyUsage),
		c.AuthorityKeyID, c.SubjectKeyID, nonNilStrSlice(c.AIAIssuers), nonNilStrSlice(c.OCSPURLs), nonNilStrSlice(c.CRLURLs), nonNilStrSlice(c.PolicyOIDs),
		c.CABLifetimeStatus, c.EmbeddedSCTCount, c.RawPEM, c.FirstSeenAt, c.LastSeenAt,
	)
	return err
}

func insertDriftEventTx(ctx context.Context, tx pgx.Tx, ev domain.DriftEvent) error {
	if ev.ID == uuid.Nil {
		ev.ID = uuid.New()
	}
	detailsJSON, _ := json.Marshal(ev.Details)
	_, err := tx.Exec(ctx, `
		INSERT INTO drift_events (
			id, target_id, scan_run_id, event_type, severity, title, description,
			previous_cert_sha256, current_cert_sha256, previous_spki_sha256, current_spki_sha256,
			details_json, acknowledged, detected_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
	`,
		ev.ID, ev.TargetID, ev.ScanRunID, string(ev.EventType), string(ev.Severity), ev.Title, ev.Description,
		ev.PreviousCertSHA256, ev.CurrentCertSHA256, ev.PreviousSPKISHA256, ev.CurrentSPKISHA256,
		detailsJSON, ev.Acknowledged, ev.DetectedAt,
	)
	return err
}

func (s *PostgresStore) GetScanRun(ctx context.Context, id uuid.UUID) (*domain.ScanRun, error) {
	var run domain.ScanRun
	var pqcJSON, agilityJSON []byte
	err := s.pool.QueryRow(ctx, `
		SELECT sr.id, sr.target_id, t.hostname, t.port, sr.exposure, sr.protocol, sr.trigger_source, sr.status,
			sr.started_at, sr.completed_at, sr.duration_ms,
			sr.resolved_ips, sr.alt_svc_header, sr.alt_svc_quic_port,
			sr.tcp_reachable, sr.quic_reachable, sr.transport_divergence, sr.transport_divergence_reasons,
			sr.multi_issuer_detected, sr.observed_issuers, sr.ct_compliant,
			sr.pqc_assessment_json, sr.agility_assessment_json, sr.error_message
		FROM scan_runs sr
		JOIN targets t ON t.id = sr.target_id
		WHERE sr.id = $1
	`, id).Scan(
		&run.ID, &run.TargetID, &run.Hostname, &run.Port, &run.Exposure, &run.Protocol, &run.TriggerSource, &run.Status,
		&run.StartedAt, &run.CompletedAt, &run.DurationMS,
		&run.ResolvedIPs, &run.AltSvcHeader, &run.AltSvcQUICPort,
		&run.TCPReachable, &run.QUICReachable, &run.TransportDivergence, &run.TransportDivergenceReasons,
		&run.MultiIssuerDetected, &run.ObservedIssuers, &run.CTCompliant,
		&pqcJSON, &agilityJSON, &run.ErrorMessage,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(pqcJSON, &run.PQCAssessment)
	_ = json.Unmarshal(agilityJSON, &run.AgilityAssessment)

	if err := s.hydrateScanRunChildren(ctx, &run); err != nil {
		return nil, err
	}
	return &run, nil
}

func (s *PostgresStore) GetLatestScanRun(ctx context.Context, targetID uuid.UUID) (*domain.ScanRun, error) {
	var id uuid.UUID
	err := s.pool.QueryRow(ctx, `
		SELECT id FROM scan_runs WHERE target_id = $1 ORDER BY started_at DESC LIMIT 1
	`, targetID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return s.GetScanRun(ctx, id)
}

func (s *PostgresStore) ListScanRuns(ctx context.Context, targetID uuid.UUID, limit int) ([]domain.ScanRun, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	rows, err := s.pool.Query(ctx, `
		SELECT sr.id, sr.target_id, t.hostname, t.port, sr.exposure, sr.protocol, sr.trigger_source, sr.status,
			sr.started_at, sr.completed_at, sr.duration_ms,
			sr.resolved_ips, sr.alt_svc_header, sr.alt_svc_quic_port,
			sr.tcp_reachable, sr.quic_reachable, sr.transport_divergence, sr.transport_divergence_reasons,
			sr.multi_issuer_detected, sr.observed_issuers, sr.ct_compliant,
			sr.pqc_assessment_json, sr.agility_assessment_json, sr.error_message
		FROM scan_runs sr
		JOIN targets t ON t.id = sr.target_id
		WHERE sr.target_id = $1
		ORDER BY sr.started_at DESC
		LIMIT $2
	`, targetID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var runs []domain.ScanRun
	for rows.Next() {
		var run domain.ScanRun
		var pqcJSON, agilityJSON []byte
		if err := rows.Scan(
			&run.ID, &run.TargetID, &run.Hostname, &run.Port, &run.Exposure, &run.Protocol, &run.TriggerSource, &run.Status,
			&run.StartedAt, &run.CompletedAt, &run.DurationMS,
			&run.ResolvedIPs, &run.AltSvcHeader, &run.AltSvcQUICPort,
			&run.TCPReachable, &run.QUICReachable, &run.TransportDivergence, &run.TransportDivergenceReasons,
			&run.MultiIssuerDetected, &run.ObservedIssuers, &run.CTCompliant,
			&pqcJSON, &agilityJSON, &run.ErrorMessage,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(pqcJSON, &run.PQCAssessment)
		_ = json.Unmarshal(agilityJSON, &run.AgilityAssessment)
		runs = append(runs, run)
	}
	if runs == nil {
		runs = []domain.ScanRun{}
	}
	return runs, rows.Err()
}

func (s *PostgresStore) ListAllLatestScanRuns(ctx context.Context) ([]*domain.ScanRun, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (target_id) id
		FROM scan_runs
		ORDER BY target_id, started_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	out := make([]*domain.ScanRun, 0, len(ids))
	for _, id := range ids {
		run, err := s.GetScanRun(ctx, id)
		if err == nil {
			out = append(out, run)
		}
	}
	return out, nil
}

func (s *PostgresStore) hydrateScanRunChildren(ctx context.Context, run *domain.ScanRun) error {
	rows, err := s.pool.Query(ctx, `
		SELECT id, scan_run_id, target_id, transport, probe_profile, remote_ip, port,
			reachable, handshake_ms, starttls_supported, tls_version, cipher_suite, cipher_aead_bits,
			key_exchange_group, key_exchange_is_pqc, key_exchange_is_hybrid,
			negotiated_alpn, hello_retry_request, ech_accepted,
			server_sig_scheme, server_sig_is_pqc, server_sig_source,
			ocsp_stapled, ocsp_status, trusted, trust_source, verify_error,
			mtls_requested, mtls_required, mtls_authenticated, mtls_details_json, ssh_details_json,
			COALESCE(leaf_cert_sha256, ''), chain_sha256_order, chain_analysis_json,
			supported_groups_json, scts_json, error_message, probed_at, probe_region, probe_route, client_version, require_mtls
		FROM transport_probes
		WHERE scan_run_id = $1
		ORDER BY probe_profile ASC, transport ASC, remote_ip ASC
	`, run.ID)
	if err != nil {
		return err
	}
	defer rows.Close()

	certSHASet := make(map[string]struct{})
	probes := []domain.TransportProbe{}
	for rows.Next() {
		var p domain.TransportProbe
		var chainJSON, groupsJSON, sctsJSON, mtlsJSON, sshJSON []byte
		if err := rows.Scan(
			&p.ID, &p.ScanRunID, &p.TargetID, &p.Transport, &p.ProbeProfile, &p.RemoteIP, &p.Port,
			&p.Reachable, &p.HandshakeMS, &p.STARTTLSSupported, &p.TLSVersion, &p.CipherSuite, &p.CipherAEADBits,
			&p.KeyExchangeGroup, &p.KeyExchangeIsPQC, &p.KeyExchangeIsHybrid,
			&p.NegotiatedALPN, &p.HelloRetryRequest, &p.ECHAccepted,
			&p.ServerSigScheme, &p.ServerSigIsPQC, &p.ServerSigSource,
			&p.OCSPStapled, &p.OCSPStatus, &p.Trusted, &p.TrustSource, &p.VerifyError,
			&p.MTLSRequested, &p.MTLSRequired, &p.MTLSAuthenticated, &mtlsJSON, &sshJSON,
			&p.LeafCertSHA256, &p.ChainSHA256Order, &chainJSON,
			&groupsJSON, &sctsJSON, &p.ErrorMessage, &p.ProbedAt, &p.Region, &p.Route, &p.ClientVersion, &p.RequireMTLS,
		); err != nil {
			return err
		}
		_ = json.Unmarshal(chainJSON, &p.ChainAnalysis)
		_ = json.Unmarshal(groupsJSON, &p.SupportedGroups)
		_ = json.Unmarshal(sctsJSON, &p.SCTs)
		if len(mtlsJSON) > 2 {
			var md domain.MTLSDetails
			if json.Unmarshal(mtlsJSON, &md) == nil && (md.Requested || md.Required) {
				p.MTLSDetails = &md
			}
		}
		if len(sshJSON) > 2 {
			var sd domain.SSHDetails
			if json.Unmarshal(sshJSON, &sd) == nil && sd.ServerBanner != "" {
				p.SSHDetails = &sd
			}
		}
		if p.LeafCertSHA256 != "" {
			certSHASet[p.LeafCertSHA256] = struct{}{}
		}
		for _, sha := range p.ChainSHA256Order {
			certSHASet[sha] = struct{}{}
		}
		probes = append(probes, p)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	run.Probes = probes

	if len(certSHASet) > 0 {
		shas := make([]string, 0, len(certSHASet))
		for k := range certSHASet {
			shas = append(shas, k)
		}
		cRows, err := s.pool.Query(ctx, certSelectSQL+` WHERE cert_sha256 = ANY($1) ORDER BY is_ca ASC, cert_sha256 ASC`, shas)
		if err != nil {
			return err
		}
		defer cRows.Close()
		for cRows.Next() {
			c, err := scanCertRow(cRows)
			if err != nil {
				return err
			}
			run.Certificates = append(run.Certificates, c)
		}
	}

	dRows, err := s.pool.Query(ctx, `
		SELECT d.id, d.target_id, t.hostname, d.scan_run_id, d.event_type, d.severity,
			d.title, d.description, d.previous_cert_sha256, d.current_cert_sha256,
			d.previous_spki_sha256, d.current_spki_sha256, d.details_json, d.acknowledged, d.detected_at
		FROM drift_events d
		JOIN targets t ON t.id = d.target_id
		WHERE d.scan_run_id = $1
		ORDER BY d.detected_at DESC
	`, run.ID)
	if err != nil {
		return err
	}
	defer dRows.Close()
	for dRows.Next() {
		ev, err := scanDriftRow(dRows)
		if err != nil {
			return err
		}
		run.DriftEvents = append(run.DriftEvents, ev)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Certificate Inventory
// ---------------------------------------------------------------------------

const certSelectSQL = `
	SELECT cert_sha256, spki_sha256, serial_number, version,
		subject_cn, subject_org, subject_ou, subject_dn,
		issuer_cn, issuer_org, issuer_ou, issuer_dn,
		not_before, not_after, lifetime_days, validation_level,
		pub_key_alg, pub_key_bits, pub_key_curve, pub_key_pqc,
		sig_alg, sig_pqc, is_ca, max_path_len,
		san_dns, san_ips, key_usage, ext_key_usage,
		authority_key_id, subject_key_id, aia_issuers, ocsp_urls, crl_urls, policy_oids,
		cab_lifetime_status, embedded_sct_count, raw_pem, first_seen_at, last_seen_at
	FROM certificates
`

func scanCertRow(row pgx.Row) (domain.CertificateRecord, error) {
	var c domain.CertificateRecord
	err := row.Scan(
		&c.CertSHA256, &c.SPKISHA256, &c.SerialNumber, &c.Version,
		&c.SubjectCN, &c.SubjectOrg, &c.SubjectOU, &c.SubjectDN,
		&c.IssuerCN, &c.IssuerOrg, &c.IssuerOU, &c.IssuerDN,
		&c.NotBefore, &c.NotAfter, &c.LifetimeDays, &c.ValidationLevel,
		&c.PubKeyAlg, &c.PubKeyBits, &c.PubKeyCurve, &c.PubKeyPQC,
		&c.SigAlg, &c.SigPQC, &c.IsCA, &c.MaxPathLen,
		&c.SANDNS, &c.SANIPs, &c.KeyUsage, &c.ExtKeyUsage,
		&c.AuthorityKeyID, &c.SubjectKeyID, &c.AIAIssuers, &c.OCSPURLs, &c.CRLURLs, &c.PolicyOIDs,
		&c.CABLifetimeStatus, &c.EmbeddedSCTCount, &c.RawPEM, &c.FirstSeenAt, &c.LastSeenAt,
	)
	if err == nil {
		c.DaysRemaining = int(time.Until(c.NotAfter).Hours() / 24)
	}
	return c, err
}

func (s *PostgresStore) ListCertificates(ctx context.Context, filter CertificateFilter) ([]domain.CertificateRecord, error) {
	var where []string
	var args []any
	idx := 1

	if !filter.IncludeCA {
		where = append(where, "is_ca = FALSE")
	}
	if filter.Query != "" {
		where = append(where, fmt.Sprintf("(subject_cn ILIKE $%d OR issuer_cn ILIKE $%d OR cert_sha256 ILIKE $%d OR spki_sha256 ILIKE $%d OR EXISTS (SELECT 1 FROM unnest(san_dns) s WHERE s ILIKE $%d))", idx, idx, idx, idx, idx))
		args = append(args, "%"+filter.Query+"%")
		idx++
	}
	if filter.Issuer != "" {
		where = append(where, fmt.Sprintf("(issuer_cn ILIKE $%d OR issuer_org ILIKE $%d)", idx, idx))
		args = append(args, "%"+filter.Issuer+"%")
		idx++
	}
	if filter.ExpiringDays > 0 {
		where = append(where, fmt.Sprintf("not_after <= NOW() + make_interval(days => $%d)", idx))
		args = append(args, filter.ExpiringDays)
		idx++
	}
	if filter.PQCOnly {
		where = append(where, "(pub_key_pqc = TRUE OR sig_pqc = TRUE)")
	}

	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 200
	}

	query := certSelectSQL
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += fmt.Sprintf(" ORDER BY not_after ASC LIMIT $%d", idx)
	args = append(args, limit)

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var certs []domain.CertificateRecord
	for rows.Next() {
		c, err := scanCertRow(rows)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	if certs == nil {
		certs = []domain.CertificateRecord{}
	}
	return certs, rows.Err()
}

func (s *PostgresStore) GetCertificate(ctx context.Context, certSHA256 string) (domain.CertificateRecord, error) {
	c, err := scanCertRow(s.pool.QueryRow(ctx, certSelectSQL+` WHERE cert_sha256 = $1`, strings.ToLower(certSHA256)))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.CertificateRecord{}, ErrNotFound
	}
	return c, err
}

func (s *PostgresStore) ListCertificatesBySPKI(ctx context.Context, spkiSHA256 string) ([]domain.CertificateRecord, error) {
	rows, err := s.pool.Query(ctx, certSelectSQL+` WHERE spki_sha256 = $1 ORDER BY first_seen_at DESC`, strings.ToLower(spkiSHA256))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var certs []domain.CertificateRecord
	for rows.Next() {
		c, err := scanCertRow(rows)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	if certs == nil {
		certs = []domain.CertificateRecord{}
	}
	return certs, rows.Err()
}

// ---------------------------------------------------------------------------
// Drift Events
// ---------------------------------------------------------------------------

func scanDriftRow(row pgx.Row) (domain.DriftEvent, error) {
	var ev domain.DriftEvent
	var detailsJSON []byte
	err := row.Scan(
		&ev.ID, &ev.TargetID, &ev.Hostname, &ev.ScanRunID, &ev.EventType, &ev.Severity,
		&ev.Title, &ev.Description, &ev.PreviousCertSHA256, &ev.CurrentCertSHA256,
		&ev.PreviousSPKISHA256, &ev.CurrentSPKISHA256, &detailsJSON, &ev.Acknowledged, &ev.DetectedAt,
	)
	if err == nil && len(detailsJSON) > 0 {
		_ = json.Unmarshal(detailsJSON, &ev.Details)
	}
	return ev, err
}

func (s *PostgresStore) SaveDriftEvents(ctx context.Context, events []domain.DriftEvent) error {
	if len(events) == 0 {
		return nil
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	for _, ev := range events {
		if err := insertDriftEventTx(ctx, tx, ev); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *PostgresStore) ListDriftEvents(ctx context.Context, targetID *uuid.UUID, unackedOnly bool, limit int) ([]domain.DriftEvent, error) {
	if limit <= 0 || limit > 250 {
		limit = 100
	}
	var where []string
	var args []any
	idx := 1

	if targetID != nil {
		where = append(where, fmt.Sprintf("d.target_id = $%d", idx))
		args = append(args, *targetID)
		idx++
	}
	if unackedOnly {
		where = append(where, "d.acknowledged = FALSE")
	}

	q := `
		SELECT d.id, d.target_id, t.hostname, d.scan_run_id, d.event_type, d.severity,
			d.title, d.description, d.previous_cert_sha256, d.current_cert_sha256,
			d.previous_spki_sha256, d.current_spki_sha256, d.details_json, d.acknowledged, d.detected_at
		FROM drift_events d
		JOIN targets t ON t.id = d.target_id
	`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += fmt.Sprintf(" ORDER BY d.detected_at DESC LIMIT $%d", idx)
	args = append(args, limit)

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.DriftEvent
	for rows.Next() {
		ev, err := scanDriftRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	if out == nil {
		out = []domain.DriftEvent{}
	}
	return out, rows.Err()
}

func (s *PostgresStore) AcknowledgeDriftEvent(ctx context.Context, id uuid.UUID) error {
	ct, err := s.pool.Exec(ctx, `UPDATE drift_events SET acknowledged = TRUE WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------------------------------------------------------------------------
// Certificate Transparency Log Monitor
// ---------------------------------------------------------------------------

func (s *PostgresStore) UpsertCTLogEntries(ctx context.Context, targetID uuid.UUID, entries []domain.CTLogEntry) (int, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	n, err := saveCTTx(ctx, tx, targetID, entries, nil)
	if err != nil {
		return 0, err
	}
	return n, tx.Commit(ctx)
}
func saveCTTx(ctx context.Context, tx pgx.Tx, targetID uuid.UUID, entries []domain.CTLogEntry, alerts map[int64]domain.DriftEvent) (int, error) {
	inserted := 0
	for _, e := range entries {
		if e.ID == uuid.Nil {
			e.ID = uuid.New()
		}
		ct, err := tx.Exec(ctx, `
			INSERT INTO ct_log_entries (
				id, target_id, domain_queried, ct_entry_id, issuer_ca_id, issuer_name,
				common_name, name_values, serial_number, not_before, not_after,
				entry_timestamp, unexpected_issuer, discovered_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
			ON CONFLICT (target_id, ct_entry_id) DO NOTHING
		`,
			e.ID, targetID, e.DomainQueried, e.CTEntryID, e.IssuerCAID, e.IssuerName,
			e.CommonName, nonNilStrSlice(e.NameValues), e.SerialNumber, e.NotBefore, e.NotAfter,
			e.EntryTimestamp, e.UnexpectedIssuer, e.DiscoveredAt,
		)
		if err != nil {
			return 0, err
		}
		if ct.RowsAffected() == 1 {
			inserted++
			if alert, ok := alerts[e.CTEntryID]; ok {
				if err := insertDriftEventTx(ctx, tx, alert); err != nil {
					return 0, err
				}
			}
		}
	}

	_, err := tx.Exec(ctx, `UPDATE targets SET last_ct_sync_at = NOW() WHERE id = $1`, targetID)
	if err != nil {
		return 0, err
	}
	return inserted, nil
}

func (s *PostgresStore) ListCTLogEntries(ctx context.Context, targetID uuid.UUID, unexpectedOnly bool, limit int) ([]domain.CTLogEntry, error) {
	if limit <= 0 || limit > 250 {
		limit = 100
	}
	q := `
		SELECT id, target_id, domain_queried, ct_entry_id, issuer_ca_id, issuer_name,
			common_name, name_values, serial_number, not_before, not_after,
			entry_timestamp, unexpected_issuer, discovered_at
		FROM ct_log_entries
		WHERE target_id = $1
	`
	if unexpectedOnly {
		q += " AND unexpected_issuer = TRUE"
	}
	q += " ORDER BY entry_timestamp DESC NULLS LAST, discovered_at DESC LIMIT $2"

	rows, err := s.pool.Query(ctx, q, targetID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.CTLogEntry
	for rows.Next() {
		var e domain.CTLogEntry
		if err := rows.Scan(
			&e.ID, &e.TargetID, &e.DomainQueried, &e.CTEntryID, &e.IssuerCAID, &e.IssuerName,
			&e.CommonName, &e.NameValues, &e.SerialNumber, &e.NotBefore, &e.NotAfter,
			&e.EntryTimestamp, &e.UnexpectedIssuer, &e.DiscoveredAt,
		); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if out == nil {
		out = []domain.CTLogEntry{}
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// Distributed Job Queue (FOR UPDATE SKIP LOCKED + Lease Recovery)
// ---------------------------------------------------------------------------

func (s *PostgresStore) EnqueueJob(ctx context.Context, targetID uuid.UUID, jobType domain.JobType, priority int) (domain.ScanJob, error) {
	var job domain.ScanJob
	err := s.pool.QueryRow(ctx, `
		INSERT INTO scan_jobs (id, target_id, job_type, status, priority)
		VALUES ($1, $2, $3, 'pending', $4)
		RETURNING id, target_id, job_type, status, priority, attempts, max_attempts,
			run_after, locked_by, locked_until, last_error, created_at, updated_at
	`, uuid.New(), targetID, string(jobType), priority).Scan(
		&job.ID, &job.TargetID, &job.JobType, &job.Status, &job.Priority, &job.Attempts, &job.MaxAttempts,
		&job.RunAfter, &job.LockedBy, &job.LockedUntil, &job.LastError, &job.CreatedAt, &job.UpdatedAt,
	)
	return job, err
}

func (s *PostgresStore) EnqueueDueScans(ctx context.Context) (int, error) {
	ct, err := s.pool.Exec(ctx, `
		INSERT INTO scan_jobs (target_id, job_type, status, priority)
		SELECT t.id, 'endpoint_scan', 'pending', 0
		FROM targets t
		WHERE t.enabled = TRUE
		  AND t.next_scan_at <= NOW()
		  AND NOT EXISTS (
		      SELECT 1 FROM scan_jobs j
		      WHERE j.target_id = t.id
		        AND j.job_type = 'endpoint_scan'
		        AND j.status IN ('pending', 'running')
		  )
	`)
	if err != nil {
		return 0, err
	}
	return int(ct.RowsAffected()), nil
}

func (s *PostgresStore) ClaimNextJob(ctx context.Context, workerID string, leaseDuration time.Duration) (*domain.ScanJob, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	_, _ = tx.Exec(ctx, `
		UPDATE scan_jobs
		SET status = 'pending', locked_by = '', locked_until = NULL, updated_at = NOW()
		WHERE status = 'running' AND locked_until < NOW()
	`)

	var job domain.ScanJob
	leaseUntil := time.Now().UTC().Add(leaseDuration)
	err = tx.QueryRow(ctx, `
		WITH next_job AS (
			SELECT id
			FROM scan_jobs
			WHERE status = 'pending' AND run_after <= NOW()
			ORDER BY priority DESC, run_after ASC, created_at ASC
			FOR UPDATE SKIP LOCKED
			LIMIT 1
		)
		UPDATE scan_jobs j
		SET status = 'running',
		    locked_by = $1,
		    locked_until = $2,
		    attempts = j.attempts + 1,
		    updated_at = NOW()
		FROM next_job
		WHERE j.id = next_job.id
		RETURNING j.id, j.target_id, j.job_type, j.status, j.priority, j.attempts, j.max_attempts,
			j.run_after, j.locked_by, j.locked_until, j.last_error, j.created_at, j.updated_at
	`, workerID, leaseUntil).Scan(
		&job.ID, &job.TargetID, &job.JobType, &job.Status, &job.Priority, &job.Attempts, &job.MaxAttempts,
		&job.RunAfter, &job.LockedBy, &job.LockedUntil, &job.LastError, &job.CreatedAt, &job.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &job, nil
}

// The attempt number fences a previous process even when a pod reuses its worker ID.
const claimPredicate = ` WHERE id=$1 AND locked_by=$2 AND attempts=$3 AND status='running' AND locked_until>clock_timestamp() AND target_id=$4 AND job_type=$5`

func claimArgs(j domain.ScanJob) []any {
	return []any{j.ID, j.LockedBy, j.Attempts, j.TargetID, string(j.JobType)}
}
func (s *PostgresStore) ExtendJobLease(ctx context.Context, j domain.ScanJob, lease time.Duration) error {
	tag, err := s.pool.Exec(ctx, `UPDATE scan_jobs SET locked_until=clock_timestamp()+$6 * interval '1 second',updated_at=NOW()`+claimPredicate, append(claimArgs(j), lease.Seconds())...)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrLease
	}
	return err
}
func (s *PostgresStore) FailJob(ctx context.Context, j domain.ScanJob, reason string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE scan_jobs SET status=CASE WHEN attempts>=max_attempts THEN 'failed' ELSE 'pending' END,
 run_after=NOW()+make_interval(secs=>attempts*30),locked_by='',locked_until=NULL,last_error=$6,updated_at=NOW()`+claimPredicate, append(claimArgs(j), reason)...)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrLease
	}
	return err
}

// A crash cannot expose findings or PostgreSQL NOTIFY without also completing the job.
func (s *PostgresStore) FinishJob(ctx context.Context, j domain.ScanJob, run *domain.ScanRun, entries []domain.CTLogEntry, alerts map[int64]domain.DriftEvent) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE scan_jobs SET status='completed',locked_until=NULL,updated_at=NOW()`+claimPredicate, claimArgs(j)...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrLease
	}
	if run != nil {
		if j.TargetID != run.TargetID || j.JobType != domain.JobTypeEndpointScan {
			return ErrConflict
		}
		if err = saveScanTx(ctx, tx, run); err != nil {
			return err
		}
	} else if j.JobType == domain.JobTypeCTSync && entries != nil {
		if _, err = saveCTTx(ctx, tx, j.TargetID, entries, alerts); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *PostgresStore) GetDashboardOverview(ctx context.Context) (domain.DashboardOverview, error) {
	ov := domain.DashboardOverview{
		PostureBreakdown:         map[string]int{},
		ConfidentialityBreakdown: map[string]int{},
		AuthenticationBreakdown:  map[string]int{},
		IssuerDistribution:       map[string]int{},
		KeyAlgorithmDistribution: map[string]int{},
		ProtocolDistribution:     map[string]int{},
		RecentDriftEvents:        []domain.DriftEvent{},
	}

	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM targets`).Scan(&ov.TotalTargets)
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM targets WHERE exposure = 'internal'`).Scan(&ov.InternalTargets)
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM targets WHERE exposure = 'public'`).Scan(&ov.PublicTargets)
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM certificates WHERE is_ca = FALSE`).Scan(&ov.TotalCertificates)
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM scan_runs WHERE started_at >= NOW() - INTERVAL '24 hours'`).Scan(&ov.TotalScans24h)
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM drift_events WHERE acknowledged = FALSE`).Scan(&ov.UnacknowledgedDriftEvents)
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM certificates WHERE is_ca = FALSE AND not_after <= NOW() + INTERVAL '30 days'`).Scan(&ov.ExpiringWithin30Days)

	pRows, err := s.pool.Query(ctx, `SELECT protocol, COUNT(*) FROM targets GROUP BY 1`)
	if err == nil {
		defer pRows.Close()
		for pRows.Next() {
			var k string
			var v int
			if pRows.Scan(&k, &v) == nil {
				ov.ProtocolDistribution[k] = v
			}
		}
	}

	rows, err := s.pool.Query(ctx, `
		WITH latest AS (
			SELECT DISTINCT ON (target_id) *
			FROM scan_runs
			ORDER BY target_id, started_at DESC
		)
		SELECT quic_reachable, transport_divergence, multi_issuer_detected, ct_compliant,
			conf_pqc_status, conf_pqc_score, auth_pqc_status, auth_pqc_score,
			agility_score, overall_pqc_posture,latest.started_at,t.criticality,latest.status, t.exposure='public' AND t.protocol<>'ssh' AND COALESCE(pqc_assessment_json->>'ct_status','')<>'out_of_scope'
 FROM latest JOIN targets t ON latest.target_id=t.id
	`)
	if err == nil {
		defer rows.Close()
		now := time.Now().UTC()
		var count, confSum, authSum, agSum int
		for rows.Next() {
			var quic, div, multi, ct bool
			var confStatus, authStatus, overall string
			var confScore, authScore, agScore int
			var at time.Time
			var criticality domain.Criticality
			var status string
			var public bool
			if err := rows.Scan(&quic, &div, &multi, &ct, &confStatus, &confScore, &authStatus, &authScore, &agScore, &overall, &at, &criticality, &status, &public); err != nil {
				return ov, err
			} else {
				if status == "failed" || at.After(now) || !now.Before(at.Add(criticality.Freshness())) {
					continue
				}
				count++
				confSum += confScore
				authSum += authScore
				agSum += agScore
				if quic {
					ov.QUICEnabledTargets++
				}
				if div {
					ov.TransportDivergenceCount++
				}
				if multi {
					ov.MultiIssuerCount++
				}
				if public && !ct {
					ov.CTNonCompliantCount++
				}
				if confStatus == string(domain.ConfPQCHybridDeployed) || confStatus == string(domain.ConfPQCQuantumReadyPure) {
					ov.HybridPQCCapableTargets++
				}
				ov.PostureBreakdown[overall]++
				ov.ConfidentialityBreakdown[confStatus]++
				ov.AuthenticationBreakdown[authStatus]++
			}
		}
		if err := rows.Err(); err != nil {
			return ov, err
		}
		for i := count; i < ov.TotalTargets; i++ {
			ov.UnknownTarget()
		}
		if count > 0 {
			ov.AvgConfidentialityPQCScore = float64(confSum) / float64(count)
			ov.AvgAuthenticationPQCScore = float64(authSum) / float64(count)
			ov.AvgCryptoAgilityScore = float64(agSum) / float64(count)
		}
	} else {
		return ov, err
	}

	iRows, err := s.pool.Query(ctx, `SELECT COALESCE(NULLIF(issuer_cn,''), issuer_org, 'Unknown'), COUNT(*) FROM certificates WHERE is_ca = FALSE GROUP BY 1 ORDER BY 2 DESC LIMIT 12`)
	if err == nil {
		defer iRows.Close()
		for iRows.Next() {
			var k string
			var v int
			if iRows.Scan(&k, &v) == nil {
				ov.IssuerDistribution[k] = v
			}
		}
	}

	kRows, err := s.pool.Query(ctx, `SELECT CASE WHEN pub_key_bits > 0 THEN pub_key_alg || '-' || pub_key_bits::text ELSE pub_key_alg END, COUNT(*) FROM certificates WHERE is_ca = FALSE GROUP BY 1 ORDER BY 2 DESC LIMIT 12`)
	if err == nil {
		defer kRows.Close()
		for kRows.Next() {
			var k string
			var v int
			if kRows.Scan(&k, &v) == nil {
				ov.KeyAlgorithmDistribution[k] = v
			}
		}
	}

	if recent, err := s.ListDriftEvents(ctx, nil, false, 15); err == nil {
		ov.RecentDriftEvents = recent
	}

	return ov, nil
}

func (s *PostgresStore) GetBlastRadiusReport(ctx context.Context) (domain.BlastRadiusReport, error) {
	targets, err := s.ListTargets(ctx)
	if err != nil {
		return domain.BlastRadiusReport{}, err
	}
	return ComputeBlastRadiusReport(targets), nil
}

// ---------------------------------------------------------------------------
// Real-Time SSE Pub/Sub via PostgreSQL LISTEN/NOTIFY
// ---------------------------------------------------------------------------

func (s *PostgresStore) SubscribeEvents(ctx context.Context) (<-chan string, error) {
	ch := make(chan string, 64)
	go func() {
		defer close(ch)
		for {
			if ctx.Err() != nil {
				return
			}
			conn, err := pgx.Connect(ctx, s.dbURL)
			if err != nil {
				s.logger.Warn("postgres LISTEN connect failed, retrying", "err", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(3 * time.Second):
					continue
				}
			}
			if _, err := conn.Exec(ctx, "LISTEN keypath_events"); err != nil {
				_ = conn.Close(context.Background())
				select {
				case <-ctx.Done():
					return
				case <-time.After(3 * time.Second):
					continue
				}
			}

			for {
				notif, err := conn.WaitForNotification(ctx)
				if err != nil {
					_ = conn.Close(context.Background())
					break
				}
				select {
				case ch <- notif.Payload:
				default:
				}
			}
		}
	}()
	return ch, nil
}

func nonNilStrSlice(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}
