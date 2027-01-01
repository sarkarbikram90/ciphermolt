package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/sarkarbikram90/keypath-discovery/internal/cbom"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
	"github.com/sarkarbikram90/keypath-discovery/internal/scanner"
	"github.com/sarkarbikram90/keypath-discovery/internal/security"
	"github.com/sarkarbikram90/keypath-discovery/internal/store"
	"github.com/sarkarbikram90/keypath-discovery/internal/telemetry"
)

var (
	rfc1123LabelRegex = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	safeFileCharRegex = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)
)

// ServerOption customizes optional Server security and concurrency controls.
type ServerOption func(*Server)

// WithTrustedProxies configures CIDRs allowed to supply X-Forwarded-For / X-Real-IP headers.
func WithTrustedProxies(cidrs []string) ServerOption {
	return func(s *Server) {
		for _, raw := range cidrs {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			if !strings.Contains(raw, "/") {
				if ip := net.ParseIP(raw); ip != nil {
					if ip.To4() != nil {
						raw += "/32"
					} else {
						raw += "/128"
					}
				}
			}
			if _, ipNet, err := net.ParseCIDR(raw); err == nil {
				s.trustedProxies = append(s.trustedProxies, ipNet)
			}
		}
	}
}

// WithMaxSyncScans bounds concurrent synchronous scan requests handled inline by the API.
func WithMaxSyncScans(limit int) ServerOption {
	return func(s *Server) {
		if limit > 0 {
			s.syncScanSem = make(chan struct{}, limit)
		}
	}
}

// WithAuthenticator configures API key or JWT RBAC authentication.
func WithAuthenticator(auth *security.Authenticator) ServerOption {
	return func(s *Server) {
		if auth != nil {
			s.auth = auth
		}
	}
}

// Server wires HTTP routes, RBAC auth, SSRF guardrails, SSE real-time events, and Prometheus metrics.
type Server struct {
	repo           store.Repository
	engine         *scanner.Engine
	ctMonitor      *scanner.CTMonitor
	auth           *security.Authenticator
	corsOrigins    map[string]struct{}
	trustedProxies []*net.IPNet
	rateLimit      int
	syncScanSem    chan struct{}
	cidrSweepSem   chan struct{}
	logger         *slog.Logger
	router         *chi.Mux
}

// NewServer constructs a hardened production HTTP handler.
func NewServer(
	repo store.Repository,
	engine *scanner.Engine,
	ctMonitor *scanner.CTMonitor,
	corsOrigins []string,
	rateLimitPerMin int,
	logger *slog.Logger,
	opts ...ServerOption,
) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	if rateLimitPerMin <= 0 {
		rateLimitPerMin = 120
	}
	originSet := make(map[string]struct{}, len(corsOrigins))
	for _, o := range corsOrigins {
		originSet[o] = struct{}{}
	}

	defaultAuth, _ := security.NewAuthenticator(security.AuthConfig{Mode: "none"}, logger)
	s := &Server{
		repo:         repo,
		engine:       engine,
		ctMonitor:    ctMonitor,
		auth:         defaultAuth,
		corsOrigins:  originSet,
		rateLimit:    rateLimitPerMin,
		syncScanSem:  make(chan struct{}, 16),
		cidrSweepSem: make(chan struct{}, 4),
		logger:       logger,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	s.router = s.buildRouter()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.router.ServeHTTP(w, r)
}

func (s *Server) buildRouter() *chi.Mux {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)
	r.Use(s.securityHeadersMiddleware)
	r.Use(s.corsMiddleware)
	r.Use(s.loggingAndMetricsMiddleware)
	r.Use(s.newBoundedIPRateLimiter(s.rateLimit, 10000))
	r.Use(s.auth.AuthenticateMiddleware)

	// Operational endpoints (Prometheus /metrics on public port gated to Admin; dedicated internal listener serves /metrics unauthenticated inside cluster)
	r.Get("/healthz", s.handleHealth)
	r.Get("/readyz", s.handleReady)
	r.With(s.auth.RequireRole(security.RoleAdmin)).Handle("/metrics", promhttp.Handler())

	// Versioned REST + SSE API with RBAC enforcement
	r.Route("/api/v1", func(api chi.Router) {
		requireViewer := s.auth.RequireRole(security.RoleViewer)
		requireOperator := s.auth.RequireRole(security.RoleOperator)
		requireAdmin := s.auth.RequireRole(security.RoleAdmin)

		s.controls(api)
		api.With(requireViewer).Get("/services", s.handleServices)
		api.With(requireOperator).Post("/services", s.handleCreateService)
		api.With(requireOperator).Post("/services/{id}/changes/{change}/deploy", s.handleChange)
		api.With(requireAdmin).Post("/services/{id}/changes/{change}/{stage:verify}", s.handleChange)
		api.With(requireOperator).Post("/services/{id}/changes", s.handleChange)
		api.With(requireAdmin).Post("/services/{id}/changes/{change}/approve", s.handleChange)
		api.With(requireOperator).Post("/services/{id}/changes/{change}/{stage:baseline|canary|rollback}", s.handleChange)
		api.With(requireViewer).Get("/dashboard", s.handleDashboard)
		api.With(requireViewer).Get("/security/policy", s.handleSecurityPolicy)
		api.With(requireViewer).Get("/analytics/blast-radius", s.handleBlastRadius)

		api.With(requireViewer).Get("/targets", s.handleListTargets)
		api.With(requireOperator).Post("/targets", s.handleCreateTarget)
		api.With(requireOperator).Post("/targets/bulk", s.handleBulkImportTargets)
		api.With(requireViewer).Get("/targets/{id}", s.handleGetTarget)
		api.With(requireOperator).Patch("/targets/{id}", s.handleUpdateTarget)
		api.With(requireAdmin).Delete("/targets/{id}", s.handleDeleteTarget)
		api.With(requireOperator).Post("/targets/{id}/scan", s.handleTriggerTargetScan)
		api.With(requireOperator).Post("/targets/{id}/ct-sync", s.handleTriggerCTSync)
		api.With(requireViewer).Get("/targets/{id}/scans", s.handleListTargetScans)
		api.With(requireViewer).Get("/targets/{id}/ct", s.handleListTargetCT)
		api.With(requireViewer).Get("/targets/{id}/cbom", s.handleGetTargetCBOM)

		api.With(requireOperator).Post("/scans/instant", s.handleInstantScan)
		api.With(requireViewer).Get("/scans/{id}", s.handleGetScanRun)

		api.With(requireOperator).Post("/discovery/cidr", s.handleCIDRDiscovery)

		api.With(requireViewer).Get("/ca-bundles", s.handleListCABundles)
		api.With(requireAdmin).Post("/ca-bundles", s.handleCreateCABundle)
		api.With(requireAdmin).Delete("/ca-bundles/{id}", s.handleDeleteCABundle)

		api.With(requireViewer).Get("/mtls-profiles", s.handleListMTLSProfiles)
		api.With(requireAdmin).Post("/mtls-profiles", s.handleCreateMTLSProfile)
		api.With(requireAdmin).Delete("/mtls-profiles/{id}", s.handleDeleteMTLSProfile)

		api.With(requireViewer).Get("/certificates", s.handleListCertificates)
		api.With(requireViewer).Get("/certificates/{sha256}", s.handleGetCertificate)

		api.With(requireViewer).Get("/drift", s.handleListDrift)
		api.With(requireOperator).Post("/drift/{id}/ack", s.handleAckDrift)

		api.With(requireViewer).Get("/cbom/export", s.handleExportPortfolioCBOM)
		api.With(requireViewer).Get("/events/stream", s.handleEventStream)
	})

	return r
}

// ---------------------------------------------------------------------------
// Health & Dashboard
// ---------------------------------------------------------------------------

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"service": "keypath-discovery-api",
		"time":    time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if err := s.repo.Ping(r.Context()); err != nil {
		s.logger.Error("readiness check failed", "err", err)
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	ov, err := s.repo.GetDashboardOverview(r.Context())
	if err != nil {
		s.writeInternalError(w, r, "dashboard overview", err)
		return
	}
	writeJSON(w, http.StatusOK, ov)
}

// ---------------------------------------------------------------------------
// Targets CRUD & Actions
// ---------------------------------------------------------------------------

type createTargetReq struct {
	Hostname            string             `json:"hostname"`
	Port                int                `json:"port"`
	SNI                 string             `json:"sni"`
	Exposure            domain.Exposure    `json:"exposure"`
	Protocol            domain.Protocol    `json:"protocol"`
	CABundleID          *uuid.UUID         `json:"ca_bundle_id"`
	MTLSProfileID       *uuid.UUID         `json:"mtls_profile_id"`
	OwnerTeam           string             `json:"owner_team"`
	Environment         string             `json:"environment"`
	Criticality         domain.Criticality `json:"criticality"`
	Tags                []string           `json:"tags"`
	ExpectedIssuers     []string           `json:"expected_issuers"`
	EnableTCP           *bool              `json:"enable_tcp"`
	EnableQUIC          *bool              `json:"enable_quic"`
	EnableCT            *bool              `json:"enable_ct"`
	ProbeDepth          domain.ProbeDepth  `json:"probe_depth"`
	SampleCount         int                `json:"sample_count"`
	ScanIntervalSeconds int                `json:"scan_interval_seconds"`
	ScanNow             bool               `json:"scan_now"`
	SyncScan            bool               `json:"sync_scan"`
}

func (s *Server) handleListTargets(w http.ResponseWriter, r *http.Request) {
	targets, err := s.repo.ListTargets(r.Context())
	if err != nil {
		s.writeInternalError(w, r, "list targets", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": targets})
}

func (s *Server) handleCreateTarget(w http.ResponseWriter, r *http.Request) {
	var req createTargetReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	host, err := validateHostnameOrIP(req.Hostname)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid hostname: "+err.Error())
		return
	}
	var sni string
	if strings.TrimSpace(req.SNI) != "" {
		sni, err = validateHostnameOrIP(req.SNI)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid sni: "+err.Error())
			return
		}
	}

	proto := req.Protocol
	if proto == "" {
		proto = domain.ProtocolTLS
	}
	port := req.Port
	if port <= 0 {
		port = defaultPort(proto)
	}
	if port > 65535 {
		writeError(w, http.StatusBadRequest, "port must be between 1 and 65535")
		return
	}

	exposure := req.Exposure
	if exposure == "" {
		exposure = domain.ExposurePublic
	}

	enableTCP := true
	if req.EnableTCP != nil {
		enableTCP = *req.EnableTCP
	}
	enableQUIC := proto == domain.ProtocolTLS
	if req.EnableQUIC != nil {
		enableQUIC = *req.EnableQUIC && proto == domain.ProtocolTLS
	}
	enableCT := exposure == domain.ExposurePublic
	if req.EnableCT != nil {
		enableCT = *req.EnableCT && exposure == domain.ExposurePublic
	}
	depth := req.ProbeDepth
	if depth != domain.ProbeDepthDeep {
		depth = domain.ProbeDepthStandard
	}
	samples := req.SampleCount
	if samples < 1 || samples > 10 {
		samples = 1
	}
	interval := req.ScanIntervalSeconds
	if interval < 60 {
		interval = req.Criticality.Interval()
	}

	t := domain.Target{
		Hostname:            host,
		Port:                port,
		SNI:                 sni,
		Exposure:            exposure,
		Protocol:            proto,
		CABundleID:          req.CABundleID,
		MTLSProfileID:       req.MTLSProfileID,
		OwnerTeam:           req.OwnerTeam,
		Environment:         req.Environment,
		Criticality:         req.Criticality,
		Tags:                req.Tags,
		ExpectedIssuers:     req.ExpectedIssuers,
		EnableTCP:           enableTCP,
		EnableQUIC:          enableQUIC,
		EnableCT:            enableCT,
		ProbeDepth:          depth,
		SampleCount:         samples,
		ScanIntervalSeconds: interval,
		Enabled:             true,
		NextScanAt:          time.Now().UTC(),
	}

	created, err := s.repo.CreateTarget(r.Context(), t)
	if err != nil {
		writeError(w, http.StatusConflict, "target already exists or violates constraints")
		return
	}

	var immediateRun *domain.ScanRun
	if req.SyncScan {
		if !s.acquireSyncScanSlot(w) {
			writeJSON(w, http.StatusCreated, map[string]any{"target": created})
			return
		}
		defer s.releaseSyncScanSlot()

		pctx := s.resolveProbeContext(r.Context(), created)
		immediateRun = s.engine.ScanTargetWithContext(r.Context(), created, "api_create_sync", nil, pctx)
		_ = s.repo.SaveScanRun(r.Context(), immediateRun)
		created, _ = s.repo.GetTarget(r.Context(), created.ID)
	} else if req.ScanNow {
		_, _ = s.repo.EnqueueJob(r.Context(), created.ID, domain.JobTypeEndpointScan, 10)
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"target":   created,
		"scan_run": immediateRun,
	})
}

func (s *Server) handleGetTarget(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid target id")
		return
	}
	target, err := s.repo.GetTarget(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "target not found")
		return
	}
	if err != nil {
		s.writeInternalError(w, r, "get target", err)
		return
	}
	latestRun, _ := s.repo.GetLatestScanRun(r.Context(), id)
	writeJSON(w, http.StatusOK, map[string]any{
		"target":      target,
		"latest_scan": latestRun,
	})
}

func (s *Server) handleUpdateTarget(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid target id")
		return
	}
	existing, err := s.repo.GetTarget(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "target not found")
		return
	}
	if err != nil {
		s.writeInternalError(w, r, "fetch target for update", err)
		return
	}

	var patch struct {
		Exposure            *domain.Exposure    `json:"exposure"`
		Protocol            *domain.Protocol    `json:"protocol"`
		CABundleID          *uuid.UUID          `json:"ca_bundle_id"`
		MTLSProfileID       *uuid.UUID          `json:"mtls_profile_id"`
		OwnerTeam           *string             `json:"owner_team"`
		Environment         *string             `json:"environment"`
		Criticality         *domain.Criticality `json:"criticality"`
		Tags                *[]string           `json:"tags"`
		ExpectedIssuers     *[]string           `json:"expected_issuers"`
		EnableTCP           *bool               `json:"enable_tcp"`
		EnableQUIC          *bool               `json:"enable_quic"`
		EnableCT            *bool               `json:"enable_ct"`
		ProbeDepth          *domain.ProbeDepth  `json:"probe_depth"`
		SampleCount         *int                `json:"sample_count"`
		ScanIntervalSeconds *int                `json:"scan_interval_seconds"`
		Enabled             *bool               `json:"enabled"`
	}
	if err := decodeJSON(r, &patch); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	if rev := strings.Trim(r.Header.Get("If-Match"), "\""); rev != "" && rev != existing.UpdatedAt.UTC().Format(time.RFC3339Nano) {
		writeError(w, http.StatusConflict, "target changed; reload before saving")
		return
	}
	if patch.Exposure != nil {
		existing.Exposure = *patch.Exposure
	}
	if patch.Protocol != nil {
		existing.Protocol = *patch.Protocol
	}
	if patch.CABundleID != nil {
		existing.CABundleID = patch.CABundleID
	}
	if patch.MTLSProfileID != nil {
		existing.MTLSProfileID = patch.MTLSProfileID
	}
	if patch.OwnerTeam != nil {
		existing.OwnerTeam = *patch.OwnerTeam
	}
	if patch.Environment != nil {
		existing.Environment = *patch.Environment
	}
	if patch.Criticality != nil {
		existing.Criticality = *patch.Criticality
	}
	if patch.Tags != nil {
		existing.Tags = *patch.Tags
	}
	if patch.ExpectedIssuers != nil {
		existing.ExpectedIssuers = *patch.ExpectedIssuers
	}
	if patch.EnableTCP != nil {
		existing.EnableTCP = *patch.EnableTCP
	}
	if patch.EnableQUIC != nil {
		existing.EnableQUIC = *patch.EnableQUIC
	}
	if patch.EnableCT != nil {
		existing.EnableCT = *patch.EnableCT
	}
	if patch.ProbeDepth != nil {
		existing.ProbeDepth = *patch.ProbeDepth
	}
	if patch.SampleCount != nil && *patch.SampleCount >= 1 && *patch.SampleCount <= 10 {
		existing.SampleCount = *patch.SampleCount
	}
	if patch.ScanIntervalSeconds != nil && *patch.ScanIntervalSeconds >= 60 {
		existing.ScanIntervalSeconds = *patch.ScanIntervalSeconds
	}
	if patch.Enabled != nil {
		existing.Enabled = *patch.Enabled
	}

	updated, err := s.repo.UpdateTarget(r.Context(), existing)
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "target changed; reload before saving")
		return
	}
	if err != nil {
		s.writeInternalError(w, r, "update target", err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteTarget(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid target id")
		return
	}
	if err := s.repo.DeleteTarget(r.Context(), id); errors.Is(err, store.ErrConflict) {
		writeError(w, 409, "Target has evidence, jobs or service references. Disable scheduling to retain its history.")
		return
	} else if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "target not found")
		return
	} else if err != nil {
		s.writeInternalError(w, r, "delete target", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTriggerTargetScan(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid target id")
		return
	}
	target, err := s.repo.GetTarget(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "target not found")
		return
	}
	if err != nil {
		s.writeInternalError(w, r, "load target for scan", err)
		return
	}

	if r.URL.Query().Get("sync") == "true" {
		if !s.acquireSyncScanSlot(w) {
			return
		}
		defer s.releaseSyncScanSlot()

		prev, _ := s.repo.LatestAt(r.Context(), store.Origin{TargetID: id, Region: s.engine.Region(), Route: s.engine.Route()})
		pctx := s.resolveProbeContext(r.Context(), target)
		run := s.engine.ScanTargetWithContext(r.Context(), target, "manual_sync", prev, pctx)
		if err := s.repo.SaveScanRun(r.Context(), run); err != nil {
			s.writeInternalError(w, r, "save scan run", err)
			return
		}
		writeJSON(w, http.StatusOK, run)
		return
	}

	job, err := s.repo.EnqueueJob(r.Context(), id, domain.JobTypeEndpointScan, 10)
	if err != nil {
		s.writeInternalError(w, r, "enqueue scan job", err)
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}

func (s *Server) handleTriggerCTSync(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid target id")
		return
	}
	target, err := s.repo.GetTarget(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "target not found")
		return
	}
	if err != nil {
		s.writeInternalError(w, r, "load target for CT sync", err)
		return
	}
	if target.Exposure == domain.ExposureInternal {
		writeError(w, http.StatusBadRequest, "public Certificate Transparency queries (crt.sh) are disabled for internal targets to prevent internal hostname leakage")
		return
	}

	if r.URL.Query().Get("sync") == "true" {
		entries, err := s.ctMonitor.QueryDomain(r.Context(), target, 100)
		if err != nil {
			s.logger.Warn("CT monitor upstream query failed", "target", target.Hostname, "err", err)
			writeError(w, http.StatusBadGateway, "upstream CT aggregator unavailable")
			return
		}
		inserted, err := s.repo.UpsertCTLogEntries(r.Context(), target.ID, entries)
		if err != nil {
			s.writeInternalError(w, r, "save CT log entries", err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"fetched":     len(entries),
			"new_entries": inserted,
			"entries":     entries,
		})
		return
	}

	job, err := s.repo.EnqueueJob(r.Context(), id, domain.JobTypeCTSync, 5)
	if err != nil {
		s.writeInternalError(w, r, "enqueue CT sync job", err)
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}

func (s *Server) handleListTargetScans(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid target id")
		return
	}
	limit := parseIntQuery(r, "limit", 25)
	runs, err := s.repo.ListScanRuns(r.Context(), id, limit)
	if err != nil {
		s.writeInternalError(w, r, "list target scans", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"scans": runs})
}

func (s *Server) handleListTargetCT(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid target id")
		return
	}
	unexpectedOnly := r.URL.Query().Get("unexpected_only") == "true"
	limit := parseIntQuery(r, "limit", 100)
	entries, err := s.repo.ListCTLogEntries(r.Context(), id, unexpectedOnly, limit)
	if err != nil {
		s.writeInternalError(w, r, "list CT entries", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

// ---------------------------------------------------------------------------
// Instant Ad-Hoc Dual-Transport / STARTTLS / SSH Scan & Scan Detail
// ---------------------------------------------------------------------------

func (s *Server) handleInstantScan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hostname        string             `json:"hostname"`
		Port            int                `json:"port"`
		SNI             string             `json:"sni"`
		Exposure        domain.Exposure    `json:"exposure"`
		Protocol        domain.Protocol    `json:"protocol"`
		CABundleID      *uuid.UUID         `json:"ca_bundle_id"`
		MTLSProfileID   *uuid.UUID         `json:"mtls_profile_id"`
		OwnerTeam       string             `json:"owner_team"`
		Environment     string             `json:"environment"`
		Criticality     domain.Criticality `json:"criticality"`
		EnableTCP       *bool              `json:"enable_tcp"`
		EnableQUIC      *bool              `json:"enable_quic"`
		ProbeDepth      domain.ProbeDepth  `json:"probe_depth"`
		SampleCount     int                `json:"sample_count"`
		SaveTarget      bool               `json:"save_target"`
		ExpectedIssuers []string           `json:"expected_issuers"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}

	host, err := validateHostnameOrIP(req.Hostname)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid hostname: "+err.Error())
		return
	}
	var sni string
	if strings.TrimSpace(req.SNI) != "" {
		sni, err = validateHostnameOrIP(req.SNI)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid sni: "+err.Error())
			return
		}
	}

	if !s.acquireSyncScanSlot(w) {
		return
	}
	defer s.releaseSyncScanSlot()

	proto := req.Protocol
	if proto == "" {
		proto = domain.ProtocolTLS
	}
	port := req.Port
	if port <= 0 {
		port = defaultPort(proto)
	}
	if port > 65535 {
		writeError(w, http.StatusBadRequest, "port must be between 1 and 65535")
		return
	}
	exposure := req.Exposure
	if exposure == "" {
		exposure = domain.ExposurePublic
	}

	enableTCP := true
	if req.EnableTCP != nil {
		enableTCP = *req.EnableTCP
	}
	enableQUIC := proto == domain.ProtocolTLS
	if req.EnableQUIC != nil {
		enableQUIC = *req.EnableQUIC && proto == domain.ProtocolTLS
	}
	depth := req.ProbeDepth
	if depth != domain.ProbeDepthDeep {
		depth = domain.ProbeDepthStandard
	}
	samples := req.SampleCount
	if samples < 1 || samples > 5 {
		samples = 1
	}

	var target domain.Target
	var prevRun *domain.ScanRun

	if existing, err := s.repo.GetTargetByHostPort(r.Context(), host, port, sni); err == nil {
		target = existing
		target.Protocol = proto
		target.Exposure = exposure
		if req.CABundleID != nil {
			target.CABundleID = req.CABundleID
		}
		if req.MTLSProfileID != nil {
			target.MTLSProfileID = req.MTLSProfileID
		}
		target.EnableTCP = enableTCP
		target.EnableQUIC = enableQUIC
		target.ProbeDepth = depth
		target.SampleCount = samples
		prevRun, _ = s.repo.LatestAt(r.Context(), store.Origin{TargetID: existing.ID, Region: s.engine.Region(), Route: s.engine.Route()})
	} else if req.SaveTarget {
		created, err := s.repo.CreateTarget(r.Context(), domain.Target{
			Hostname:            host,
			Port:                port,
			SNI:                 sni,
			Exposure:            exposure,
			Protocol:            proto,
			CABundleID:          req.CABundleID,
			MTLSProfileID:       req.MTLSProfileID,
			OwnerTeam:           req.OwnerTeam,
			Environment:         req.Environment,
			Criticality:         req.Criticality,
			ExpectedIssuers:     req.ExpectedIssuers,
			EnableTCP:           enableTCP,
			EnableQUIC:          enableQUIC,
			EnableCT:            exposure == domain.ExposurePublic,
			ProbeDepth:          depth,
			SampleCount:         samples,
			ScanIntervalSeconds: 0,
			Enabled:             true,
		})
		if err != nil {
			s.writeInternalError(w, r, "save target for instant scan", err)
			return
		}
		target = created
	} else {
		target = domain.Target{
			ID:              uuid.New(),
			Hostname:        host,
			Port:            port,
			SNI:             sni,
			Exposure:        exposure,
			Protocol:        proto,
			CABundleID:      req.CABundleID,
			MTLSProfileID:   req.MTLSProfileID,
			OwnerTeam:       req.OwnerTeam,
			Environment:     req.Environment,
			Criticality:     req.Criticality,
			ExpectedIssuers: req.ExpectedIssuers,
			EnableTCP:       enableTCP,
			EnableQUIC:      enableQUIC,
			ProbeDepth:      depth,
			SampleCount:     samples,
		}
	}

	pctx := s.resolveProbeContext(r.Context(), target)
	run := s.engine.ScanTargetWithContext(r.Context(), target, "instant_api", prevRun, pctx)

	if req.SaveTarget || prevRun != nil {
		if err := s.repo.SaveScanRun(r.Context(), run); err != nil {
			s.logger.Warn("failed to persist instant scan run", "err", err)
		}
	}

	writeJSON(w, http.StatusOK, run)
}

func (s *Server) handleGetScanRun(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid scan id")
		return
	}
	run, err := s.repo.GetScanRun(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "scan run not found")
		return
	}
	if err != nil {
		s.writeInternalError(w, r, "get scan run", err)
		return
	}
	writeJSON(w, http.StatusOK, run)
}

// ---------------------------------------------------------------------------
// Certificate Inventory & SPKI Key Reuse Genealogy
// ---------------------------------------------------------------------------

func (s *Server) handleListCertificates(w http.ResponseWriter, r *http.Request) {
	filter := store.CertificateFilter{
		Query:        r.URL.Query().Get("q"),
		Issuer:       r.URL.Query().Get("issuer"),
		ExpiringDays: parseIntQuery(r, "expiring_days", 0),
		PQCOnly:      r.URL.Query().Get("pqc_only") == "true",
		IncludeCA:    r.URL.Query().Get("include_ca") == "true",
		Limit:        parseIntQuery(r, "limit", 200),
	}
	certs, err := s.repo.ListCertificates(r.Context(), filter)
	if err != nil {
		s.writeInternalError(w, r, "list certificates", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"certificates": certs})
}

func (s *Server) handleGetCertificate(w http.ResponseWriter, r *http.Request) {
	sha := strings.TrimSpace(chi.URLParam(r, "sha256"))
	cert, err := s.repo.GetCertificate(r.Context(), sha)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "certificate not found")
		return
	}
	if err != nil {
		s.writeInternalError(w, r, "get certificate", err)
		return
	}
	relatedBySPKI, _ := s.repo.ListCertificatesBySPKI(r.Context(), cert.SPKISHA256)
	writeJSON(w, http.StatusOK, map[string]any{
		"certificate":     cert,
		"shared_spki_set": relatedBySPKI,
		"key_reused":      len(relatedBySPKI) > 1,
	})
}

// ---------------------------------------------------------------------------
// Drift & Rotation Alerts
// ---------------------------------------------------------------------------

func (s *Server) handleListDrift(w http.ResponseWriter, r *http.Request) {
	var targetID *uuid.UUID
	if raw := r.URL.Query().Get("target_id"); raw != "" {
		parsed, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid target_id")
			return
		}
		targetID = &parsed
	}
	unacked := r.URL.Query().Get("unacked") == "true"
	limit := parseIntQuery(r, "limit", 100)
	events, err := s.repo.ListDriftEvents(r.Context(), targetID, unacked, limit)
	if err != nil {
		s.writeInternalError(w, r, "list drift events", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handleAckDrift(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid drift event id")
		return
	}
	if err := s.repo.AcknowledgeDriftEvent(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "drift event not found")
		return
	} else if err != nil {
		s.writeInternalError(w, r, "acknowledge drift event", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "acknowledged"})
}

// ---------------------------------------------------------------------------
// CycloneDX 1.6 CBOM Export
// ---------------------------------------------------------------------------

func (s *Server) handleGetTargetCBOM(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid target id")
		return
	}
	run, err := s.repo.GetLatestScanRun(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no scan run found for target")
		return
	}
	if err != nil {
		s.writeInternalError(w, r, "export target CBOM", err)
		return
	}

	doc := cbom.GenerateFromScanRuns(run.Hostname, []*domain.ScanRun{run})
	if r.URL.Query().Get("download") == "true" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.cbom.json"`, safeFilename(run.Hostname)))
	}
	writeJSON(w, http.StatusOK, doc)
}

func (s *Server) handleExportPortfolioCBOM(w http.ResponseWriter, r *http.Request) {
	runs, err := s.repo.ListAllLatestScanRuns(r.Context())
	if err != nil {
		s.writeInternalError(w, r, "export portfolio CBOM", err)
		return
	}
	doc := cbom.GenerateFromScanRuns("keypath-enterprise-portfolio", runs)
	if r.URL.Query().Get("download") == "true" {
		w.Header().Set("Content-Disposition", `attachment; filename="keypath-portfolio.cbom.json"`)
	}
	writeJSON(w, http.StatusOK, doc)
}

// ---------------------------------------------------------------------------
// Real-Time Server-Sent Events (SSE) backed by PostgreSQL LISTEN/NOTIFY
// ---------------------------------------------------------------------------

func (s *Server) handleEventStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	ch, err := s.repo.SubscribeEvents(r.Context())
	if err != nil {
		s.writeInternalError(w, r, "subscribe events", err)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	_, _ = fmt.Fprintf(w, "event: connected\ndata: {\"status\":\"listening\"}\n\n")
	flusher.Flush()

	heartbeat := time.NewTicker(25 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			_, _ = fmt.Fprintf(w, ": heartbeat\n\n")
			flusher.Flush()
		case payload, ok := <-ch:
			if !ok {
				return
			}
			_, _ = fmt.Fprintf(w, "event: update\ndata: %s\n\n", payload)
			flusher.Flush()
		}
	}
}

// ---------------------------------------------------------------------------
// Middleware, Concurrency Guardrails & Input Validation Helpers
// ---------------------------------------------------------------------------

func (s *Server) acquireSyncScanSlot(w http.ResponseWriter) bool {
	select {
	case s.syncScanSem <- struct{}{}:
		return true
	default:
		writeError(w, http.StatusTooManyRequests, "too many concurrent synchronous scans; retry or use async queue")
		return false
	}
}

func (s *Server) releaseSyncScanSlot() {
	<-s.syncScanSem
}

func (s *Server) writeInternalError(w http.ResponseWriter, r *http.Request, op string, err error) {
	reqID := middleware.GetReqID(r.Context())
	s.logger.Error("internal API error", "op", op, "request_id", reqID, "err", err)
	writeError(w, http.StatusInternalServerError, "internal server error")
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			if _, ok := s.corsOrigins["*"]; ok {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			} else if _, ok := s.corsOrigins[origin]; ok {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
			}
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key, If-Match, X-Request-ID")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *Server) loggingAndMetricsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)

		routePattern := chi.RouteContext(r.Context()).RoutePattern()
		if routePattern == "" {
			routePattern = r.URL.Path
		}
		telemetry.HTTPRequestsTotal.WithLabelValues(r.Method, routePattern, strconv.Itoa(rec.status)).Inc()
		if routePattern != "/healthz" && routePattern != "/metrics" {
			s.logger.Info("http request",
				"method", r.Method,
				"path", r.URL.Path,
				"status", rec.status,
				"duration_ms", time.Since(start).Milliseconds(),
			)
		}
	})
}

// extractClientIP only honors X-Forwarded-For / X-Real-IP when RemoteAddr belongs to TrustedProxies,
// preventing header-spoofing bypasses of the IP rate limiter.
func (s *Server) extractClientIP(r *http.Request) string {
	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteHost = r.RemoteAddr
	}
	remoteIP := net.ParseIP(remoteHost)

	trusted := false
	if remoteIP != nil {
		for _, proxyNet := range s.trustedProxies {
			if proxyNet.Contains(remoteIP) {
				trusted = true
				break
			}
		}
	}

	if trusted {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			if candidate := net.ParseIP(strings.TrimSpace(parts[0])); candidate != nil {
				return candidate.String()
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if candidate := net.ParseIP(xri); candidate != nil {
				return candidate.String()
			}
		}
	}

	return remoteHost
}

// newBoundedIPRateLimiter prevents both rate-limit abuse and unbounded memory growth via expired-entry eviction.
func (s *Server) newBoundedIPRateLimiter(perMin int, maxEntries int) func(http.Handler) http.Handler {
	type bucket struct {
		count   int
		resetAt time.Time
	}
	var mu sync.Mutex
	buckets := make(map[string]*bucket)
	lastSweep := time.Now()

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" || r.URL.Path == "/metrics" {
				next.ServeHTTP(w, r)
				return
			}
			host := s.extractClientIP(r)
			now := time.Now()

			mu.Lock()
			// Periodically evict expired entries or aggressively prune if map exceeds cap.
			if now.Sub(lastSweep) >= time.Minute || len(buckets) >= maxEntries {
				for k, v := range buckets {
					if now.After(v.resetAt) {
						delete(buckets, k)
					}
				}
				lastSweep = now
				// Hard cap safeguard against flood of unique IPs within a single minute.
				if len(buckets) >= maxEntries {
					for k := range buckets {
						delete(buckets, k)
						if len(buckets) < maxEntries/2 {
							break
						}
					}
				}
			}

			b, ok := buckets[host]
			if !ok || now.After(b.resetAt) {
				b = &bucket{count: 0, resetAt: now.Add(time.Minute)}
				buckets[host] = b
			}
			b.count++
			allowed := b.count <= perMin
			mu.Unlock()

			if !allowed {
				writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 2<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("expected a single JSON object")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func parseIntQuery(r *http.Request, key string, fallback int) int {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return v
}

// validateHostnameOrIP enforces strict RFC 1123 DNS hostname or IPv4/IPv6 syntax,
// rejecting quotes, control characters, whitespace, and header-injection payloads.
func validateHostnameOrIP(raw string) (string, error) {
	h := strings.TrimSpace(strings.ToLower(raw))
	h = strings.TrimPrefix(h, "https://")
	h = strings.TrimPrefix(h, "http://")
	if idx := strings.IndexByte(h, '/'); idx >= 0 {
		h = h[:idx]
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	h = strings.TrimSuffix(h, ".")

	if h == "" {
		return "", errors.New("hostname is required")
	}
	if len(h) > 253 {
		return "", errors.New("hostname exceeds 253 characters")
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String(), nil
	}

	labels := strings.Split(h, ".")
	for _, lbl := range labels {
		if !rfc1123LabelRegex.MatchString(lbl) {
			return "", fmt.Errorf("invalid DNS label %q", lbl)
		}
	}
	return h, nil
}

// safeFilename ensures Content-Disposition attachment filenames contain only safe characters.
func safeFilename(name string) string {
	clean := safeFileCharRegex.ReplaceAllString(name, "_")
	clean = strings.Trim(clean, "._-")
	if clean == "" {
		return "target"
	}
	if len(clean) > 100 {
		clean = clean[:100]
	}
	return clean
}

// StartHTTPServer runs http.Server with graceful shutdown on context cancellation.
func StartHTTPServer(ctx context.Context, addr string, handler http.Handler, logger *slog.Logger) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("keypath discovery API listening", "addr", addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}
