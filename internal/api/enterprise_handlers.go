package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
	"github.com/sarkarbikram90/keypath-discovery/internal/scanner"
	"github.com/sarkarbikram90/keypath-discovery/internal/security"
	"github.com/sarkarbikram90/keypath-discovery/internal/store"
)

// ---------------------------------------------------------------------------
// Security Policy & Principal Introspection
// ---------------------------------------------------------------------------

func (s *Server) handleSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	principal := security.PrincipalFromContext(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"auth_mode":      s.auth.Mode(),
		"principal":      principal,
		"network_policy": s.engine.Policy().PolicySummary(),
	})
}

// ---------------------------------------------------------------------------
// Enterprise Private PKI Custom CA Bundles
// ---------------------------------------------------------------------------

func (s *Server) handleListCABundles(w http.ResponseWriter, r *http.Request) {
	bundles, err := s.repo.ListCABundles(r.Context())
	if err != nil {
		s.writeInternalError(w, r, "list CA bundles", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ca_bundles": bundles})
}

func (s *Server) handleCreateCABundle(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		PEMBundle   string `json:"pem_bundle"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}

	_, subjects, count, err := scanner.ParseCABundlePEM(req.PEMBundle)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	created, err := s.repo.CreateCABundle(r.Context(), domain.CABundle{
		Name:        req.Name,
		Description: req.Description,
		PEMBundle:   req.PEMBundle,
		CertCount:   count,
		Subjects:    subjects,
	})
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	created.PEMBundle = ""

	p := security.PrincipalFromContext(r.Context())
	s.logger.Info("audit: enterprise CA bundle created", "actor", p.Subject, "bundle", created.Name, "certs", count)
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleDeleteCABundle(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid CA bundle id")
		return
	}
	if err := s.repo.DeleteCABundle(r.Context(), id); errors.Is(err, store.ErrConflict) {
		writeError(w, 409, "Detach the profile from its targets before deleting it.")
		return
	} else if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "CA bundle not found")
		return
	} else if err != nil {
		s.writeInternalError(w, r, "delete CA bundle", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------------------
// Zero-Secret mTLS Client Certificate Profiles
// ---------------------------------------------------------------------------

func (s *Server) handleListMTLSProfiles(w http.ResponseWriter, r *http.Request) {
	profiles, err := s.repo.ListMTLSProfiles(r.Context())
	if err != nil {
		s.writeInternalError(w, r, "list mTLS profiles", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mtls_profiles": profiles})
}

func (s *Server) handleCreateMTLSProfile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		CertSource  string `json:"cert_source"` // file:/path or env:VAR
		KeySource   string `json:"key_source"`  // file:/path or env:VAR
		VerifyNow   bool   `json:"verify_now"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if err := scanner.ValidateMTLSSourceReference(req.CertSource); err != nil {
		writeError(w, http.StatusBadRequest, "invalid cert_source: "+err.Error())
		return
	}
	if err := scanner.ValidateMTLSSourceReference(req.KeySource); err != nil {
		writeError(w, http.StatusBadRequest, "invalid key_source: "+err.Error())
		return
	}

	var subjectCN, issuerCN string
	var notAfter *time.Time
	if req.VerifyNow {
		var err error
		_, subjectCN, issuerCN, notAfter, err = scanner.LoadMTLSClientCert(req.CertSource, req.KeySource)
		if err != nil {
			s.logger.Warn("mTLS profile verification failed", "profile", req.Name, "err", err)
			writeError(w, http.StatusBadRequest, "mTLS keypair validation failed; verify files exist inside configured allowed directory and form a valid PEM keypair")
			return
		}
	} else {
		if _, cn, iss, na, err := scanner.LoadMTLSClientCert(req.CertSource, req.KeySource); err == nil {
			subjectCN, issuerCN, notAfter = cn, iss, na
		}
	}

	created, err := s.repo.CreateMTLSProfile(r.Context(), domain.MTLSProfile{
		Name:        req.Name,
		Description: req.Description,
		CertSource:  strings.TrimSpace(req.CertSource),
		KeySource:   strings.TrimSpace(req.KeySource),
		SubjectCN:   subjectCN,
		IssuerCN:    issuerCN,
		NotAfter:    notAfter,
	})
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}

	p := security.PrincipalFromContext(r.Context())
	s.logger.Info("audit: mTLS profile created", "actor", p.Subject, "profile", created.Name)
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleDeleteMTLSProfile(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid mTLS profile id")
		return
	}
	if err := s.repo.DeleteMTLSProfile(r.Context(), id); errors.Is(err, store.ErrConflict) {
		writeError(w, 409, "Detach the profile from its targets before deleting it.")
		return
	} else if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "mTLS profile not found")
		return
	} else if err != nil {
		s.writeInternalError(w, r, "delete mTLS profile", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------------------
// Internal CIDR / Subnet Discovery & Bulk Target Import
// ---------------------------------------------------------------------------

func (s *Server) handleCIDRDiscovery(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CIDR          string             `json:"cidr"`
		Ports         []int              `json:"ports"`
		Exposure      domain.Exposure    `json:"exposure"`
		OwnerTeam     string             `json:"owner_team"`
		Environment   string             `json:"environment"`
		Criticality   domain.Criticality `json:"criticality"`
		CABundleID    *uuid.UUID         `json:"ca_bundle_id"`
		MTLSProfileID *uuid.UUID         `json:"mtls_profile_id"`
		AutoRegister  bool               `json:"auto_register"`
		EnqueueScans  bool               `json:"enqueue_scans"`
		TimeoutMS     int                `json:"timeout_ms"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.CIDR) == "" {
		writeError(w, http.StatusBadRequest, "cidr is required (e.g. 10.20.0.0/24)")
		return
	}

	dialTimeout := 1500 * time.Millisecond
	if req.TimeoutMS >= 200 && req.TimeoutMS <= 5000 {
		dialTimeout = time.Duration(req.TimeoutMS) * time.Millisecond
	}

	select {
	case s.cidrSweepSem <- struct{}{}:
		defer func() { <-s.cidrSweepSem }()
	default:
		writeError(w, http.StatusTooManyRequests, "too many concurrent CIDR discovery sweeps in progress")
		return
	}

	sweepCtx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	services, hostsScanned, err := scanner.SweepCIDR(sweepCtx, req.CIDR, req.Ports, s.engine.Policy(), dialTimeout)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	exposure := req.Exposure
	if exposure == "" {
		exposure = domain.ExposureInternal
	}
	env := strings.TrimSpace(req.Environment)
	if env == "" {
		env = "corp-internal"
	}
	crit := req.Criticality
	if crit == "" {
		crit = domain.CriticalityMedium
	}

	registered := 0
	enqueued := 0
	if req.AutoRegister {
		for i := range services {
			svc := &services[i]
			host := svc.IP
			if svc.Hostname != "" {
				host = svc.Hostname
			}
			t := domain.Target{
				Hostname:            host,
				Port:                svc.Port,
				Exposure:            exposure,
				Protocol:            svc.Protocol,
				CABundleID:          req.CABundleID,
				MTLSProfileID:       req.MTLSProfileID,
				OwnerTeam:           req.OwnerTeam,
				Environment:         env,
				Criticality:         crit,
				EnableTCP:           true,
				EnableQUIC:          svc.Protocol == domain.ProtocolTLS,
				EnableCT:            exposure == domain.ExposurePublic,
				ProbeDepth:          domain.ProbeDepthStandard,
				SampleCount:         1,
				ScanIntervalSeconds: 0,
				Enabled:             true,
			}
			created, err := s.repo.CreateTarget(r.Context(), t)
			if err == nil {
				svc.Registered = true
				svc.TargetID = created.ID.String()
				registered++
				if req.EnqueueScans {
					if _, err := s.repo.EnqueueJob(r.Context(), created.ID, domain.JobTypeEndpointScan, 5); err == nil {
						enqueued++
					}
				}
			}
		}
	}

	p := security.PrincipalFromContext(r.Context())
	s.logger.Info("audit: internal CIDR discovery completed",
		"actor", p.Subject, "cidr", req.CIDR, "hosts_scanned", hostsScanned,
		"services_found", len(services), "registered", registered,
	)

	writeJSON(w, http.StatusOK, map[string]any{
		"cidr":           req.CIDR,
		"hosts_scanned":  hostsScanned,
		"services_found": len(services),
		"registered":     registered,
		"enqueued_scans": enqueued,
		"services":       services,
	})
}

func (s *Server) handleBulkImportTargets(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Targets []struct {
			Hostname        string             `json:"hostname"`
			Port            int                `json:"port"`
			SNI             string             `json:"sni"`
			Exposure        domain.Exposure    `json:"exposure"`
			Protocol        domain.Protocol    `json:"protocol"`
			OwnerTeam       string             `json:"owner_team"`
			Environment     string             `json:"environment"`
			Criticality     domain.Criticality `json:"criticality"`
			ExpectedIssuers []string           `json:"expected_issuers"`
		} `json:"targets"`
		DefaultExposure      domain.Exposure    `json:"default_exposure"`
		DefaultProtocol      domain.Protocol    `json:"default_protocol"`
		DefaultOwnerTeam     string             `json:"default_owner_team"`
		DefaultEnvironment   string             `json:"default_environment"`
		DefaultCriticality   domain.Criticality `json:"default_criticality"`
		DefaultCABundleID    *uuid.UUID         `json:"default_ca_bundle_id"`
		DefaultMTLSProfileID *uuid.UUID         `json:"default_mtls_profile_id"`
		EnqueueScans         bool               `json:"enqueue_scans"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.Targets) == 0 || len(req.Targets) > 500 {
		writeError(w, http.StatusBadRequest, "targets array must contain between 1 and 500 entries")
		return
	}

	var createdList []domain.Target
	var skipped []string

	for _, item := range req.Targets {
		host, err := validateHostnameOrIP(item.Hostname)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%q (%v)", item.Hostname, err))
			continue
		}
		var sni string
		if strings.TrimSpace(item.SNI) != "" {
			sni, err = validateHostnameOrIP(item.SNI)
			if err != nil {
				skipped = append(skipped, fmt.Sprintf("%s (invalid SNI: %v)", host, err))
				continue
			}
		}
		proto := item.Protocol
		if proto == "" {
			proto = req.DefaultProtocol
		}
		port := item.Port
		if port <= 0 {
			port = defaultPort(proto)
		}
		if proto == "" {
			proto = scanner.InferProtocolForPort(port)
		}
		exp := item.Exposure
		if exp == "" {
			exp = req.DefaultExposure
		}
		if exp == "" {
			exp = domain.ExposureInternal
		}
		owner := item.OwnerTeam
		if owner == "" {
			owner = req.DefaultOwnerTeam
		}
		env := item.Environment
		if env == "" {
			env = req.DefaultEnvironment
		}
		if env == "" {
			env = "production"
		}
		crit := item.Criticality
		if crit == "" {
			crit = req.DefaultCriticality
		}
		if crit == "" {
			crit = domain.CriticalityMedium
		}

		created, err := s.repo.CreateTarget(r.Context(), domain.Target{
			Hostname:            host,
			Port:                port,
			SNI:                 sni,
			Exposure:            exp,
			Protocol:            proto,
			CABundleID:          req.DefaultCABundleID,
			MTLSProfileID:       req.DefaultMTLSProfileID,
			OwnerTeam:           owner,
			Environment:         env,
			Criticality:         crit,
			ExpectedIssuers:     item.ExpectedIssuers,
			EnableTCP:           true,
			EnableQUIC:          proto == domain.ProtocolTLS,
			EnableCT:            exp == domain.ExposurePublic,
			ProbeDepth:          domain.ProbeDepthStandard,
			SampleCount:         1,
			ScanIntervalSeconds: 0,
			Enabled:             true,
		})
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s:%d (%v)", host, port, err))
			continue
		}
		createdList = append(createdList, created)
		if req.EnqueueScans {
			_, _ = s.repo.EnqueueJob(r.Context(), created.ID, domain.JobTypeEndpointScan, 5)
		}
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"created_count": len(createdList),
		"skipped_count": len(skipped),
		"targets":       createdList,
		"skipped":       skipped,
	})
}

// ---------------------------------------------------------------------------
// CA / Owner / Environment Blast-Radius Analytics
// ---------------------------------------------------------------------------

func (s *Server) handleBlastRadius(w http.ResponseWriter, r *http.Request) {
	report, err := s.repo.GetBlastRadiusReport(r.Context())
	if err != nil {
		s.writeInternalError(w, r, "blast radius report", err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

// resolveProbeContext hydrates per-target Enterprise CA bundles & zero-secret mTLS certificates.
func (s *Server) resolveProbeContext(ctx context.Context, target domain.Target) scanner.ProbeContext {
	pctx := scanner.ProbeContext{Exposure: target.Exposure}
	if target.CABundleID != nil {
		pctx.ConfigError = "Configured CA bundle unavailable"
		if bundle, err := s.repo.GetCABundle(ctx, *target.CABundleID); err == nil {
			if pool, _, _, err := scanner.ParseCABundlePEM(bundle.PEMBundle); err == nil {
				pctx.ConfigError = ""
				pctx.CustomRoots = pool
				pctx.CABundleName = bundle.Name
			}
		}
	}
	if pctx.ConfigError != "" {
		return pctx
	}
	if target.MTLSProfileID != nil {
		pctx.ConfigError = "Configured mTLS identity unavailable"
		if prof, err := s.repo.GetMTLSProfile(ctx, *target.MTLSProfileID); err == nil {
			if cert, _, _, _, err := scanner.LoadMTLSClientCert(prof.CertSource, prof.KeySource); err == nil {
				pctx.ConfigError = ""
				pctx.ClientCert = &cert
				pctx.MTLSProfileName = prof.Name
			} else {
				s.logger.Warn("failed loading mTLS client certificate", "profile", prof.Name, "err", err)
			}
		}
	}
	return pctx
}

func defaultPort(proto domain.Protocol) int {
	switch proto {
	case domain.ProtocolPostgres:
		return 5432
	case domain.ProtocolSMTP:
		return 587
	case domain.ProtocolLDAP:
		return 389
	case domain.ProtocolMySQL:
		return 3306
	case domain.ProtocolSSH:
		return 22
	default:
		return 443
	}
}
