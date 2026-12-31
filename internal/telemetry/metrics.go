package telemetry

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Metrics exports Prometheus operational and cryptographic telemetry for Keypath Discovery.
var (
	ScansTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "keypath",
			Name:      "scans_total",
			Help:      "Total number of completed endpoint scans partitioned by status and PQC posture.",
		},
		[]string{"status", "overall_posture"},
	)

	ProbeDurationSeconds = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: "keypath",
			Name:      "probe_duration_seconds",
			Help:      "TLS/QUIC handshake duration in seconds by transport.",
			Buckets:   []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
		},
		[]string{"transport", "reachable"},
	)

	DriftEventsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "keypath",
			Name:      "drift_events_total",
			Help:      "Total certificate rotation, multi-issuer, transport divergence, and PQC drift events detected.",
		},
		[]string{"event_type", "severity"},
	)

	WorkerJobsProcessed = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "keypath",
			Name:      "worker_jobs_processed_total",
			Help:      "Total worker jobs processed by job type and outcome.",
		},
		[]string{"job_type", "outcome"},
	)

	WorkerActiveJobs = promauto.NewGauge(
		prometheus.GaugeOpts{
			Namespace: "keypath",
			Name:      "worker_active_jobs",
			Help:      "Number of currently executing scan jobs in this worker instance.",
		},
	)

	HTTPRequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "keypath",
			Name:      "http_requests_total",
			Help:      "Total HTTP API requests by method, route pattern, and status code.",
		},
		[]string{"method", "route", "status"},
	)
)
