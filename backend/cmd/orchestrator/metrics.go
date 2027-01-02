// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/services/watchdog"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// version is the release, stamped at build time with -ldflags "-X main.version=<release>".
var version string

// orchestratorLoops are the loops main registers with the watchdog, start-sweeps included.
var orchestratorLoops = []string{
	"start-sweeps", "pending-runs", "cleanup", "pr-status", "run-notifications",
	"change-request-notifications", "task-stages", "run-triggers", "vcs-polling",
	"repository-identity", "job-token-cleanup",
	"run-secret-records",
}

// orchestratorOperations are the values recordError is called with.
var orchestratorOperations = []string{
	"cancel_preparations", "discard_waiting_plans", "fail_stuck_job", "fail_stuck_run", "find_overdue_holds",
	"find_stuck_jobs", "find_stuck_runs", "list_pending_runs", "move_waiting_preparation",
	"read_run_parents", "release_overdue_hold", "release_queue_dispatch", "reload_run",
	"request_run_configuration", "resolve_run_pool", "stamp_run_pool", "sweep_deleted_pool_syncs",
	"sweep_poolless_jobs",
}

const orchestratorMetricsEnv = "ORCHESTRATOR_METRICS_ENABLED"

type orchestratorMetrics struct {
	handler    http.Handler
	considered *prometheus.CounterVec
	queueTime  prometheus.Histogram
	failed     *prometheus.CounterVec
	recovered  *prometheus.CounterVec
	errors     *prometheus.CounterVec
	vcs        metrics.VCSRequests
	registry   *prometheus.Registry
}

func configureOrchestratorMetrics(watch *watchdog.Watchdog) (*orchestratorMetrics, error) {
	switch os.Getenv(orchestratorMetricsEnv) {
	case "", "false":
		return nil, nil //nolint:nilnil // metrics are disabled
	case "true":
		return newOrchestratorMetrics(watch), nil
	default:
		return nil, errors.New(orchestratorMetricsEnv + " must be true or false")
	}
}

func newOrchestratorMetrics(watch *watchdog.Watchdog) *orchestratorMetrics {
	registry := prometheus.NewRegistry()
	counter := func(name, help string, labels ...string) *prometheus.CounterVec {
		return prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "stackweaver", Subsystem: "orchestrator", Name: name, Help: help,
		}, labels)
	}
	m := &orchestratorMetrics{
		handler:    promhttp.HandlerFor(registry, promhttp.HandlerOpts{MaxRequestsInFlight: 2}),
		considered: counter("runs_considered_total", "Run routing observations by outcome.", "outcome"),
		failed:     counter("work_failed_total", "Work a sweep marked failed, by kind and reason.", "kind", "reason"),
		recovered:  counter("work_recovered_total", "Waiting work a sweep made available to launchers again, by action.", "action"),
		vcs:        metrics.NewVCSRequests(),
		registry:   registry,
		errors:     counter("errors_total", "Errors during routing and cleanup, by operation.", "operation"),
		queueTime: prometheus.NewHistogram(prometheus.HistogramOpts{
			Namespace: "stackweaver", Subsystem: "orchestrator", Name: "routing_queue_duration_seconds",
			Help:    "Time a run phase has been queued when the orchestrator writes its pool.",
			Buckets: []float64{1, 5, 10, 30, 60, 120, 300, 900, 1800, 3600},
		}),
	}
	for _, outcome := range []string{"stamped", "unchanged", "not_stamped", "skipped_gone", "error"} {
		m.considered.WithLabelValues(outcome)
	}
	for _, kind := range []string{"tofu_run", "ansible_job"} {
		m.failed.WithLabelValues(kind, "timeout")
	}
	for _, kind := range []string{"ansible_job", "work_item"} {
		m.failed.WithLabelValues(kind, "pool_deleted")
	}
	for _, action := range []string{"queue_dispatch_released", "poolless_job_stamped"} {
		m.recovered.WithLabelValues(action)
	}
	info := prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "stackweaver", Subsystem: "orchestrator", Name: "info", Help: "The orchestrator's release, always 1.",
		ConstLabels: prometheus.Labels{"version": cmp.Or(version, "unknown")},
	})
	info.Set(1)
	for _, operation := range orchestratorOperations {
		m.errors.WithLabelValues(operation)
	}
	registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.considered, m.queueTime, m.failed, m.recovered, m.errors, m.vcs, info, stateCollector{watch}, metrics.NewSchemaVersion(),
	)
	for _, name := range orchestratorLoops {
		registry.MustRegister(
			prometheus.NewGaugeFunc(prometheus.GaugeOpts{
				Namespace: "stackweaver", Subsystem: "orchestrator", Name: "loop_last_progress_timestamp_seconds",
				Help:        "Unix time of the last loop progress mark, or zero when the loop is not registered.",
				ConstLabels: prometheus.Labels{"loop": name},
			}, func() float64 {
				at, _ := watch.LoopProgress(name)
				if at.IsZero() {
					return 0
				}
				return float64(at.UnixNano()) / float64(time.Second)
			}),
			prometheus.NewGaugeFunc(prometheus.GaugeOpts{
				Namespace: "stackweaver", Subsystem: "orchestrator", Name: "loop_active",
				Help:        "Whether the loop is in a pass.",
				ConstLabels: prometheus.Labels{"loop": name},
			}, func() float64 {
				_, active := watch.LoopProgress(name)
				if active {
					return 1
				}
				return 0
			}),
		)
	}
	return m
}

func (m *orchestratorMetrics) withProbes(probes http.Handler) http.Handler {
	if m == nil {
		return probes
	}
	mux := http.NewServeMux()
	mux.Handle("/", probes)
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Second))
		m.handler.ServeHTTP(w, r)
	})
	return mux
}

type orchestratorMetricsKey struct{}

func metricsFrom(ctx context.Context) *orchestratorMetrics {
	m, _ := ctx.Value(orchestratorMetricsKey{}).(*orchestratorMetrics)
	return m
}

func (m *orchestratorMetrics) routed(outcome string) {
	if m != nil {
		m.considered.WithLabelValues(outcome).Inc()
	}
}

func (m *orchestratorMetrics) observeRoutingQueue(run *models.Run) {
	if m == nil {
		return
	}
	queued := run.CreatedAt
	if run.QueuedAt != nil {
		queued = *run.QueuedAt
	}
	if age := time.Since(queued); !queued.IsZero() && age >= 0 {
		m.queueTime.Observe(age.Seconds())
	}
}

func (m *orchestratorMetrics) workFailed(kind, reason string, count int64) {
	if m != nil {
		m.failed.WithLabelValues(kind, reason).Add(float64(count))
	}
}

func (m *orchestratorMetrics) recordError(operation string) {
	if m != nil {
		m.errors.WithLabelValues(operation).Inc()
	}
}

func (m *orchestratorMetrics) workRecovered(action string, count int64) {
	if m != nil {
		m.recovered.WithLabelValues(action).Add(float64(count))
	}
}

// describePool adds the database pool once it is open. The listener answers before that.
func (m *orchestratorMetrics) describePool(pool *sql.DB) {
	if m != nil {
		m.registry.MustRegister(collectors.NewDBStatsCollector(pool, "main"))
	}
}

var stateDesc = prometheus.NewDesc("stackweaver_orchestrator_state",
	"Lifecycle state of the orchestrator: 1 for the state it is in.", []string{"state"}, nil)

// stateCollector reads the state once for a scrape, so that exactly one of its series is 1.
type stateCollector struct{ watch *watchdog.Watchdog }

func (stateCollector) Describe(ch chan<- *prometheus.Desc) { ch <- stateDesc }

func (c stateCollector) Collect(ch chan<- prometheus.Metric) {
	current := c.watch.State()
	for state, name := range map[watchdog.State]string{
		watchdog.Starting: "starting", watchdog.Running: "running", watchdog.Stopping: "stopping", watchdog.Stalled: "stalled",
	} {
		value := 0.0
		if state == current {
			value = 1
		}
		ch <- prometheus.MustNewConstMetric(stateDesc, prometheus.GaugeValue, value, name)
	}
}
