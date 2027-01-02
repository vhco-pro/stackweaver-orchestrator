// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package metrics holds what the API serves to Prometheus on its opt-in listener.
//
// Whoever the network lets reach that listener can read it, so no metric here names an
// organization, project, workspace, pool, runner, job or user: every label takes its values from a
// fixed set, a route's template or a status code.
package metrics

import (
	"database/sql"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics is the API's metrics and the registry that serves them. It is a registry of its own and
// never the library's global one, to which any dependency can add.
type Metrics struct {
	registry               *prometheus.Registry
	http                   httpMetrics
	claims                 *prometheus.CounterVec
	claimQueue             *prometheus.HistogramVec
	usageReconciled        *prometheus.CounterVec
	storageMeasureFailures *prometheus.CounterVec
	storageOldestSnapshot  prometheus.Gauge
	storageRequests        requestCounter
	vcsRequests            VCSRequests
	// collected is the handle the work and launcher gauges are read from.
	collected *sql.DB
}

// New returns the metrics of one API process, with the Go runtime and the process in them.
func New() *Metrics {
	m := &Metrics{
		registry:               prometheus.NewRegistry(),
		http:                   newHTTPMetrics(),
		claims:                 newClaims(),
		claimQueue:             newClaimQueue(),
		usageReconciled:        newUsageReconciled(),
		storageMeasureFailures: newStorageMeasureFailures(),
		storageRequests:        newStorageRequests(),
		vcsRequests:            NewVCSRequests(),
		storageOldestSnapshot: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "stackweaver_storage_oldest_snapshot_seconds",
			Help: "Age in seconds of the oldest storage snapshot observed at the start of the last measurement pass.",
		}),
	}
	m.registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.http.requests, m.http.duration, m.claims, m.claimQueue, m.usageReconciled,
		m.storageMeasureFailures, m.storageOldestSnapshot, m.storageRequests, m.vcsRequests, NewSchemaVersion(),
	)
	return m
}

// DescribePool adds the database pool that serves the API's requests, as go_sql_* with db_name main.
func (m *Metrics) DescribePool(pool *sql.DB) {
	m.registry.MustRegister(collectors.NewDBStatsCollector(pool, "main"))
}

// Handler serves the metrics in the Prometheus formats. A collector that fails leaves its own
// metrics out; the others are still served, with status 200.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{ErrorHandling: promhttp.ContinueOnError})
}
