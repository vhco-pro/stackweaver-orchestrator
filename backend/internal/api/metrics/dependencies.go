// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package metrics

import (
	"slices"

	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/prometheus/client_golang/prometheus"
)

var (
	storageOperations = []string{"read", "write", "stat", "delete", "other"}
	storageResults    = []string{"ok", "not_found", "conflict", "error"}

	vcsProviders = []string{
		string(models.VCSProviderGit), string(models.VCSProviderGitHub), string(models.VCSProviderGitLab),
		string(models.VCSProviderBitbucket), string(models.VCSProviderAzureDevOps), "other",
	}
	vcsResults = []string{
		"ok", models.VCSErrorAuth, models.VCSErrorRateLimited, models.VCSErrorNotFound, models.VCSErrorServer,
		models.VCSErrorNetwork, models.VCSErrorHostKey, models.VCSErrorCertificate, models.VCSErrorAddressRefused, "other",
	}
)

// requestCounter counts the requests to a system the platform depends on. A value outside the two
// sets is counted as other, or as an error, and never becomes a label.
type requestCounter struct {
	*prometheus.CounterVec
	first, results []string
	unknownResult  string
}

func newRequestCounter(name, help, label string, first, results []string, unknownResult string) requestCounter {
	c := requestCounter{
		CounterVec: prometheus.NewCounterVec(prometheus.CounterOpts{Name: name, Help: help}, []string{label, "result"}),
		first:      first, results: results, unknownResult: unknownResult,
	}
	for _, v := range first {
		for _, result := range results {
			c.WithLabelValues(v, result)
		}
	}
	return c
}

func (c requestCounter) count(first, result string) {
	if !slices.Contains(c.first, first) {
		first = "other"
	}
	if !slices.Contains(c.results, result) {
		result = c.unknownResult
	}
	c.WithLabelValues(first, result).Inc()
}

func newStorageRequests() requestCounter {
	return newRequestCounter("stackweaver_storage_requests_total",
		"HTTP requests to object storage by operation and result, each retry included.",
		"operation", storageOperations, storageResults, "error")
}

// StorageRequest counts a request to object storage, as storage.ObserveRequest. It does nothing on a
// nil receiver, which is an API without metrics.
func (m *Metrics) StorageRequest(operation, result string) {
	if m != nil {
		m.storageRequests.count(operation, result)
	}
}

// VCSRequests counts the requests a process makes to VCS providers for its connections. The API and
// the orchestrator both make them, and each serves its own.
type VCSRequests struct{ requestCounter }

// NewVCSRequests returns the counter with every combination at 0.
func NewVCSRequests() VCSRequests {
	return VCSRequests{newRequestCounter("stackweaver_vcs_requests_total",
		"Requests to VCS providers by provider and result.", "provider", vcsProviders, vcsResults, "other")}
}

// Count counts a request, as the callback of vcs.Observer.CountCalls.
func (r VCSRequests) Count(provider models.VCSProvider, result string) {
	r.count(string(provider), result)
}

// VCSRequest counts a request to a VCS provider. It does nothing on a nil receiver.
func (m *Metrics) VCSRequest(provider models.VCSProvider, result string) {
	if m != nil {
		m.vcsRequests.Count(provider, result)
	}
}

// NewSchemaVersion returns the gauge of the database schema version this build works with. Processes
// that disagree are an upgrade that did not finish.
func NewSchemaVersion() prometheus.Gauge {
	gauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "stackweaver_schema_version",
		Help: "Database schema version this process works with.",
	})
	// A build whose version does not parse refuses to start, so it is never scraped.
	if version, err := schema.BinaryVersion(); err == nil {
		gauge.Set(float64(version))
	}
	return gauge
}
