// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package metrics_test

import (
	"slices"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics/metricstest"
	"github.com/prometheus/client_golang/prometheus"
)

// defaultFamilies are the names the library's global registry holds.
func defaultFamilies(t *testing.T) []string {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range families {
		names = append(names, f.GetName())
	}
	return names
}

// TestRegistryServesTheRuntime: a new registry serves the Go runtime and the process, and leaves the
// library's global registry, which any dependency can write to, as it was.
func TestRegistryServesTheRuntime(t *testing.T) {
	before := defaultFamilies(t)
	served := metricstest.Scrape(t, metrics.New().Handler())
	if v, ok := served.Value("go_goroutines"); !ok || v < 1 {
		t.Errorf("go_goroutines = %v (served: %t), want at least 1", v, ok)
	}
	if v, ok := served.Value("process_start_time_seconds"); !ok || v <= 0 {
		t.Errorf("process_start_time_seconds = %v (served: %t), want a time", v, ok)
	}
	if after := defaultFamilies(t); !slices.Equal(before, after) {
		t.Errorf("the global registry changed from %v to %v", before, after)
	}

	// What a dependency adds to the global registry is not ours to serve.
	foreign := prometheus.NewCounter(prometheus.CounterOpts{Name: "foreign_total", Help: "Another library's counter."})
	prometheus.MustRegister(foreign)
	t.Cleanup(func() { prometheus.Unregister(foreign) })
	if _, ok := metricstest.Scrape(t, metrics.New().Handler()).Value("foreign_total"); ok {
		t.Error("the endpoint serves a metric of the global registry")
	}
}
