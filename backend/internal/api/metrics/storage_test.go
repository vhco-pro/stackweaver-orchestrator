// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package metrics_test

import (
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics/metricstest"
	"github.com/michielvha/stackweaver/backend/internal/services/storageusage"
)

func TestReporter_OnTheRegistry(t *testing.T) {
	m := metrics.New()
	reporter, ok := any(m).(storageusage.Reporter)
	if !ok {
		t.Fatal("the API metrics registry has no storage measurement reporter")
	}

	reporter.MeasureFailed("state")
	reporter.MeasureFailed("state")
	reporter.MeasureFailed("snapshot")
	reporter.MeasureFailed("unexpected-kind")
	reporter.OldestSnapshot(90*time.Second + 500*time.Millisecond)

	served := metricstest.Scrape(t, m.Handler())
	const failures = "stackweaver_storage_measure_failures_total"
	if help := served[failures].GetHelp(); !strings.Contains(help, "sizing errors") {
		t.Errorf("%s help = %q, want it to mention sizing errors", failures, help)
	}
	for kind, want := range map[string]float64{
		"state": 2, "snapshot": 1, "configuration": 0, "logs": 0,
		"artifacts": 0, "cache": 0, "registry": 0,
	} {
		if got, present := served.Value(failures, "kind", kind); !present || got != want {
			t.Errorf("%s{kind=%q} = %v (served: %t), want %v", failures, kind, got, present, want)
		}
	}
	for _, problem := range metricstest.LabelProblems(served, nil, nil) {
		t.Error(problem)
	}

	const age = "stackweaver_storage_oldest_snapshot_seconds"
	if got, present := served.Value(age); !present || got != 90.5 {
		t.Errorf("%s = %v (served: %t), want 90.5", age, got, present)
	}
	reporter.OldestSnapshot(5 * time.Second)
	if got, present := metricstest.Scrape(t, m.Handler()).Value(age); !present || got != 5 {
		t.Errorf("%s after the next observation = %v (served: %t), want 5", age, got, present)
	}
}
