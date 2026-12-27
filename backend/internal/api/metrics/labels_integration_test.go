// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package metrics_test

import (
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics/metricstest"
	"github.com/michielvha/stackweaver/core/models"
)

// TestLabels_OverSeededWork is the guard over everything the API serves: requests for the seeded
// things, a claim of every kind with every outcome, and the gauges over the seeded rows.
func TestLabels_OverSeededWork(t *testing.T) {
	db := metricsDB(t)
	s := seedWork(t, db)
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	m, r, srv := measuredAPI(t)
	m.DescribePool(pool)
	m.CollectDatabase(pool)
	requestEverything(t, func(method, path string) int { return request(t, srv, method, path) }, s.names)
	for _, kind := range []models.JobType{models.JobTypeTofuRun, models.JobTypeAnsibleJob, models.JobTypeWorkItem} {
		for _, outcome := range []metrics.ClaimOutcome{metrics.ClaimCompleted, metrics.ClaimFailed, metrics.ClaimCanceled, metrics.ClaimRequeued} {
			m.CountClaim(kind, outcome)
		}
	}
	served := metricstest.Scrape(t, m.Handler())
	for name := range metricstest.ServedLabels {
		if len(served[name].GetMetric()) == 0 {
			t.Errorf("%s is not served, so nothing of it was looked at", name)
		}
	}
	for _, p := range metricstest.LabelProblems(served, templates(r), append(s.names, "acme")) {
		t.Error(p)
	}
}
