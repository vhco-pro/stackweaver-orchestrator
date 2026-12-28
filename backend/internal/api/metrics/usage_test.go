// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package metrics_test

import (
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics/metricstest"
	"github.com/michielvha/stackweaver/backend/internal/services/usage"
	"github.com/michielvha/stackweaver/core/models"
)

func TestReporter_CountsOnTheRegistry(t *testing.T) {
	m := metrics.New()
	var reporter usage.Reporter = m
	reporter.ReconcilerClosed(models.UsageKindPlan)
	reporter.ReconcilerClosed(models.UsageKindPlan)
	reporter.ReconcilerClosed(models.UsageKindApply)
	reporter.ReconcilerClosed("unexpected-kind")

	served := metricstest.Scrape(t, m.Handler())
	const name = "stackweaver_usage_reconciler_closed_total"
	for kind, want := range map[string]float64{
		models.UsageKindPlan: 2, models.UsageKindApply: 1,
		models.UsageKindAnsibleJob: 0, models.UsageKindSync: 0,
	} {
		if got, present := served.Value(name, "kind", kind); !present || got != want {
			t.Errorf("%s{kind=%q} = %v (served: %t), want %v", name, kind, got, present, want)
		}
	}
	if _, present := served.Value(name, "kind", "unexpected-kind"); present {
		t.Error("the counter serves a label outside the execution kinds")
	}
}
