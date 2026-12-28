// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package metrics

import (
	"github.com/michielvha/stackweaver/core/models"
	"github.com/prometheus/client_golang/prometheus"
)

func newUsageReconciled() *prometheus.CounterVec {
	counter := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "stackweaver_usage_reconciler_closed_total",
		Help: "Usage execution records closed by the reconciler after their work no longer held the claim.",
	}, []string{"kind"})
	for _, kind := range []string{models.UsageKindPlan, models.UsageKindApply, models.UsageKindAnsibleJob, models.UsageKindSync} {
		counter.WithLabelValues(kind)
	}
	return counter
}

// ReconcilerClosed counts an execution record the usage reconciler closed.
func (m *Metrics) ReconcilerClosed(kind string) {
	switch kind {
	case models.UsageKindPlan, models.UsageKindApply, models.UsageKindAnsibleJob, models.UsageKindSync:
		m.usageReconciled.WithLabelValues(kind).Inc()
	}
}
