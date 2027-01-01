// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package metrics

import (
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

var storageMeasureKinds = []string{"state", "configuration", "logs", "artifacts", "cache", "registry", "snapshot"}

func newStorageMeasureFailures() *prometheus.CounterVec {
	counter := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "stackweaver_storage_measure_failures_total",
		Help: "Errors during scheduled organization storage measurement, including sizing errors.",
	}, []string{"kind"})
	for _, kind := range storageMeasureKinds {
		counter.WithLabelValues(kind)
	}
	return counter
}

// MeasureFailed counts an error during scheduled organization storage measurement.
func (m *Metrics) MeasureFailed(kind string) {
	if slices.Contains(storageMeasureKinds, kind) {
		m.storageMeasureFailures.WithLabelValues(kind).Inc()
	}
}

// OldestSnapshot records the age of the oldest storage snapshot observed by a pass.
func (m *Metrics) OldestSnapshot(age time.Duration) {
	m.storageOldestSnapshot.Set(age.Seconds())
}
