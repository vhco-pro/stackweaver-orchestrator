// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package metrics

import (
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/prometheus/client_golang/prometheus"
)

var claimKinds = [...]models.JobType{models.JobTypeTofuRun, models.JobTypeAnsibleJob, models.JobTypeWorkItem}

// ClaimOutcome is what became of a claim when the report that ended it was stored.
type ClaimOutcome string

// The outcomes of a claim. Requeued is work its launcher could not place, which is back in its pool.
const (
	ClaimCompleted ClaimOutcome = "completed"
	ClaimFailed    ClaimOutcome = "failed"
	ClaimCanceled  ClaimOutcome = "canceled"
	ClaimRequeued  ClaimOutcome = "requeued"
)

// newClaims returns the counter with every combination at 0, so that the first claim of a kind is an
// increase and not a new series, which a rate leaves out.
func newClaims() *prometheus.CounterVec {
	claims := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "stackweaver_work_claims_total",
		Help: "Claims of work that a report of a launcher or an executor ended, by the outcome that was stored. The plan and the apply of a run are two claims.",
	}, []string{"kind", "outcome"})
	for _, kind := range claimKinds {
		for _, outcome := range []ClaimOutcome{ClaimCompleted, ClaimFailed, ClaimCanceled, ClaimRequeued} {
			claims.WithLabelValues(string(kind), string(outcome))
		}
	}
	return claims
}

// CountClaim counts a claim of kind that ended with outcome. Call it once the end is committed. It
// does nothing on a nil receiver, which is an API without metrics, or without an outcome, which is a
// report that ended no claim.
func (m *Metrics) CountClaim(kind models.JobType, outcome ClaimOutcome) {
	if m == nil || outcome == "" {
		return
	}
	m.claims.WithLabelValues(string(kind), string(outcome)).Inc()
}

func newClaimQueue() *prometheus.HistogramVec {
	queue := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "stackweaver_work_queue_duration_seconds",
		Help:    "Time work waited before its launcher claimed it.",
		Buckets: []float64{1, 5, 10, 30, 60, 120, 300, 900, 1800, 3600},
	}, []string{"kind"})
	for _, kind := range claimKinds {
		queue.WithLabelValues(string(kind))
	}
	return queue
}

// ObserveClaimQueue records the wait for a newly committed claim of kind.
func (m *Metrics) ObserveClaimQueue(kind models.JobType, queuedAt, claimedAt *time.Time) {
	if m == nil || queuedAt == nil || queuedAt.IsZero() || claimedAt == nil {
		return
	}
	if waited := claimedAt.Sub(*queuedAt); waited >= 0 {
		m.claimQueue.WithLabelValues(string(kind)).Observe(waited.Seconds())
	}
}
