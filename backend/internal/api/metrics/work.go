// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package metrics

import (
	"context"
	"database/sql"
	"fmt"
	"slices"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/prometheus/client_golang/prometheus"
)

// The kinds of work a launcher takes.
const (
	kindTofuRun    = "tofu_run"
	kindAnsibleJob = "ansible_job"
	kindWorkItem   = "work_item"
)

const (
	stateWaiting  = "waiting"
	stateReserved = "reserved"
	stateRunning  = "running"
)

// capacityUnrouted is work without a pool: the orchestrator has not routed it yet.
const capacityUnrouted = "unrouted"

var (
	workStates = []string{stateWaiting, stateReserved, stateRunning}
	capacities = []string{models.AgentPoolKindHosted, models.AgentPoolKindCustomer, capacityUnrouted}

	workDesc = prometheus.NewDesc("stackweaver_work",
		"Work of the whole installation that waits for a launcher, is reserved by one that has not started it, or runs.",
		[]string{"kind", "state", "capacity"}, nil)
	oldestWaitingDesc = prometheus.NewDesc("stackweaver_work_oldest_waiting_age_seconds",
		"Age of the oldest work that waits for a launcher. A job or sync that came back to its pool counts from then. Absent while nothing waits.",
		[]string{"kind", "capacity"}, nil)
)

// grouped turns rows with a runner_id, an agent_pool_id, a state and the time since when a waiting row
// waits into counts. Work that runs counts for the launcher that runs it, other work for its pool.
const grouped = `
SELECT w.state, COALESCE(CASE WHEN w.state = '` + stateRunning + `' THEN l.kind ELSE p.kind END, '` + capacityUnrouted + `') AS capacity,
       count(*), COALESCE(GREATEST(EXTRACT(EPOCH FROM now() - min(w.since)), 0), 0)::float8
FROM (%s) w
LEFT JOIN agent_pools p ON p.id = w.agent_pool_id
LEFT JOIN runners l ON l.id = w.runner_id
GROUP BY 1, 2`

// A reserved run is one its launcher has not started: for an apply dispatched_at says so, as in the
// claim inventory (repository.RunnerRepository.ActiveClaims). An apply that no launcher holds has
// waited since it was confirmed. An automatic apply has no such time, and its last change stands in.
var runsByState = fmt.Sprintf(grouped, `
	SELECT runner_id, agent_pool_id,
	       CASE WHEN runner_id IS NULL THEN '`+stateWaiting+`'
	            WHEN status = '`+string(models.RunStatusPlanning)+`' OR (status = '`+string(models.RunStatusApplying)+`' AND dispatched_at IS NOT NULL) THEN '`+stateRunning+`'
	            ELSE '`+stateReserved+`' END AS state,
	       CASE WHEN status = '`+string(models.RunStatusApplying)+`' THEN COALESCE(apply_started_at, updated_at) ELSE created_at END AS since
	FROM runs
	WHERE status IN ('`+string(models.RunStatusPending)+`', '`+string(models.RunStatusPrePlanCompleted)+`', '`+string(models.RunStatusApplying)+`')
	   OR (status = '`+string(models.RunStatusPlanning)+`' AND runner_id IS NOT NULL)`)

// Ansible jobs and work items share their states. One without queued_at is held back by a limit of its
// own, and no launcher is missing for it.
func queuedByState(table, pending, running string) string {
	return fmt.Sprintf(grouped, `
	SELECT runner_id, agent_pool_id,
	       CASE WHEN status = '`+running+`' THEN '`+stateRunning+`'
	            WHEN runner_id IS NOT NULL THEN '`+stateReserved+`'
	            ELSE '`+stateWaiting+`' END AS state,
	       queued_at AS since
	FROM `+table+`
	WHERE status = '`+running+`'
	   OR (status = '`+pending+`' AND (runner_id IS NOT NULL OR queued_at IS NOT NULL))`)
}

var workQueries = []struct{ kind, query string }{
	{kindTofuRun, runsByState},
	{kindAnsibleJob, queuedByState("ansible_jobs", string(models.AnsibleJobStatusPending), string(models.AnsibleJobStatusRunning))},
	{kindWorkItem, queuedByState("work_items", models.WorkItemStatusPending, models.WorkItemStatusRunning)},
}

// collectWork counts the work of every pool, with a 0 for each combination there is none of.
func collectWork(ctx context.Context, db *sql.DB) ([]prometheus.Metric, error) {
	var out []prometheus.Metric
	for _, q := range workQueries {
		counts, ages, err := countWork(ctx, db, q.query)
		if err != nil {
			return nil, fmt.Errorf("counting each %s: %w", q.kind, err)
		}
		for _, capacity := range capacities {
			for _, state := range workStates {
				out = append(out, prometheus.MustNewConstMetric(workDesc, prometheus.GaugeValue, counts[[2]string{state, capacity}], q.kind, state, capacity))
			}
			if age, ok := ages[capacity]; ok {
				out = append(out, prometheus.MustNewConstMetric(oldestWaitingDesc, prometheus.GaugeValue, age, q.kind, capacity))
			}
		}
	}
	return out, nil
}

// countWork runs one of workQueries: the counts by state and capacity, and the ages by capacity.
func countWork(ctx context.Context, db *sql.DB, query string) (counts map[[2]string]float64, ages map[string]float64, err error) {
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()
	counts, ages = map[[2]string]float64{}, map[string]float64{}
	for rows.Next() {
		var state, capacity string
		var count, age float64
		if err := rows.Scan(&state, &capacity, &count, &age); err != nil {
			return nil, nil, err
		}
		// A capacity this code does not know must not become a label, nor go missing unnoticed.
		if !slices.Contains(capacities, capacity) {
			return nil, nil, fmt.Errorf("unknown capacity %q", capacity)
		}
		counts[[2]string{state, capacity}] = count
		if state == stateWaiting {
			ages[capacity] = age
		}
	}
	return counts, ages, rows.Err()
}
