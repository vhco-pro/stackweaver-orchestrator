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

var (
	launcherKinds    = []string{models.RunnerKindHosted, models.RunnerKindCustomer}
	launcherStatuses = []string{
		string(models.RunnerStatusOnline), string(models.RunnerStatusBusy), string(models.RunnerStatusOffline), string(models.RunnerStatusError),
	}

	launchersDesc = prometheus.NewDesc("stackweaver_launchers",
		"Registered launchers of the whole installation.", []string{"kind", "status"}, nil)
	slotsDesc = prometheus.NewDesc("stackweaver_launcher_slots_configured",
		"Jobs the online and busy launchers are configured to run at once. It says nothing about how many more they can take.",
		[]string{"kind"}, nil)
)

const launchersByStatus = `SELECT kind, status, count(*), COALESCE(sum(max_concurrent_jobs), 0) FROM runners GROUP BY kind, status`

// collectLaunchers counts every launcher, with a 0 for each combination there is none of.
func collectLaunchers(ctx context.Context, db *sql.DB) ([]prometheus.Metric, error) {
	rows, err := db.QueryContext(ctx, launchersByStatus)
	if err != nil {
		return nil, fmt.Errorf("counting the launchers: %w", err)
	}
	defer func() { _ = rows.Close() }()
	counts, slots := map[[2]string]float64{}, map[string]float64{}
	for rows.Next() {
		var kind, status string
		var count, configured float64
		if err := rows.Scan(&kind, &status, &count, &configured); err != nil {
			return nil, fmt.Errorf("counting the launchers: %w", err)
		}
		// A value this code does not know must not become a label, nor go missing unnoticed.
		if !slices.Contains(launcherKinds, kind) || !slices.Contains(launcherStatuses, status) {
			return nil, fmt.Errorf("unknown launcher kind %q or status %q", kind, status)
		}
		counts[[2]string{kind, status}] = count
		if status == string(models.RunnerStatusOnline) || status == string(models.RunnerStatusBusy) {
			slots[kind] += configured
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("counting the launchers: %w", err)
	}

	var out []prometheus.Metric
	for _, kind := range launcherKinds {
		for _, status := range launcherStatuses {
			out = append(out, prometheus.MustNewConstMetric(launchersDesc, prometheus.GaugeValue, counts[[2]string{kind, status}], kind, status))
		}
		out = append(out, prometheus.MustNewConstMetric(slotsDesc, prometheus.GaugeValue, slots[kind], kind))
	}
	return out, nil
}
