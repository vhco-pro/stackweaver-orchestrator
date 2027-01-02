// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package metrics_test

import (
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics/metricstest"
	"github.com/michielvha/stackweaver/core/models"
)

func TestDependencies(t *testing.T) {
	m := metrics.New()
	m.StorageRequest("read", "ok")
	m.StorageRequest("write", "error")
	m.StorageRequest("/acme/state", "error")
	m.VCSRequest(models.VCSProviderGitHub, "rate_limited")
	m.VCSRequest("acme.example", "ok")
	m.VCSRequest(models.VCSProviderGitLab, "acme")

	served := metricstest.Scrape(t, m.Handler())
	const storage, vcs = "stackweaver_storage_requests_total", "stackweaver_vcs_requests_total"
	for _, tc := range []struct {
		name   string
		labels []string
		want   float64
	}{
		{storage, []string{"operation", "read", "result", "ok"}, 1},
		{storage, []string{"operation", "write", "result", "error"}, 1},
		{storage, []string{"operation", "delete", "result", "error"}, 0},
		{storage, []string{"operation", "other", "result", "error"}, 1},
		{vcs, []string{"provider", "github", "result", "rate_limited"}, 1},
		{vcs, []string{"provider", "azure_devops", "result", "server"}, 0},
		{vcs, []string{"provider", "other", "result", "ok"}, 1},
		{vcs, []string{"provider", "gitlab", "result", "other"}, 1},
	} {
		if got, present := served.Value(tc.name, tc.labels...); !present || got != tc.want {
			t.Errorf("%s%v = %v (served: %t), want %v", tc.name, tc.labels, got, present, tc.want)
		}
	}
	if version, present := served.Value("stackweaver_schema_version"); !present || version < 1 {
		t.Errorf("stackweaver_schema_version = %v (served: %t), want the version of this build", version, present)
	}
	for _, problem := range metricstest.LabelProblems(served, nil, []string{"acme"}) {
		t.Error(problem)
	}

	var off *metrics.Metrics
	off.StorageRequest("read", "ok")
	off.VCSRequest(models.VCSProviderGitHub, "ok")
}
