// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The run contract as go-tfe drives it, through the full router and real token auth (#1227,
// #1076, #1077):
//
//   - a run that names no configuration version uses the newest uploaded, non-speculative one;
//   - a run that names a speculative configuration version and sends plan-only false is refused,
//     and one that leaves plan-only unset is a plan-only run;
//   - `allow-empty-apply` is stored and read back;
//   - the workspace run list leaves plan-only runs out unless filter[operation] names them, and
//     honors the other RunListOptions filters; a run created with allow-empty-apply is an empty_apply.
//
// It runs against the golden harness's throwaway database, which is dropped afterwards.
//
//	go test -tags integration ./internal/api/v2/routes/ -run TestTFERunCorrectness

//go:build integration

package routes_test

import (
	"context"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	tfe "github.com/hashicorp/go-tfe"
	"github.com/michielvha/stackweaver/core/models"
)

func TestTFERunCorrectness_GoTFE(t *testing.T) {
	requireTestDatabase(t)
	h := setupGoldenHarness(t)
	srv := httptest.NewServer(h.router)
	t.Cleanup(srv.Close)
	client, err := tfe.NewClient(&tfe.Config{Address: srv.URL, Token: h.token, RetryServerErrors: false})
	if err != nil {
		t.Fatalf("go-tfe client: %v", err)
	}
	ctx := context.Background()

	ws, err := client.Workspaces.Create(ctx, "demo", tfe.WorkspaceCreateOptions{Name: tfe.String("run-correct-" + uuid.NewString()[:8])})
	if err != nil {
		t.Fatalf("Workspaces.Create: %v", err)
	}
	// newVersion creates a configuration version through go-tfe and marks it uploaded, as an
	// upload would; the harness has no object storage to upload to.
	newVersion := func(t *testing.T, speculative bool) *tfe.ConfigurationVersion {
		t.Helper()
		cv, err := client.ConfigurationVersions.Create(ctx, ws.ID, tfe.ConfigurationVersionCreateOptions{
			AutoQueueRuns: tfe.Bool(false), Speculative: tfe.Bool(speculative),
		})
		if err != nil {
			t.Fatalf("ConfigurationVersions.Create: %v", err)
		}
		if err := h.db.Model(&models.ConfigurationVersion{}).Where("id = ?", cv.ID).
			Update("status", models.ConfigurationVersionStatusUploaded).Error; err != nil {
			t.Fatal(err)
		}
		return cv
	}

	current := newVersion(t, false)
	speculative := newVersion(t, true)
	if _, err := client.ConfigurationVersions.Create(ctx, ws.ID, tfe.ConfigurationVersionCreateOptions{AutoQueueRuns: tfe.Bool(false)}); err != nil {
		t.Fatalf("a pending configuration version: %v", err)
	}

	t.Run("an implicit run uses the newest usable configuration version", func(t *testing.T) {
		run, err := client.Runs.Create(ctx, tfe.RunCreateOptions{Workspace: ws, AllowEmptyApply: tfe.Bool(true)})
		if err != nil {
			t.Fatalf("Runs.Create: %v", err)
		}
		if run.ConfigurationVersion == nil || run.ConfigurationVersion.ID != current.ID {
			t.Errorf("configuration version %+v, want %s", run.ConfigurationVersion, current.ID)
		}
		if !run.AllowEmptyApply {
			t.Error("allow-empty-apply was not kept")
		}
		read, err := client.Runs.Read(ctx, run.ID)
		if err != nil {
			t.Fatalf("Runs.Read: %v", err)
		}
		if !read.AllowEmptyApply {
			t.Error("allow-empty-apply did not read back")
		}
	})

	t.Run("a speculative configuration version refuses plan-only false", func(t *testing.T) {
		_, err := client.Runs.Create(ctx, tfe.RunCreateOptions{Workspace: ws, ConfigurationVersion: speculative, PlanOnly: tfe.Bool(false)})
		if err == nil {
			t.Fatal("an applyable run of a speculative configuration version was created")
		}
		if !strings.Contains(err.Error(), "speculative configuration version") {
			t.Errorf("refusal %q does not name the speculative configuration version", err)
		}
		run, err := client.Runs.Create(ctx, tfe.RunCreateOptions{Workspace: ws, ConfigurationVersion: speculative})
		if err != nil {
			t.Fatalf("a run taking plan-only from the configuration version: %v", err)
		}
		if !run.PlanOnly {
			t.Error("a run of a speculative configuration version that left plan-only unset is not plan-only")
		}
	})

	t.Run("the run list follows RunListOptions", func(t *testing.T) {
		list := func(t *testing.T, opts *tfe.RunListOptions) []string {
			t.Helper()
			runs, err := client.Runs.List(ctx, ws.ID, opts)
			if err != nil {
				t.Fatalf("Runs.List: %v", err)
			}
			if runs.Pagination == nil {
				t.Fatal("the run list has no pagination metadata")
			}
			ids := make([]string, len(runs.Items))
			for i, r := range runs.Items {
				ids[i] = r.ID
			}
			if runs.TotalCount != len(ids) {
				t.Errorf("total-count %d for %d runs", runs.TotalCount, len(ids))
			}
			return ids
		}
		everything := "plan_only,plan_and_apply,destroy,empty_apply"
		all := list(t, &tfe.RunListOptions{Operation: everything})
		listed := list(t, nil)
		planOnly := list(t, &tfe.RunListOptions{Operation: string(tfe.RunOperationPlanOnly)})
		emptyApply := list(t, &tfe.RunListOptions{Operation: string(tfe.RunOperationEmptyApply)})
		if len(all) != 2 || len(listed) != 1 || len(planOnly) != 1 || !slices.Equal(emptyApply, listed) {
			t.Fatalf("all %v, default %v, plan-only %v, empty apply %v; want two runs: the empty apply, listed by default, and a plan-only one",
				all, listed, planOnly, emptyApply)
		}
		if slices.Contains(listed, planOnly[0]) {
			t.Errorf("the default list holds the plan-only run %s", planOnly[0])
		}
		// Each filter is checked with a value that keeps one run and one that keeps none, so a
		// filter the server ignored fails.
		if err := h.db.Model(&models.Run{}).Where("id = ?", emptyApply[0]).Update("status", models.RunStatusApplied).Error; err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			opts tfe.RunListOptions
			want []string
		}{
			{tfe.RunListOptions{Operation: everything, Status: "pending"}, planOnly},
			{tfe.RunListOptions{Operation: everything, Status: "applied"}, emptyApply},
			{tfe.RunListOptions{Operation: everything, Source: string(tfe.RunSourceAPI)}, all},
			{tfe.RunListOptions{Operation: everything, Source: string(tfe.RunSourceConfigurationVersion)}, nil},
			{tfe.RunListOptions{Operation: everything, Search: emptyApply[0]}, emptyApply},
		} {
			if got := list(t, &tc.opts); !slices.Equal(got, tc.want) && (len(got) != 0 || len(tc.want) != 0) {
				t.Errorf("%+v: %v, want %v", tc.opts, got, tc.want)
			}
		}
	})
}
