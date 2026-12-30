// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// #1476: a re-queued lost apply is applying with no claim (dispatched_at NULL) and still carries
// the lost attempt's number, so the stored progress belongs to the lost attempt. GetApply serves
// none of it until a launcher claims the run, and serves it again once claimed.
func TestGetApplyServesNoProgressBeforeTheClaim(t *testing.T) {
	for _, protected := range []bool{true, false} {
		name := "logs"
		if protected {
			name = "protected"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", map[bool]string{true: "true", false: "false"}[protected])
			f := setupStateVersionContract(t)

			// The lost attempt (attempt 1) left progress: one row completed, one failed.
			if err := f.db.Model(&models.Run{}).Where("id = ?", f.runID).Updates(map[string]any{
				"attempt": 1, "apply_started_at": time.Now().UTC(), "dispatched_at": nil,
			}).Error; err != nil {
				t.Fatal(err)
			}
			phase := "apply"
			if protected {
				phase = runnercontract.MutationProgressPhase(1)
			}
			lost := &models.RunPhaseState{RunID: f.runID, Phase: phase, Resources: models.ResourceStates{
				{Address: "terraform_data.a", Status: "completed", Action: "create"},
				{Address: "terraform_data.b", Status: "failed", Action: "create", ErrorMessage: "boom"},
			}, Summary: models.PhaseSummary{Additions: 1, Failed: 1}}
			if protected {
				index := 0
				lost.Resources[0].ResourceIndex = &index
			}
			phaseStates := repository.NewRunPhaseStateRepository(f.db)
			if err := phaseStates.Upsert(lost); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.db.Where("run_id = ?", f.runID).Delete(&models.RunPhaseState{}).Error })

			orgs := repository.NewOrganizationRepository(f.db)
			h := &RunHandlerV2{
				runRepo: repository.NewRunRepository(f.db), workspaceRepo: repository.NewWorkspaceRepository(f.db),
				authService: auth.NewService(repository.NewUserRepository(f.db)),
				rbacService: rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
				orgRepo:     orgs, storageClient: f.store, phaseStateRepo: phaseStates,
			}
			f.router.GET("/runs/:id/apply", h.GetApply)
			applyResources := func() []ApplyResourceState {
				t.Helper()
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/runs/"+f.runID+"/apply", nil)
				req.Header.Set("X-Test-User", f.owner.ID.String())
				resp := httptest.NewRecorder()
				f.router.ServeHTTP(resp, req)
				if resp.Code != http.StatusOK {
					t.Fatalf("GET apply: status %d: %s", resp.Code, resp.Body.String())
				}
				var doc struct {
					Data struct {
						Attributes ApplyAttributes `json:"attributes"`
					} `json:"data"`
				}
				if err := json.Unmarshal(resp.Body.Bytes(), &doc); err != nil {
					t.Fatal(err)
				}
				return doc.Data.Attributes.ApplyResources
			}

			if got := applyResources(); len(got) != 0 {
				t.Fatalf("before the claim GET apply served the lost attempt's progress: %+v", got)
			}

			// Once a launcher has claimed the run, the stored progress is the current attempt's.
			if err := f.db.Model(&models.Run{}).Where("id = ?", f.runID).Update("dispatched_at", time.Now().UTC()).Error; err != nil {
				t.Fatal(err)
			}
			got := applyResources()
			if len(got) != 2 {
				t.Fatalf("after the claim GET apply served %d resources, want 2: %+v", len(got), got)
			}
			if protected && (got[0].ResourceIndex == nil || *got[0].ResourceIndex != 0) {
				t.Fatal("GET apply did not return the stored plan index of zero")
			}
			if got[1].ResourceIndex != nil {
				t.Fatal("GET apply returned an index for progress stored without one")
			}
		})
	}
}
