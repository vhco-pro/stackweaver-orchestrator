// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/variable"
)

func TestRunnerArtifacts_RunOptionsSurviveAPlanRetry(t *testing.T) {
	f := setupClaimRouteFixture(t)
	f.handler.variableService = variable.NewServiceWithVariableSetsAndWorkspace(repository.NewVariableRepository(f.db),
		repository.NewVariableSetRepository(f.db), repository.NewWorkspaceRepository(f.db), secretVarsTestKey)
	runner := f.router.Group("/api/v2/runner", middleware.RunnerAuth(repository.NewRunnerRepository(f.db), nil))
	runner.GET("/jobs/:id/artifacts", middleware.JobData(), f.handler.GetJobArtifacts)
	cfg := startRouteCase{kind: "tofu", status: models.RunStatusPending, operation: models.RunOperationPlanAndApply, phase: "plan", runType: "plan"}
	id, _ := f.seedStart(t, cfg)
	var run models.Run
	if err := f.db.Take(&run, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	run.TargetAddrs = []string{`terraform_data.item["blue group"]`}
	run.ReplaceAddrs = []string{"terraform_data.item[1]"}
	run.SkipRefresh = true
	if err := f.db.Save(&run).Error; err != nil {
		t.Fatal(err)
	}
	input, err := repository.SealRunVariable(f.handler.cryptoService, "payload", "{ answer = 42 }")
	if err != nil {
		t.Fatal(err)
	}
	input.RunID = id
	if err := f.db.Create(&input).Error; err != nil {
		t.Fatal(err)
	}

	base := "/jobs/" + id
	claim := func(attempt int, phase, runType string) string {
		t.Helper()
		expected := runnercontract.JobStartRequest{RunnerID: f.runnerA1.ID.String(), Attempt: attempt, Phase: phase, RunType: runType}
		rec := f.do(t, f.token, http.MethodPost, base+"/start", expected)
		if rec.Code != http.StatusOK {
			t.Fatalf("start attempt %d = %d (%s)", attempt, rec.Code, rec.Body)
		}
		rec = f.do(t, f.token, http.MethodPost, base+"/token", runnercontract.JobTokenRequest{
			Attempt: attempt, Phase: phase, RunType: runType,
		})
		var token runnercontract.JobToken
		if err := json.Unmarshal(rec.Body.Bytes(), &token); err != nil || rec.Code != http.StatusOK || token.Token == "" {
			t.Fatalf("minting job token for attempt %d: status %d, error %v", attempt, rec.Code, err)
		}
		return token.Token
	}
	checkArtifacts := func(token string, planning bool) runnercontract.TofuArtifacts {
		t.Helper()
		rec := f.do(t, token, http.MethodGet, base+"/artifacts", nil, map[string]string{runnercontract.ArtifactSequenceHeader: "1"})
		var artifacts struct {
			runnercontract.TofuArtifacts
			Options *struct {
				Targets      []string `json:"target_addrs"`
				Replacements []string `json:"replace_addrs"`
				SkipRefresh  bool     `json:"skip_refresh"`
			} `json:"plan_options"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &artifacts); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("getting artifacts: status %d, error %v (%s)", rec.Code, err, rec.Body)
		}
		options := artifacts.Options
		if planning && (options == nil || !slices.Equal(options.Targets, run.TargetAddrs) ||
			!slices.Equal(options.Replacements, run.ReplaceAddrs) || !options.SkipRefresh) {
			t.Error("plan artifacts did not carry the run's stored options")
		}
		if !planning && options != nil {
			t.Error("apply artifacts carry plan options")
		}
		if artifacts.Variables["payload"] != "{ answer = 42 }" || !slices.Contains(artifacts.VariablesHCL, "payload") {
			t.Error("artifacts did not carry the run's HCL input")
		}
		for _, name := range []string{"TFC_RUN_ID", "TF_VAR_TFC_RUN_ID"} {
			if got := artifacts.GeneratedTFCEnvironment[name]; got != id {
				t.Errorf("attempt environment %s = %q, want %q", name, got, id)
			}
		}
		return artifacts.TofuArtifacts
	}

	checkArtifacts(claim(1, "plan", "plan"), true)
	failure := f.startupFailure(cfg)
	failure.Unplaced = true
	if rec := f.do(t, f.token, http.MethodPost, base+"/complete", failure); rec.Code != http.StatusOK {
		t.Fatalf("requeue after startup failure = %d (%s)", rec.Code, rec.Body)
	}
	planToken := claim(2, "plan", "plan")
	plan := checkArtifacts(planToken, true)
	report := runnercontract.JobCompleteRequest{
		RunnerID: f.runnerA1.ID.String(), Attempt: 2, Phase: "plan", Status: "completed",
		HasChanges: true, ResourceAdditions: 1, GeneratedTFCEnvironment: &plan.GeneratedTFCEnvironment,
	}
	if rec := f.do(t, planToken, http.MethodPost, base+"/complete", report); rec.Code != http.StatusOK {
		t.Fatalf("completing plan = %d (%s)", rec.Code, rec.Body)
	}
	original := plan.GeneratedTFCEnvironment["TFC_WORKSPACE_NAME"]
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).Update("name", original+"-renamed").Error; err != nil {
		t.Fatal(err)
	}

	// Move to the state confirmation leaves for the apply claim.
	if err := f.db.Model(&run).Updates(map[string]any{
		"status": models.RunStatusApplying, "runner_id": nil, "dispatched_at": nil, "plan_completed_at": time.Now(),
	}).Error; err != nil {
		t.Fatal(err)
	}
	applied := checkArtifacts(claim(3, "apply", "apply"), false)
	for _, name := range []string{"TFC_WORKSPACE_NAME", "TF_VAR_TFC_WORKSPACE_NAME"} {
		if got := applied.GeneratedTFCEnvironment[name]; got == "" || got != original {
			t.Errorf("apply %s = %q, want planned name %q", name, got, original)
		}
	}
}

func TestWebhookPush_DoesNotReuseRunOptions(t *testing.T) {
	f := setupCapture(t)
	earlier := models.Run{
		WorkspaceID: f.wsApp.ID, Status: models.RunStatusApplied, Operation: models.RunOperationPlanAndApply,
		TargetAddrs: []string{"terraform_data.item"}, ReplaceAddrs: []string{"terraform_data.other"}, SkipRefresh: true,
		Variables: []models.RunVariable{{Key: "token", SealedValue: "fixture"}},
	}
	if err := repository.NewRunRepository(f.db).Create(&earlier); err != nil {
		t.Fatal(err)
	}
	f.github(t, "push", f.githubPush(captureHead))
	pairs := f.pairs(t, f.wsApp)
	if len(pairs) != 2 || pairs[0].run.ID != earlier.ID || pairs[1].cv.CommitHash != captureHead {
		t.Fatal("push did not create its own run and configuration version")
	}
	next := pairs[1].run
	keys, err := repository.NewRunRepository(f.db).RunVariableKeys(next.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(next.TargetAddrs) != 0 || len(next.ReplaceAddrs) != 0 || next.SkipRefresh || next.RefreshOnly || len(keys) != 0 {
		t.Fatal("push inherited options from a previous run")
	}
}
