// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/wakeup"
	"github.com/stretchr/testify/require"
)

func TestJobStart_WorkspaceQueueRefusesStaleOffers(t *testing.T) {
	f := setupAgentPrepFixture(t)
	replicaOne, _ := f.attemptRouter()
	replicaTwo, _ := f.attemptRouter()
	anchor := f.seedRun(t, f.runnerA1)
	t.Cleanup(func() {
		if err := f.db.Delete(&models.StateLock{}, "workspace_id = ?", anchor.WorkspaceID).Error; err != nil {
			t.Error(err)
		}
	})
	runners := repository.NewRunnerRepository(f.db)

	for i := range 200 {
		now := time.Now().Truncate(time.Microsecond)
		seedOffer := func(prefix string, launcher *models.Runner, created time.Time) (*models.Run, runnercontract.JobStartRequest) {
			t.Helper()
			run := &models.Run{
				ID: prefix + uuid.NewString()[:10], WorkspaceID: anchor.WorkspaceID, AgentPoolID: &f.poolA,
				RunnerID: &launcher.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply, CreatedAt: created,
			}
			if err := f.db.Create(run).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := f.db.Delete(&models.Run{}, "id = ?", run.ID).Error; err != nil {
					t.Error(err)
				}
			})
			offer, ok, err := runners.PrepareOffer(t.Context(), launcher.ID, runnercontract.PendingJob{JobID: run.ID, JobType: string(models.JobTypeTofuRun)})
			if err != nil || !ok {
				t.Fatalf("preparing valid offer for %s: %t, %v", run.ID, ok, err)
			}
			return run, runnercontract.JobStartRequest{RunnerID: launcher.ID.String(), Attempt: offer.Attempt, Phase: offer.Phase, RunType: offer.RunType}
		}

		later, laterOffer := seedOffer("run-z", f.runnerA2, now)
		earliest := now
		if i%2 == 0 {
			earliest = earliest.Add(-time.Second)
		}
		first, firstOffer := seedOffer("run-a", f.runnerA1, earliest)
		start := make(chan struct{})
		refused := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			<-start
			refused <- runnerDo(t, replicaTwo, "a2", http.MethodPost, "/api/v2/runner/jobs/"+later.ID+"/start", laterOffer)
		}()
		close(start)
		// In the first iteration the stale request arrives before the head's request.
		var loser *httptest.ResponseRecorder
		if i == 0 {
			loser = <-refused
		}
		winner := runnerDo(t, replicaOne, "a1", http.MethodPost, "/api/v2/runner/jobs/"+first.ID+"/start", firstOffer)
		if loser == nil {
			loser = <-refused
		}
		if winner.Code != http.StatusOK || loser.Code != http.StatusConflict || errorCode(t, loser.Body.Bytes()) != "workspace_queue" {
			t.Fatalf("iteration %d: head answered %d %s, follower answered %d %s", i, winner.Code, winner.Body, loser.Code, loser.Body)
		}
		var stored models.Run
		if err := f.db.First(&stored, "id = ?", later.ID).Error; err != nil {
			t.Fatal(err)
		}
		if stored.Status != models.RunStatusPending || stored.RunnerID != nil || stored.DispatchedAt != nil {
			t.Fatalf("iteration %d: follower status %s, runner %v, dispatched at %v", i, stored.Status, stored.RunnerID, stored.DispatchedAt)
		}
		if err := repository.NewRunRepository(f.db).ReleaseStateLock(first.WorkspaceID, first.ID); err != nil {
			t.Fatal(err)
		}
		if err := f.db.Model(&models.Run{}).Where("id IN ?", []string{first.ID, later.ID}).
			Update("status", models.RunStatusApplied).Error; err != nil {
			t.Fatal(err)
		}
	}
}

func TestLongPoll_WorkspaceQueueHandsOffToAWaitingLauncher(t *testing.T) {
	for _, outcome := range []string{
		"applied", "errored", "canceled", "discarded", "released hold",
		"failed capture", "capture failed during pre-plan", "capture failed at startup", "capture artifact refused",
		"failed capture shared by two runs",
	} {
		t.Run(outcome, func(t *testing.T) {
			var f *agentPrepFixture
			var capture *workItemRunnerFixture
			switch outcome {
			case "failed capture", "capture failed during pre-plan", "capture failed at startup", "capture artifact refused",
				"failed capture shared by two runs":
				capture = setupWorkItemRunner(t)
				f = capture.agentPrepFixture
			default:
				f = setupAgentPrepFixture(t)
			}
			heartbeat, redis, hub := f.longPollRouter(t, 20*time.Second)
			claims, _ := f.attemptRouter()
			reports, keys := f.jobDataRouter(t)
			var head *models.Run
			var item *models.WorkItem
			var stage *models.TaskStage
			var result *models.TaskResult
			runs := repository.NewRunRepository(f.db)
			if capture != nil {
				_, head = f.storedWorkspaceNaming(t, f.vcsConn)
				if err := f.db.Model(head).Update("operation", models.RunOperationPlanAndApply).Error; err != nil {
					t.Fatal(err)
				}
				head.Operation = models.RunOperationPlanAndApply
				if outcome == "capture failed at startup" {
					item = capture.requestConfigurationSnapshot(t, head)
					require.Contains(t, capture.offered(t, "a2"), item.ID)
				} else {
					item = capture.claimConfigurationSnapshot(t, head)
				}
				if outcome == "capture failed during pre-plan" {
					stage = &models.TaskStage{RunID: head.ID, Stage: models.TaskStagePrePlan, Status: models.TaskStageStatusRunning}
					require.NoError(t, f.db.Create(stage).Error)
					t.Cleanup(func() { require.NoError(t, f.db.Delete(stage).Error) })
					result = &models.TaskResult{TaskStageID: stage.ID, TaskName: "pre-plan check", Status: models.TaskResultStatusRunning}
					require.NoError(t, f.db.Create(result).Error)
					t.Cleanup(func() { require.NoError(t, f.db.Delete(result).Error) })
					started, err := runs.TransitionStatus(head.ID, []models.RunStatus{models.RunStatusPending}, models.RunStatusPrePlanRunning, nil)
					require.NoError(t, err)
					require.True(t, started)
				}
				capture.h.SetWakeup(hub, redis, 20*time.Second)
			} else {
				head = f.seedApplyingRun(t)
			}
			if outcome == "canceled" || outcome == "discarded" {
				status := models.RunStatusPending
				if outcome == "discarded" {
					status = models.RunStatusPlanned
				}
				if err := f.db.Model(head).Updates(map[string]any{
					"status": status, "runner_id": nil, "dispatched_at": nil, "holds_state": false,
				}).Error; err != nil {
					t.Fatal(err)
				}
				if outcome == "canceled" {
					cv := &models.ConfigurationVersion{WorkspaceID: head.WorkspaceID, Status: models.ConfigurationVersionStatusPending, Source: "tfe-api"}
					if err := f.db.Create(cv).Error; err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := f.db.Model(head).UpdateColumn("configuration_version_id", nil).Error; err != nil {
							t.Error(err)
						}
						if err := f.db.Delete(cv, "id = ?", cv.ID).Error; err != nil {
							t.Error(err)
						}
					})
					if err := f.db.Model(head).UpdateColumn("configuration_version_id", cv.ID).Error; err != nil {
						t.Fatal(err)
					}
				}
			} else if capture == nil {
				f.holdState(t, head)
				if code, _ := f.mintJobToken(t, reports, keys, "a1", head.ID, "head"); code != http.StatusOK {
					t.Fatalf("minting job token: %d", code)
				}
			}
			var sibling *models.Run
			if outcome == "failed capture shared by two runs" {
				var versionID string
				require.NoError(t, f.db.Model(&models.Run{}).Where("id = ?", head.ID).Pluck("configuration_version_id", &versionID).Error)
				sibling = &models.Run{
					WorkspaceID: head.WorkspaceID, AgentPoolID: head.AgentPoolID, Status: models.RunStatusPending,
					Operation: models.RunOperationPlanAndApply, ConfigurationVersionID: &versionID,
				}
				require.NoError(t, f.db.Create(sibling).Error)
				t.Cleanup(func() { require.NoError(t, f.db.Delete(&models.Run{}, "id = ?", sibling.ID).Error) })
			}
			follower := &models.Run{
				WorkspaceID: head.WorkspaceID, AgentPoolID: f.runnerA3.AgentPoolID, Status: models.RunStatusPending,
				Operation: models.RunOperationPlanAndApply,
			}
			allowWorkspace(t, f.db, *f.runnerA3.AgentPoolID, head.WorkspaceID)
			if capture != nil {
				version := &models.ConfigurationVersion{WorkspaceID: head.WorkspaceID, Status: models.ConfigurationVersionStatusUploaded, Source: "tfe-api"}
				if err := f.db.Create(version).Error; err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := f.db.Delete(version).Error; err != nil {
						t.Error(err)
					}
				})
				follower.ConfigurationVersionID = &version.ID
			}
			if err := f.db.Create(follower).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := runs.ReleaseStateLock(follower.WorkspaceID, follower.ID); err != nil {
					t.Error(err)
				}
				if err := f.db.Delete(&models.Run{}, "id = ?", follower.ID).Error; err != nil {
					t.Error(err)
				}
			})

			repository.SetRunWaker(func(pool uuid.UUID, _ bool) {
				wakeup.Publish(t.Context(), redis, pool.String())
			})
			t.Cleanup(func() { repository.SetRunWaker(nil) })
			ctx, cancel := context.WithCancel(t.Context())
			body, err := json.Marshal(runnercontract.HeartbeatRequest{
				RunnerID: f.runnerA3.ID.String(), Status: "online", AvailableCapacity: 1, WaitSeconds: 15,
			})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v2/runner/heartbeat", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Test-Key", "a3")
			rec := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				defer close(done)
				heartbeat.ServeHTTP(rec, req)
			}()
			defer func() {
				cancel()
				<-done
			}()
			waitUntil(t, "the launcher waits for a workspace run", func() bool { return hub.Waiting() == 1 })

			if outcome == "released hold" {
				f.cancelAsTheAPIDoes(t, head.ID)
				got, err := repository.ReserveFromPool(f.db, f.runnerA3.ID, *f.runnerA3.AgentPoolID, 1, repository.RunnerEngines{Tofu: true})
				if err != nil || len(got) != 0 {
					t.Fatalf("offers before the hold was released = %+v, %v", got, err)
				}
				select {
				case <-done:
					t.Fatal("the heartbeat ended before the canceled apply released state")
				default:
				}
			}
			if outcome == "applied" {
				base := "/api/v2/runner/jobs/" + head.ID
				if code, _, body := f.doJobData(t, reports, "head", jobDataCall{method: http.MethodPost, path: base + "/state", body: f.stateUpload()}); code != http.StatusOK {
					t.Fatalf("uploading the current apply's state: %d %s", code, body)
				}
			}
			eligible := time.Now()
			switch outcome {
			case "failed capture", "capture failed during pre-plan", "failed capture shared by two runs":
				rec := runnerDo(t, capture.r, "capture", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/complete",
					JobCompleteRequest{RunnerID: f.runnerA2.ID.String(), Status: "failed", ErrorMessage: "capture failed"})
				if rec.Code != http.StatusOK {
					t.Fatalf("reporting failed capture: %d %s", rec.Code, rec.Body)
				}
			case "capture failed at startup":
				rec := runnerDo(t, capture.r, "a2", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/complete",
					JobCompleteRequest{RunnerID: f.runnerA2.ID.String(), Attempt: 1, Status: "failed", ErrorMessage: "capture could not start"})
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			case "capture artifact refused":
				require.NoError(t, f.db.Model(&models.Organization{}).Where("id = ?", f.orgA).
					Update("allow_stored_vcs_credentials_on_agent_pools", false).Error)
				rec := runnerDo(t, capture.r, "capture", http.MethodGet, "/api/v2/runner/jobs/"+item.ID+"/artifacts", nil)
				require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
				require.Equal(t, runnercontract.ErrorCodeJobTerminal, errorCode(t, rec.Body.Bytes()))
			case "canceled":
				ok, err := runs.Cancel(head.ID, []models.RunStatus{models.RunStatusPending})
				if err != nil || !ok {
					t.Fatalf("canceling the queue head: %t, %v", ok, err)
				}
			case "discarded":
				ok, err := runs.Discard(head.ID, []models.RunStatus{models.RunStatusPlanned})
				if err != nil || !ok {
					t.Fatalf("discarding the current plan: %t, %v", ok, err)
				}
			case "applied", "errored", "released hold":
				reported := map[string]string{"applied": "completed", "errored": "failed", "released hold": "canceled"}[outcome]
				body := map[string]any{"runner_id": f.runnerA1.ID.String(), "status": reported}
				if code, _, answer := f.doJobData(t, reports, "head", jobDataCall{
					method: http.MethodPost, path: "/api/v2/runner/jobs/" + head.ID + "/complete", body: body,
				}); code != http.StatusOK {
					t.Fatalf("reporting %s: %d %s", reported, code, answer)
				}
			}
			if capture != nil {
				var stored models.Run
				require.NoError(t, f.db.Take(&stored, "id = ?", head.ID).Error)
				require.Equal(t, models.RunStatusErrored, stored.Status)
				var version models.ConfigurationVersion
				require.NoError(t, f.db.Take(&version, "id = ?", stored.ConfigurationVersionID).Error)
				require.Equal(t, models.ConfigurationVersionStatusErrored, version.Status)
				if sibling != nil {
					require.NoError(t, f.db.Take(sibling, "id = ?", sibling.ID).Error)
					require.Equal(t, models.RunStatusErrored, sibling.Status)
					require.Equal(t, stored.ErrorMessage, sibling.ErrorMessage)
				}
				if stage != nil {
					require.NoError(t, f.db.Take(stage, "id = ?", stage.ID).Error)
					require.Equal(t, models.TaskStageStatusCanceled, stage.Status)
					require.NoError(t, f.db.Take(result, "id = ?", result.ID).Error)
					require.Equal(t, models.TaskResultStatusCanceled, result.Status)
				}
			}

			select {
			case <-done:
			case <-time.After(time.Until(eligible.Add(10 * time.Second))):
				t.Fatal("eligible run was not offered within ten seconds")
			}
			var response runnercontract.HeartbeatResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &response); rec.Code != http.StatusOK || err != nil ||
				len(response.PendingJobs) != 1 || response.PendingJobs[0].JobID != follower.ID {
				t.Fatalf("heartbeat: %d %s, want offer for %s", rec.Code, rec.Body, follower.ID)
			}
			offer := response.PendingJobs[0]
			start := runnerDo(t, claims, "a3", http.MethodPost, "/api/v2/runner/jobs/"+follower.ID+"/start",
				runnercontract.JobStartRequest{RunnerID: f.runnerA3.ID.String(), Attempt: offer.Attempt, Phase: offer.Phase, RunType: offer.RunType})
			if start.Code != http.StatusOK || time.Since(eligible) > 10*time.Second {
				t.Fatalf("starting the next run: %d %s after %s", start.Code, start.Body, time.Since(eligible))
			}
		})
	}
}

func (f *agentPrepFixture) runQueueAPI() *gin.Engine {
	orgs := repository.NewOrganizationRepository(f.db)
	projects := repository.NewProjectRepository(f.db)
	handler := terraform.NewRunHandlerV2(repository.NewRunRepository(f.db), repository.NewWorkspaceRepository(f.db), orgs,
		auth.NewService(repository.NewUserRepository(f.db)), f.jobDataStore, repository.NewConfigurationVersionRepository(f.db),
		nil, nil, nil, nil, rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), projects), nil,
		nil, nil, repository.NewTaskStageRepository(f.db), nil, nil)
	api := gin.New()
	api.Use(testUserAuth())
	api.POST("/api/v2/runs/:id/actions/apply", handler.Apply)
	api.POST("/api/v2/runs/:id/actions/force-execute", handler.ForceExecute)
	return api
}

func (f *agentPrepFixture) seedQueueRun(t *testing.T, run *models.Run) {
	t.Helper()
	require.NoError(t, f.db.Create(run).Error)
	t.Cleanup(func() {
		require.NoError(t, repository.NewRunRepository(f.db).ReleaseStateLock(run.WorkspaceID, run.ID))
		require.NoError(t, f.db.Delete(run).Error)
	})
}

func TestRunApply_LostApplyCannotRetakeTheQueue(t *testing.T) {
	f := setupAgentPrepFixture(t)
	jobs, keys := f.jobDataRouter(t)
	claims, _ := f.attemptRouter()
	run := f.seedRunWithConfig(t, f.jobDataStore, gzTar(t, map[string]string{"main.tf": ""}))
	require.NoError(t, f.db.Model(run).Update("operation", models.RunOperationPlanAndApply).Error)
	lost := &models.Run{
		WorkspaceID: run.WorkspaceID, Status: models.RunStatusErrored, ErrorMessage: repository.LostDuringApply,
		Operation: models.RunOperationPlanAndApply, CreatedAt: run.CreatedAt.Add(-time.Minute),
	}
	f.seedQueueRun(t, lost)
	code, _ := f.mintJobToken(t, jobs, keys, "a1", run.ID, "plan-job")
	require.Equal(t, http.StatusOK, code)
	input := collectPlanInputs(t, jobs, "plan-job", run.ID)
	plan := []byte("PK\x03\x04 successor's saved plan")
	jobPath := "/api/v2/runner/jobs/" + run.ID
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, jobPath+"/plan", bytes.NewReader(plan))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Test-Key", "plan-job")
	req.Header.Set(runnercontract.PlanInvocationHeader, strings.Repeat("a", 64))
	req.Header.Set(runnercontract.PlanEngineHeader, strings.Repeat("b", 64))
	rec := httptest.NewRecorder()
	jobs.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	report := runnercontract.JobCompleteRequest{
		RunnerID: f.runnerA1.ID.String(), Attempt: 1, Phase: "plan", Status: "completed", HasChanges: true, ResourceAdditions: 1,
		GeneratedTFCEnvironment: &input.GeneratedTFCEnvironment,
	}
	rec = runnerDo(t, jobs, "plan-job", http.MethodPost, jobPath+"/complete", report)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	api, owner := f.runQueueAPI(), f.operatorOwner(t)
	apply := func(id string) *httptest.ResponseRecorder {
		return authzRequest(t, api, http.MethodPost, "/api/v2/runs/"+id+"/actions/apply", owner, nil)
	}
	rec = apply(lost.ID)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), run.ID)
	rec = apply(run.ID)
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())

	offer, ok, err := repository.NewRunnerRepository(f.db).PrepareOffer(t.Context(), f.runnerA1.ID,
		runnercontract.PendingJob{JobID: run.ID, JobType: string(models.JobTypeTofuRun)})
	require.NoError(t, err)
	require.True(t, ok)
	rec = runnerDo(t, claims, "a1", http.MethodPost, jobPath+"/start",
		runnercontract.JobStartRequest{RunnerID: f.runnerA1.ID.String(), Attempt: offer.Attempt, Phase: offer.Phase, RunType: offer.RunType})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = runnerDo(t, jobs, "a1", http.MethodPost, jobPath+"/token",
		runnercontract.JobTokenRequest{Attempt: offer.Attempt, Phase: offer.Phase, RunType: offer.RunType})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var token runnercontract.JobToken
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &token))
	f.reverify(t, keys, token, "apply-job")
	key := f.keys["apply-job"]
	t.Cleanup(func() {
		require.NoError(t, f.db.Delete(key).Error)
	})
	artifacts, _ := artifactsAs(t, jobs, "apply-job", run.ID, "", map[string]string{runnercontract.ArtifactSequenceHeader: "1"})
	require.Equal(t, input.StateInput, artifacts.StateInput)
	require.NotNil(t, artifacts.Plan)
	require.Equal(t, jobPath+"/plan", artifacts.Plan.Path)
	rec = runnerDo(t, jobs, "apply-job", http.MethodGet, artifacts.Plan.Path, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, plan, rec.Body.Bytes())
	rec = runnerDo(t, jobs, "apply-job", http.MethodPost, jobPath+"/state", f.stateUpload())
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	t.Cleanup(func() {
		require.NoError(t, f.db.Delete(&models.StateVersion{}, "run_id = ?", run.ID).Error)
	})
	rec = runnerDo(t, jobs, "apply-job", http.MethodPost, jobPath+"/complete", runnercontract.JobCompleteRequest{
		RunnerID: f.runnerA1.ID.String(), Attempt: offer.Attempt, Phase: "apply", Status: "completed",
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var applied models.Run
	require.NoError(t, f.db.Take(&applied, "id = ?", run.ID).Error)
	require.Equal(t, models.RunStatusApplied, applied.Status)
	require.NotNil(t, applied.CompletedAt)
	var version models.StateVersion
	require.NoError(t, f.db.Take(&version, "run_id = ?", run.ID).Error)
	require.Equal(t, run.WorkspaceID, version.WorkspaceID)
	require.NoError(t, f.db.Take(lost, "id = ?", lost.ID).Error)
	require.Equal(t, models.RunStatusErrored, lost.Status)
	require.Equal(t, repository.LostDuringApply, lost.ErrorMessage)
}

func TestForceExecute_RacesPredecessorClaim(t *testing.T) {
	f := setupAgentPrepFixture(t)
	claims, _ := f.attemptRouter()
	api, owner := f.runQueueAPI(), f.operatorOwner(t)
	anchor := f.seedRun(t, f.runnerA1)
	runs := repository.NewRunRepository(f.db)
	for range 20 {
		head := &models.Run{
			WorkspaceID: anchor.WorkspaceID, AgentPoolID: &f.poolA, RunnerID: &f.runnerA1.ID,
			Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply,
		}
		f.seedQueueRun(t, head)
		target := &models.Run{WorkspaceID: head.WorkspaceID, Status: models.RunStatusPending, Operation: head.Operation}
		f.seedQueueRun(t, target)
		offer, ok, err := repository.NewRunnerRepository(f.db).PrepareOffer(t.Context(), f.runnerA1.ID,
			runnercontract.PendingJob{JobID: head.ID, JobType: string(models.JobTypeTofuRun)})
		require.NoError(t, err)
		require.True(t, ok)
		start := make(chan struct{})
		claimed := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			<-start
			claimed <- runnerDo(t, claims, "a1", http.MethodPost, "/api/v2/runner/jobs/"+head.ID+"/start",
				runnercontract.JobStartRequest{RunnerID: f.runnerA1.ID.String(), Attempt: offer.Attempt, Phase: offer.Phase, RunType: offer.RunType})
		}()
		close(start)
		forced := authzRequest(t, api, http.MethodPost, "/api/v2/runs/"+target.ID+"/actions/force-execute", owner, nil)
		claim := <-claimed
		require.NoError(t, f.db.Take(head, "id = ?", head.ID).Error)
		require.NoError(t, f.db.Take(target, "id = ?", target.ID).Error)
		require.Equal(t, models.RunStatusPending, target.Status)
		if forced.Code == http.StatusAccepted {
			require.Equal(t, http.StatusConflict, claim.Code, claim.Body.String())
			require.Equal(t, models.RunStatusDiscarded, head.Status)
			require.Nil(t, head.DispatchedAt)
		} else {
			require.Equal(t, http.StatusConflict, forced.Code, forced.Body.String())
			require.Contains(t, forced.Body.String(), head.ID)
			require.Equal(t, http.StatusOK, claim.Code, claim.Body.String())
			require.Equal(t, models.RunStatusPlanning, head.Status)
			require.NotNil(t, head.DispatchedAt)
		}
		require.NoError(t, runs.ReleaseStateLock(head.WorkspaceID, head.ID))
		require.NoError(t, f.db.Model(&models.Run{}).Where("id IN ?", []string{head.ID, target.ID}).Update("status", models.RunStatusApplied).Error)
	}
}
