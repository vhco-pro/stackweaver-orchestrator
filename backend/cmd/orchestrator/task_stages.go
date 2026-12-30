// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/michielvha/logger"
	terraformHandlers "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/progress"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/lanes"
	"github.com/michielvha/stackweaver/core/services/runtask"
)

// Run-task stage driver (the 7th orchestrator worker). Each tick:
//
//  1. runs `pending` with a pending pre_plan stage move to pre_plan_running (the dispatch claim
//     refuses gated runs, so this is what opens the pre_plan gate's webhook phase);
//  2. stages whose run reached the matching *_running status are CLAIMED (a pending→running
//     conditional UPDATE that exactly one orchestrator instance wins) and their webhooks fired,
//     one signed POST per task result, each carrying a freshly minted access token;
//  3. finalize backstop: running stages whose results are all terminal are folded by the shared
//     engine (the callback handler is the primary finalizer; this catches its failures);
//  4. timeout sweep: no progress for taskResultTimeout (default 10m, TFE contract) or running
//     longer than taskResultMaxDuration (default 60m) errors the remaining results and finalizes
//     (mandatory → run fails; advisory-only → stage passes).
//
// Timeouts are env-tunable (STACKWEAVER_TASK_RESULT_TIMEOUT / _MAX_DURATION, Go durations) so the
// runtime verification can exercise the sweep without waiting 10 minutes.

func taskTimeouts() (progress, cap time.Duration) {
	progress, cap = 10*time.Minute, 60*time.Minute
	if v := os.Getenv("STACKWEAVER_TASK_RESULT_TIMEOUT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			progress = d
		}
	}
	if v := os.Getenv("STACKWEAVER_TASK_RESULT_MAX_DURATION"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			cap = d
		}
	}
	return progress, cap
}

// taskStageDeps bundles what the worker needs per tick.
type taskStageDeps struct {
	runRepo         *repository.RunRepository
	stageRepo       *repository.TaskStageRepository
	resultRepo      *repository.TaskResultRepository
	configVerRepo   *repository.ConfigurationVersionRepository
	orgRepo         *repository.OrganizationRepository
	userRepo        *repository.UserRepository
	taskSvc         *runtask.Service
	taskRepo        *repository.RunTaskRepository
	engine          *runtask.Engine
	appURL          string // public UI base (run_app_url / workspace_app_url)
	apiURL          string // public API base (callback / plan json / config download URLs)
	progressTimeout time.Duration
	maxDuration     time.Duration
	lanes           *lanes.Lanes // sends the stage webhooks, one stage at a time per organization

	// continuationPage is how many finished stages one tick resumes runs behind (50 when zero), and
	// continuationCursor is where the next tick's page starts.
	continuationPage   int
	continuationCursor repository.StageCursor
}

const (
	// startablePerOrganization is how many startable stages one pass reads per organization, and
	// settlePerPass how many stages it settles.
	startablePerOrganization = 20
	settlePerPass            = 200
)

func processTaskStages(ctx context.Context, d *taskStageDeps) {
	// 1. Open pre_plan gates: pending runs with a pending pre_plan stage start their task phase.
	if awaiting, err := d.stageRepo.ListPrePlanAwaiting(20); err != nil {
		logger.Warnf("task stages: list pre_plan awaiting: %v", err)
	} else {
		for i := range awaiting {
			ok, err := d.runRepo.TransitionStatus(awaiting[i].RunID,
				[]models.RunStatus{models.RunStatusPending}, models.RunStatusPrePlanRunning, nil)
			if err != nil {
				logger.Warnf("task stages: move run %s to pre_plan_running: %v", awaiting[i].RunID, err)
			} else if ok {
				logger.Infof("run %s entered pre_plan task stage", awaiting[i].RunID)
			}
			progress.Report(ctx)
		}
	}

	// 2. Claim startable stages and fire their webhooks, apart from this loop: a task server that
	// does not answer holds up the stages of the organization that named it and no other gate.
	if startable, err := d.stageRepo.ListStartable(ctx, startablePerOrganization); err != nil {
		logger.Warnf("task stages: list startable: %v", err)
	} else {
		lanes.Serve(ctx, d.lanes, startable, d.startStage)
	}

	// A stage that finished without moving its run on: the process that finished it stopped, its
	// second write failed, or a read of the continuation failed. Nothing else picks such a run up.
	d.resumeUncontinued(ctx)

	// 3+4. Finalize backstop and timeout sweep over running stages.
	now := time.Now()
	running, err := d.stageRepo.ListRunningToSettle(now.Add(-d.maxDuration), now.Add(-d.progressTimeout), settlePerPass)
	if err != nil {
		logger.Warnf("task stages: list running: %v", err)
		return
	}
	for i := range running {
		stage := &running[i]

		timedOut := false
		if stage.RunningAt != nil && now.Sub(*stage.RunningAt) > d.maxDuration {
			timedOut = true
		} else if stage.LastProgressAt != nil && now.Sub(*stage.LastProgressAt) > d.progressTimeout {
			timedOut = true
		}
		if timedOut {
			msg := fmt.Sprintf("timed out: no result within %s (progress) / %s (total)", d.progressTimeout, d.maxDuration)
			if err := d.resultRepo.TimeoutNonTerminal(stage.ID, msg); err != nil {
				logger.Warnf("task stages: timeout results of %s: %v", stage.ID, err)
				progress.Report(ctx)
				continue
			}
			// Reload so the engine folds the errored results.
			if reloaded, err := d.stageRepo.GetByID(stage.ID); err == nil {
				stage = reloaded
			}
			logger.Infof("task stage %s timed out; folding verdicts", stage.ID)
		}

		if err := d.engine.FinalizeStage(stage); err != nil {
			logger.Warnf("task stages: finalize %s: %v", stage.ID, err)
		}
		progress.Report(ctx)
	}
}

// startStage claims a startable stage and fires its webhooks. What the webhooks need is read before the
// claim, so that a failed read leaves the stage for the next pass. A process that stops after the claim
// leaves the stage running without some of its webhooks, and the timeout sweep then settles it: a
// mandatory task without an answer fails its run.
func (d *taskStageDeps) startStage(ctx context.Context, id string) {
	stage, err := d.stageRepo.WithContext(ctx).GetByID(id)
	if err != nil {
		logger.Warnf("task stages: load stage %s: %v", id, err)
		return
	}
	run, err := d.runRepo.WithContext(ctx).GetByID(stage.RunID)
	if err != nil {
		logger.Warnf("task stages: load run %s: %v", stage.RunID, err)
		return
	}
	org, err := d.orgRepo.WithContext(ctx).GetByID(run.Workspace.Project.OrganizationID)
	if err != nil {
		logger.Warnf("task stages: load org for run %s: %v", stage.RunID, err)
		return
	}
	claimed, err := d.stageRepo.WithContext(ctx).ClaimStart(id)
	if err != nil {
		logger.Warnf("task stages: claim stage %s: %v", id, err)
		return
	}
	if !claimed {
		return // another orchestrator instance won
	}
	d.fireStageWebhooks(ctx, stage, run, org)
}

// resumeUncontinued resumes one page of runs waiting behind a finished stage. The next tick starts
// after this page, and from the start again once a page comes back short, so a run the sweep
// cannot move never holds back the runs behind it.
func (d *taskStageDeps) resumeUncontinued(ctx context.Context) {
	page := d.continuationPage
	if page <= 0 {
		page = 50
	}
	uncontinued, err := d.stageRepo.ListUncontinued(d.continuationCursor, page)
	if err != nil {
		logger.Warnf("task stages: list uncontinued: %v", err)
		return
	}
	if len(uncontinued) < page {
		d.continuationCursor = repository.StageCursor{}
	} else {
		last := uncontinued[len(uncontinued)-1]
		d.continuationCursor = repository.StageCursor{CreatedAt: last.CreatedAt, ID: last.ID}
	}
	for i := range uncontinued {
		if err := d.engine.ResumeRun(&uncontinued[i]); err != nil {
			logger.Warnf("task stages: resume run %s after stage %s: %v", uncontinued[i].RunID, uncontinued[i].ID, err)
		}
		progress.Report(ctx)
	}
}

// runTaskBase builds the run and workspace fields every run-task request of stage carries. The
// run's creation is written through jsonapi.FormatTime, as every API timestamp is: the UTC
// instant in RFC 3339, ending in Z.
func runTaskBase(stage *models.TaskStage, run *models.Run, org *models.Organization, appURL string) runtask.Request {
	return runtask.Request{
		PayloadVersion:            1,
		Stage:                     stage.Stage,
		Capabilities:              runtask.Capabilities{Outcomes: true},
		OrganizationName:          org.Name,
		IsSpeculative:             false,
		RunAppURL:                 fmt.Sprintf("%s/app/%s/workspaces/%s/runs/%s", appURL, org.Name, run.Workspace.Name, run.ID),
		RunCreatedAt:              jsonapi.FormatTime(run.CreatedAt),
		RunID:                     run.ID,
		WorkspaceAppURL:           fmt.Sprintf("%s/app/%s/workspaces/%s", appURL, org.Name, run.Workspace.Name),
		WorkspaceID:               run.WorkspaceID,
		WorkspaceName:             run.Workspace.Name,
		WorkspaceWorkingDirectory: run.Workspace.WorkingDirectory,
	}
}

// stagePayload is runTaskBase with the directory the run works in, which a prepared configuration
// keeps from its version. A directory that cannot be read leaves the workspace's.
func (d *taskStageDeps) stagePayload(ctx context.Context, stage *models.TaskStage, run *models.Run, org *models.Organization) runtask.Request {
	base := runTaskBase(stage, run, org, d.appURL)
	directory, err := d.runRepo.WorkingDirectory(ctx, run)
	if err != nil {
		logger.Warnf("task stages: %v", err)
		return base
	}
	base.WorkspaceWorkingDirectory = directory
	return base
}

// fireStageWebhooks POSTs one signed request per task result of a freshly claimed stage. Delivery
// failure marks that result `unreachable` (TFE semantics); the engine folds verdicts as callbacks
// arrive (or immediately, if every delivery failed).
//
// Delivery checks follow ctx, the item's time limit. Result writes and the final fold can still
// run after the deadline.
func (d *taskStageDeps) fireStageWebhooks(ctx context.Context, stage *models.TaskStage, run *models.Run, org *models.Organization) {
	base := d.stagePayload(ctx, stage, run, org)
	if run.CreatedBy != nil {
		if u, err := d.userRepo.WithContext(ctx).GetByID(*run.CreatedBy); err == nil {
			base.RunCreatedBy = u.Email
		}
	}
	// The configuration version is loaded within the run's workspace before anything of it goes
	// into the payload: the request is sent to an external service together with a URL to
	// download the uploaded code, and a run row stored before the API checked may name a
	// configuration version of another workspace. That one is not found, and the payload carries
	// no configuration version at all.
	if run.ConfigurationVersionID != nil {
		if cv, err := d.configVerRepo.WithContext(ctx).GetByIDForWorkspace(*run.ConfigurationVersionID, run.WorkspaceID); err == nil && cv != nil {
			cvID := cv.ID
			base.ConfigurationVersionID = &cvID
			dl := fmt.Sprintf("%s/api/v2/configuration-versions/%s/download", d.apiURL, cvID)
			base.ConfigurationVersionDownloadURL = &dl
			base.IsSpeculative = cv.Speculative
			if cv.SourceBranch != "" {
				b := cv.SourceBranch
				base.VCSBranch = &b
			}
			if cv.CommitHash != "" {
				h := cv.CommitHash
				base.VCSCommitHash = &h
			}
		}
	}
	if stage.Stage != models.TaskStagePrePlan {
		planURL := fmt.Sprintf("%s/api/v2/plans/%s/json-output", d.apiURL, run.ID)
		base.PlanJSONAPIURL = &planURL
	}

	for i := range stage.TaskResults {
		live, err := d.stageRepo.WithContext(ctx).CanDeliver(stage.ID)
		if err != nil {
			logger.Warnf("checking the delivery of stage %s: %v", stage.ID, err)
			for _, unsent := range stage.TaskResults[i:] {
				if _, err := d.resultRepo.SetStatus(unsent.ID, []string{models.TaskResultStatusPending},
					models.TaskResultStatusUnreachable, "Could not check whether the task can be delivered", ""); err != nil {
					logger.Warnf("recording unreachable task result %s: %v", unsent.ID, err)
				}
			}
			break
		}
		if !live {
			return
		}
		result := &stage.TaskResults[i]
		payload, approved, refusal := d.requestFor(ctx, base, stage, run, result)
		if refusal != "" {
			logger.Warnf("task stages: result %s: %s", result.ID, refusal)
			if _, err := d.resultRepo.SetStatus(result.ID, []string{models.TaskResultStatusPending},
				models.TaskResultStatusUnreachable, refusal, ""); err != nil {
				logger.Warnf("recording unreachable task result %s: %v", result.ID, err)
			}
			continue
		}
		payload.TaskResultID = result.ID
		payload.TaskResultEnforcementLevel = result.EnforcementLevel
		payload.TaskResultCallbackURL = fmt.Sprintf("%s/api/v2/task-results/%s/callback", d.apiURL, result.ID)

		var deliveryErr error
		if approved == "" {
			deliveryErr = d.taskSvc.Deliver(ctx, result.TaskURL, result.HMACKeyEncrypted, payload)
		} else {
			deliveryErr = d.taskSvc.DeliverPrivatePlan(ctx, result.TaskURL, approved, result.HMACKeyEncrypted, payload)
		}
		if deliveryErr != nil {
			logger.Warnf("task stages: delivery failed for result %s", result.ID)
			_, _ = d.resultRepo.SetStatus(result.ID, []string{models.TaskResultStatusPending}, models.TaskResultStatusUnreachable,
				"Task delivery failed", "")
			continue
		}
		logger.Infof("task webhook delivered: result %s (%s, %s) for run %s", result.ID, result.TaskName, stage.Stage, run.ID)
	}

	// Fold immediately if all results are terminal.
	if reloaded, err := d.stageRepo.GetByID(stage.ID); err == nil {
		if err := d.engine.FinalizeStage(reloaded); err != nil {
			logger.Warnf("task stages: finalize after delivery for %s: %v", stage.ID, err)
		}
	}
}

// requestFor gives the task a token and download URLs for the data it may read.
func (d *taskStageDeps) requestFor(ctx context.Context, payload runtask.Request, stage *models.TaskStage, run *models.Run, result *models.TaskResult) (request runtask.Request, approved, refusal string) {
	const unavailable = "Task authorization unavailable"
	claims := terraformHandlers.TaskPlanTokenClaims{ResultID: result.ID, StageID: stage.ID, RunID: run.ID, WorkspaceID: run.WorkspaceID}
	if stage.Stage == models.TaskStagePrePlan {
		claims.Purpose = "callback"
	} else {
		digest, err := runtask.PlanContentDigest(run)
		if errors.Is(err, repository.ErrPrivatePlanUnavailable) {
			return payload, "", "This run has no plan data to share with the task"
		}
		if err != nil {
			return payload, "", unavailable
		}
		claims.PlanSHA256 = digest
		claims.Purpose = runtask.EffectivePlanData(result.PlanData)
		if claims.Purpose == models.TaskPlanStructure {
			payload.ConfigurationVersionDownloadURL = nil
		}
		if claims.Purpose == models.TaskPlanFull {
			grant, err := d.lookupPlanGrant(ctx, run, result)
			if err != nil {
				return payload, "", unavailable
			}
			claims.GrantRevision, claims.DestinationRevision = grant.Revision, grant.DestinationRevision
			approved = grant.Destination
		}
	}
	payload.AccessToken = terraformHandlers.MintTaskPlanToken(claims)
	if payload.AccessToken == "" {
		return payload, "", unavailable
	}
	return payload, approved, ""
}

// lookupPlanGrant retries temporary lookup failures within the delivery deadline.
func (d *taskStageDeps) lookupPlanGrant(ctx context.Context, run *models.Run, result *models.TaskResult) (models.TaskPlanGrant, error) {
	grant, err := runtask.PrivatePlanGrant(ctx, d.taskRepo, run, result)
	for attempt := 1; attempt < 3 && err != nil && !errors.Is(err, repository.ErrPrivatePlanUnavailable); attempt++ {
		select {
		case <-ctx.Done():
			return models.TaskPlanGrant{}, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
		grant, err = runtask.PrivatePlanGrant(ctx, d.taskRepo, run, result)
	}
	return grant, err
}
