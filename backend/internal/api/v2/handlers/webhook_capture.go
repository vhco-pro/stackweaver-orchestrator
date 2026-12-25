package handlers

import (
	"cmp"
	"context"
	"fmt"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/security/gitargs"
	"gorm.io/gorm"
)

// captureSpec is the commit a webhook delivery asks one workspace to run, and where to fetch it.
type captureSpec struct {
	commit       string
	fetchRef     string // the ref a commit outside the branches is fetched by, such as refs/pull/7/head
	committer    string
	sourceBranch string
	prNumber     int
	speculative  bool
}

// defaultCaptureTimeout bounds the creation of one delivered run, its wait for the workspace's
// capture lock and for a database connection included.
const defaultCaptureTimeout = 15 * time.Second

// queueDeliveredRun is queueCapturedRun for a webhook request. The sender stops waiting for an
// answer after some seconds (GitHub after 10) and does not send the delivery again, so the capture
// outlives the request. Its own timeout keeps a workspace whose lock is held from taking the runs
// of the delivery's other workspaces with it, or holding a connection for good.
func (h *VCSAppInstallationHandlerV2) queueDeliveredRun(c *gin.Context, ws *models.Workspace, s captureSpec, supersede func(*gorm.DB, *repository.RunRepository, *repository.ConfigurationVersionRepository)) (run *models.Run, created bool, err error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), cmp.Or(h.captureTimeout, defaultCaptureTimeout))
	defer cancel()
	return h.queueCapturedRun(ctx, ws, s, supersede)
}

// inBackground runs work the delivery's answer does not wait for.
func (h *VCSAppInstallationHandlerV2) inBackground(what string, work func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				logger.Errorf("PANIC in the background work of a webhook delivery (%s): %v", what, r)
			}
		}()
		work()
	}()
}

// queueCapturedRun creates ws's run for a webhook delivery together with a configuration version
// in status fetching, pinned to the delivered commit (#938). The API clones nothing: the
// orchestrator requests the run's configuration_snapshot work item, and an executor fetches the
// commit with the workspace's own connection. supersede runs only when a pair is created. created
// is false when the commit already has one.
func (h *VCSAppInstallationHandlerV2) queueCapturedRun(ctx context.Context, ws *models.Workspace, s captureSpec, supersede func(*gorm.DB, *repository.RunRepository, *repository.ConfigurationVersionRepository)) (run *models.Run, created bool, err error) {
	if gitargs.CommitSHARe.FindString(s.commit) == "" {
		return nil, false, fmt.Errorf("delivered commit %q is not a commit id", s.commit)
	}
	if s.fetchRef != "" && gitargs.RefNameRe.FindString(s.fetchRef) == "" {
		return nil, false, fmt.Errorf("delivered ref %q is not a ref name", s.fetchRef)
	}
	cv := &models.ConfigurationVersion{
		WorkspaceID:   ws.ID,
		Status:        models.ConfigurationVersionStatusFetching,
		Source:        "tfe-vcs",
		AutoQueueRuns: true,
		Speculative:   s.speculative,
		CommitHash:    s.commit,
		FetchRef:      s.fetchRef,
		Committer:     s.committer,
		PRNumber:      s.prNumber,
		SourceBranch:  s.sourceBranch,
	}
	// TFE-compatible: a push runs plan and apply, applying when the workspace auto-applies; a pull
	// request runs a speculative plan only. The run stores the workspace's auto-apply as its own, as
	// a run created through the API does, because the plan's completion reads only the run's.
	run = &models.Run{
		WorkspaceID: ws.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply, AutoApplyAfterPlan: true,
		AutoApply: ws.AutoApply,
		Source:    models.RunSourceConfigurationVersion, // a VCS provider triggered it
	}
	if s.speculative {
		run.Operation, run.AutoApplyAfterPlan, run.AutoApply = models.RunOperationPlanOnly, false, false
	}
	created, err = h.runRepo.CreateCapturedContext(ctx, cv, run, supersede)
	if err != nil {
		return nil, false, fmt.Errorf("queueing the run of workspace %s at %s: %w", ws.ID, s.commit, err)
	}
	return run, created, nil
}
