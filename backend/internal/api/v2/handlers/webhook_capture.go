package handlers

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/security/gitargs"
	"github.com/michielvha/stackweaver/core/services/vcs"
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
	// checkHead is whether a push must be at the head of its branch to run although the workspace never
	// captured its commit: it reached the workspace without a list of the files it changed.
	checkHead bool
}

// errStalePush is queueCapturedRun's error for a push whose branch has moved on since.
var errStalePush = errors.New("the branch is not at the pushed commit")

// maxPushAttempts bounds how often one push is decided again because another was captured meanwhile.
const maxPushAttempts = 5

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

// headOf returns the commit the workspace's branch points at, from its VCS provider.
func (h *VCSAppInstallationHandlerV2) headOf(ctx context.Context, ws *models.Workspace) (string, error) {
	if h.branchHead != nil {
		return h.branchHead(ctx, ws)
	}
	conn, err := h.connectionOf(ctx, ws)
	if err != nil {
		return "", err
	}
	return h.headOfBranch(ctx, conn, ws.VCSRepository, ws.VCSBranch)
}

// connectionOf loads the VCS connection a workspace names, as workspaceConnection does, bound to ctx.
func (h *VCSAppInstallationHandlerV2) connectionOf(ctx context.Context, ws *models.Workspace) (*models.VCSConnection, error) {
	if ws.VCSConnectionID == nil {
		return nil, errors.New("the workspace has no VCS connection")
	}
	conn, err := h.vcsConnectionRepo.OrganizationScope().WithContext(ctx).VCSConnectionForProject(*ws.VCSConnectionID, ws.ProjectID)
	if err != nil {
		return nil, fmt.Errorf("reading the VCS connection: %w", err)
	}
	return conn, nil
}

// headOfBranch returns the commit a branch points at, through conn.
func (h *VCSAppInstallationHandlerV2) headOfBranch(ctx context.Context, conn *models.VCSConnection, repository, branch string) (string, error) {
	// By name: a workspace stores no identifier of its repository, and the delivery was matched by name.
	comparer, owner, repo, err := providerOf[vcs.BranchComparer](h.vcsRegistry, conn, repository)
	if err != nil {
		return "", err
	}
	return comparer.BranchHead(ctx, conn, owner, repo, branch)
}

// providerOf returns the capability T of the connection's provider, and the owner and the name of the
// repository it is asked about.
func providerOf[T any](registry *vcs.ProviderRegistry, conn *models.VCSConnection, repository string) (capability T, owner, repo string, err error) {
	if registry == nil {
		return capability, "", "", errors.New("no VCS provider registry")
	}
	provider, err := registry.GetProvider(conn)
	if err != nil {
		return capability, "", "", err
	}
	capability, ok := provider.(T)
	if !ok {
		return capability, "", "", fmt.Errorf("%s cannot answer this about a repository", conn.Provider)
	}
	owner, repo, found := strings.Cut(repository, "/")
	if !found || owner == "" || repo == "" {
		return capability, "", "", fmt.Errorf("the repository %q is not named as owner/name", repository)
	}
	return capability, owner, repo, nil
}

// pushedPaths returns the paths a push changed on one branch, read through the workspace's connection: a
// delivery that lists files does not say that it lists them all. known is false when they cannot be told, for a new branch or when the
// provider does not answer: the caller counts every path as changed.
func (h *VCSAppInstallationHandlerV2) pushedPaths(ctx context.Context, ws *models.Workspace, update vcs.BranchUpdate) (paths []string, known bool) {
	if update.OldCommit == "" || branchDeleted(update.OldCommit) {
		return nil, false
	}
	list := h.changedPaths
	if list == nil {
		list = h.changedPathsOf
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cmp.Or(h.captureTimeout, defaultCaptureTimeout))
	defer cancel()
	paths, err := list(ctx, ws, update)
	if err != nil {
		logger.Warnf("Push to %s@%s: every path counts as changed for workspace %s: %v", ws.VCSRepository, update.Branch, ws.ID, err)
		return nil, false
	}
	return paths, true
}

func (h *VCSAppInstallationHandlerV2) changedPathsOf(ctx context.Context, ws *models.Workspace, update vcs.BranchUpdate) ([]string, error) {
	conn, err := h.connectionOf(ctx, ws)
	if err != nil {
		return nil, err
	}
	lister, owner, repo, err := providerOf[vcs.ChangedPathLister](h.vcsRegistry, conn, ws.VCSRepository)
	if err != nil {
		return nil, err
	}
	return lister.ChangedPaths(ctx, conn, owner, repo, update.OldCommit, update.Commit)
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

// createPushedRun creates the run of a push, unless its commit already has one. A commit that a later
// push has passed, or a push that asks for the check, runs only when the branch is at the commit:
// otherwise it is an old delivery, and the workspace would end on an older commit than its branch.
//
// The head is read before the workspace's lock is taken, so no connection waits for the provider. A
// push captured in between can have moved the branch again; the decision is then made anew.
func (h *VCSAppInstallationHandlerV2) createPushedRun(ctx context.Context, ws *models.Workspace, s captureSpec, cv *models.ConfigurationVersion, run *models.Run, supersede func(*gorm.DB, *repository.RunRepository, *repository.ConfigurationVersionRepository)) (bool, error) {
	for range maxPushAttempts {
		state, err := h.runRepo.PushState(ctx, ws.ID, s.commit)
		if err != nil {
			return false, err
		}
		if state.Past || s.checkHead {
			head, err := h.headOf(ctx, ws)
			if err != nil {
				return false, fmt.Errorf("reading the head of branch %s: %w", ws.VCSBranch, err)
			}
			if head != s.commit {
				return false, errStalePush
			}
		}
		if h.pushDecided != nil {
			h.pushDecided()
		}
		created, err := h.runRepo.CreatePushedContext(ctx, cv, run, state, supersede)
		if !errors.Is(err, repository.ErrPushOvertaken) {
			return created, err
		}
	}
	return false, repository.ErrPushOvertaken
}

// queueCapturedRun creates ws's run for a webhook delivery together with a configuration version
// in status fetching, pinned to the delivered commit (#938). The API clones nothing: the
// orchestrator requests the run's configuration_snapshot work item, and an executor fetches the
// commit with the workspace's own connection. supersede runs only when a pair is created. created
// is false when the commit already has one. The error is errStalePush for a push the branch has left
// behind.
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
	if s.speculative {
		created, err = h.runRepo.CreateCapturedContext(ctx, cv, run, supersede)
	} else {
		created, err = h.createPushedRun(ctx, ws, s, cv, run, supersede)
	}
	if err != nil {
		return nil, false, fmt.Errorf("queueing the run of workspace %s at %s: %w", ws.ID, s.commit, err)
	}
	return run, created, nil
}
