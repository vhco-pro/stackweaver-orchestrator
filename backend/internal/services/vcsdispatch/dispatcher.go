// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsdispatch

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/keyqueue"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	coreansible "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

// Dispatcher acts on changes in repositories. The API dispatches the ones webhooks deliver and the
// orchestrator the ones it polls. A nil field turns off the part that needs it.
type Dispatcher struct {
	Connections *repository.VCSConnectionRepository
	Workspaces  *repository.WorkspaceRepository
	Runs        *repository.RunRepository
	Inventories *repository.AnsibleInventoryRepository
	Playbooks   *repository.AnsiblePlaybookRepository
	Events      *repository.WebhookEventRepository
	WorkItems   *coreansible.WorkItemService
	// Captures queues the runs that changes create by workspace. Every dispatcher of a process shares it.
	Captures *keyqueue.Queue
	// Polls holds the last commit handled per branch.
	Polls *repository.VCSPollRepository
	// Templates and Jobs launch the job templates that opted into push launches.
	Templates *repository.AnsibleJobTemplateRepository
	Jobs      *coreansible.JobService
	// Modules and ModuleVersions decide which modules publish a tag.
	Modules        *repository.ModuleRepository
	ModuleVersions *repository.ModuleVersionRepository
	// GitHubStatus and AzureDevOpsStatus post the checks of pull requests, linking to TargetURL's
	// address of the run. Providers refreshes the Azure DevOps token they are posted with.
	GitHubStatus      *vcs.GitHubStatusService
	AzureDevOpsStatus *vcs.AzureDevOpsStatusService
	Providers         *vcs.ProviderRegistry
	TargetURL         func(ws *models.Workspace, runID string) string
	// WorkspacesLoaded, when set, sees the workspaces a pull request matched by name, before they are
	// filtered and captured. Only tests set it (#1212).
	WorkspacesLoaded func([]models.Workspace)
	// BranchHead, PlaybookHead and ChangedPaths, when set, answer for the provider: the commit the branch
	// of a workspace or a playbook is at, and the paths a push changed on a workspace's branch. Only tests
	// set them.
	BranchHead   func(context.Context, *models.Workspace) (string, error)
	PlaybookHead func(context.Context, *models.AnsiblePlaybook) (string, error)
	ChangedPaths func(context.Context, *models.Workspace, vcs.BranchUpdate) ([]string, error)
	// PushDecided, when set, runs between the decision that a push may run and the transaction that creates
	// its run. PlaybooksLoaded sees the playbooks a push matched before it requests their captures, and
	// CaptureRequested each capture before the playbook's templates launch. Only tests set them.
	PushDecided      func()
	PlaybooksLoaded  func([]models.AnsiblePlaybook)
	CaptureRequested func(*models.WorkItem)
	// SyncTimeout bounds one inventory sync request; zero is 30 seconds.
	SyncTimeout time.Duration
	// CaptureTimeout bounds the creation of one run, its waits in Captures, for the workspace's capture lock
	// and for a database connection included; zero is 15 seconds. A workspace whose lock is held then does not
	// take the runs of the change's other workspaces with it.
	CaptureTimeout time.Duration
}

// Target is one connection a change reached, and what the change may do through it.
type Target struct {
	Connection models.VCSConnection
	// WorkspacesOnly leaves the playbooks, templates and inventories to the caller that moved the
	// branch's checkpoint to this commit.
	WorkspacesOnly bool
	// NewerCommit is set when the branch already moved past the change, which then does nothing
	// through this connection.
	NewerCommit string
	// Checkpoint is the branch's checkpoint, which was at the change's commit when the dispatch began.
	// Once it is elsewhere, a newer change took over and this one does nothing more. It is unset for a
	// change that no checkpoint orders.
	Checkpoint uuid.UUID
	// Files, when set, replaces the change's own list for this connection.
	Files *Files
}

// TargetsOf targets every connection without restriction.
func TargetsOf(conns []models.VCSConnection) []Target {
	targets := make([]Target, 0, len(conns))
	for i := range conns {
		targets = append(targets, Target{Connection: conns[i]})
	}
	return targets
}

// connections are the targets that keep passes, by connection.
func connections(targets []Target, keep func(*Target) bool) map[uuid.UUID]bool {
	ids := map[uuid.UUID]bool{}
	for i := range targets {
		if keep(&targets[i]) {
			ids[targets[i].Connection.ID] = true
		}
	}
	return ids
}

func current(t *Target) bool     { return t.NewerCommit == "" }
func ownsAnsible(t *Target) bool { return current(t) && !t.WorkspacesOnly }

// PushedWorkspaces finds candidates for the push and its admission check.
func (d *Dispatcher) PushedWorkspaces(ctx context.Context, change PushChange) ([]models.Workspace, error) {
	return d.Workspaces.MatchRepositoryDelivery(ctx, change.Provider, change.Repository, change.RepositoryID, change.Branch, targetConnectionIDs(change.Targets), change.Branch == change.DefaultBranch, false)
}

// PullRequestWorkspaces finds candidates for the pull request admission check.
func (d *Dispatcher) PullRequestWorkspaces(ctx context.Context, change PullRequestChange) ([]models.Workspace, error) {
	return d.Workspaces.MatchRepositoryDelivery(ctx, change.Provider, change.Repository, change.RepositoryID, change.BaseBranch, targetConnectionIDs(change.Targets), change.BaseBranch == change.DefaultBranch, true)
}

func targetConnectionIDs(targets []Target) []uuid.UUID {
	ids := make([]uuid.UUID, 0, len(targets))
	for _, target := range targets {
		ids = append(ids, target.Connection.ID)
	}
	return ids
}

// KeepWorkspaces keeps the workspaces that name one of the connections and belong to its
// organization. A change has no caller to authorize, so a row naming another organization's
// connection stops here: the scoped lookup finds none (AUD-102).
func (d *Dispatcher) KeepWorkspaces(workspaces []models.Workspace, conns map[uuid.UUID]bool) []models.Workspace {
	return d.KeepWorkspacesWithContext(context.Background(), workspaces, conns)
}

// KeepWorkspacesWithContext applies KeepWorkspaces with the caller's context.
func (d *Dispatcher) KeepWorkspacesWithContext(ctx context.Context, workspaces []models.Workspace, conns map[uuid.UUID]bool) []models.Workspace {
	kept := make([]models.Workspace, 0, len(workspaces))
	for i := range workspaces {
		ws := &workspaces[i]
		if ws.VCSConnectionID == nil || !conns[*ws.VCSConnectionID] {
			continue
		}
		if _, err := d.boundConnection(ctx, ws); err != nil {
			logger.Warnf("VCS change: workspace %s does not resolve its VCS connection; skipping: %v", ws.ID, err)
			continue
		}
		kept = append(kept, *ws)
	}
	return kept
}

// KeepInventories is KeepWorkspaces for inventories.
func (d *Dispatcher) KeepInventories(ctx context.Context, inventories []models.AnsibleInventory, conns map[uuid.UUID]bool) []models.AnsibleInventory {
	kept := make([]models.AnsibleInventory, 0, len(inventories))
	for i := range inventories {
		inv := &inventories[i]
		if inv.VCSConnectionID == nil || !conns[*inv.VCSConnectionID] {
			continue
		}
		if _, err := coreansible.InventoryVCSConnectionForProject(d.Connections.OrganizationScope().WithContext(ctx), inv.OrganizationID, *inv.VCSConnectionID, inv.ProjectID); err != nil {
			logger.Warnf("VCS change: inventory %s does not resolve its VCS connection; skipping: %v", inv.ID, err)
			continue
		}
		kept = append(kept, *inv)
	}
	return kept
}

// KeepPlaybooks is KeepWorkspaces for playbooks.
func (d *Dispatcher) KeepPlaybooks(ctx context.Context, playbooks []models.AnsiblePlaybook, conns map[uuid.UUID]bool) []models.AnsiblePlaybook {
	kept := make([]models.AnsiblePlaybook, 0, len(playbooks))
	for i := range playbooks {
		pb := &playbooks[i]
		if pb.VCSConnectionID == nil || !conns[*pb.VCSConnectionID] {
			continue
		}
		if _, err := d.Connections.OrganizationScope().WithContext(ctx).VCSConnectionForProject(*pb.VCSConnectionID, pb.ProjectID); err != nil {
			logger.Warnf("VCS change: playbook %s does not resolve its VCS connection; skipping: %v", pb.ID, err)
			continue
		}
		kept = append(kept, *pb)
	}
	return kept
}

// WorkspaceConnection loads the VCS connection a workspace names, within the workspace's
// organization, which is that of its project. It is how every change reaches a workspace's
// connection: to match the workspace, to clone for its run and to post a commit status. A row that
// names another organization's connection finds none (gorm.ErrRecordNotFound). The workspace must
// name a connection.
func (d *Dispatcher) WorkspaceConnection(ws *models.Workspace) (*models.VCSConnection, error) {
	return d.Connections.OrganizationScope().VCSConnectionForProject(*ws.VCSConnectionID, ws.ProjectID)
}

// transient reports whether err may go away by itself, so the work it stopped is worth repeating:
// a timeout, a lost connection, or a transaction or statement PostgreSQL gave up on.
func transient(err error) bool {
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		errors.Is(err, sql.ErrConnDone) || errors.Is(err, driver.ErrBadConn) || errors.As(err, &netErr) {
		return true
	}
	var state interface{ SQLState() string }
	if !errors.As(err, &state) || len(state.SQLState()) != 5 {
		return false
	}
	switch state.SQLState()[:2] {
	case "08", "40", "53", "55", "57": // connection, rollback, resources, lock, operator
		return true
	}
	return false
}
