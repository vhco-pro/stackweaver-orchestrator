// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsdispatch

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/keyqueue"
	tfservice "github.com/michielvha/stackweaver/backend/internal/services/terraform"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	coreansible "github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// PushChange is a branch that moved to a new commit.
type PushChange struct {
	Targets      []Target
	Provider     models.VCSProvider
	Repository   string // owner/name, or project/name on Azure DevOps
	RepositoryID string
	Branch       string
	// DefaultBranch is the repository's default branch, which the workspaces without a branch follow. It is
	// empty when the source of the change did not name it.
	DefaultBranch string
	// PreviousCommit is the commit the branch was at, empty when unknown.
	PreviousCommit string
	Commit         string
	Committer      string
	Files          Files
	// FilesInRepository is set when Files are not what the push changed on this branch, and the repository
	// has to be asked for them.
	FilesInRepository bool
	// AtHead is whether the provider has just named Commit as the branch's head, which tells a branch that
	// was moved back to an earlier commit from an old delivery sent again. Unlisted is whether the push said
	// nothing usable about its files, so that it runs only when the branch is at its commit.
	AtHead, Unlisted bool
	Source           string // models.VCSChangeSourceWebhook or models.VCSChangeSourcePoll
	Payload          string // the delivery's body, empty for a poll
}

// target is the target of a connection, nil when the change does not name it.
func (c *PushChange) target(conn uuid.UUID) *Target {
	for i := range c.Targets {
		if c.Targets[i].Connection.ID == conn {
			return &c.Targets[i]
		}
	}
	return nil
}

// errOvertaken stops a run whose change is no longer the branch's latest.
var errOvertaken = errors.New("a newer commit took the branch over")

// Push triggers everything the change affects through its targets: a run per workspace whose files it
// changed, a snapshot and the push-launched templates of every playbook of the branch, and a sync of every
// inventory of it. It records one event per organization and returns the total. An Ansible resource is linked to its
// repository and not to a workspace, so it is synced whether or not a workspace matched. The files do not
// decide about it: a play reads any file of its repository, and an inventory the group_vars and host_vars
// beside its file.
//
// The error joins the failures that a repeat of the same change may get past; everything else is
// logged. A repeat is safe: runs and template launches exist once per push.
func (d *Dispatcher) Push(ctx context.Context, c PushChange) (Reached, error) {
	reached := newByOrganization(c.Targets)
	err := d.push(ctx, &c, reached)
	d.recordPush(ctx, &c, reached)
	if err == nil {
		err = ctx.Err()
	}
	return reached.total(), err
}

func (d *Dispatcher) push(ctx context.Context, c *PushChange, reached *byOrganization) error {
	return errors.Join(
		d.pushWorkspaces(ctx, c, reached),
		d.pushAnsible(ctx, c, reached),
	)
}

func (d *Dispatcher) recordPush(ctx context.Context, c *PushChange, reached *byOrganization) {
	d.recordWithContext(ctx, reached, Event{
		Type: "push", Provider: c.Provider, Repository: c.Repository, Branch: c.Branch, Commit: c.Commit,
		DefaultBranch: c.DefaultBranch, Source: c.Source, Payload: c.Payload,
	}, (*Reached).Summary)
}

// affects reports whether the change touches the files of a workspace, as seen through its connection.
func (d *Dispatcher) affects(ctx context.Context, c *PushChange, t *Target, ws *models.Workspace) bool {
	if t.Files == nil && c.FilesInRepository && ws.FileTriggersEnabled {
		files := d.readFiles(ctx, ws, c)
		t.Files = &files // each connection reads the repository once, with its own rights
	}
	if t.Files != nil {
		return WorkspaceAffected(ws, *t.Files)
	}
	return WorkspaceAffected(ws, c.Files)
}

func (d *Dispatcher) pushWorkspaces(ctx context.Context, c *PushChange, reached *byOrganization) error {
	conns := connections(c.Targets, current)
	if len(conns) == 0 {
		return nil
	}
	workspaces, err := d.PushedWorkspaces(ctx, *c)
	if err != nil {
		logger.Errorf("Finding the workspaces of %s@%s: %v", c.Repository, c.Branch, err)
		return repeatable(err)
	}
	var errs []error
	for _, ws := range d.KeepWorkspacesWithContext(ctx, workspaces, conns) {
		t, newer := c.target(*ws.VCSConnectionID), ""
		if !current(t) {
			continue // overtaken at an earlier workspace
		}
		if !d.affects(ctx, c, t, &ws) {
			continue
		}
		// TFE-compatible: a push runs plan and apply, after cancelling the workspace's other pending
		// plan-and-apply runs (the same auto-cancel a UI-triggered run applies).
		run, created, err := d.QueueRun(ctx, &ws, Capture{
			Commit: c.Commit, FetchRef: "refs/heads/" + c.Branch, Committer: c.Committer,
			Branch: c.Branch, IsDefaultBranch: c.Branch == c.DefaultBranch,
			RepositoryID: c.RepositoryID,
			AtHead:       c.AtHead, CheckHead: c.Unlisted,
		}, func(tx *gorm.DB, runs *repository.RunRepository, _ *repository.ConfigurationVersionRepository) {
			// The checkpoint cannot move until this run is there for the newer change to cancel.
			var err error
			if newer, err = overtaken(tx.Statement.Context, repository.NewVCSPollRepository(tx), t, c.Commit); err == nil && newer != "" {
				err = errOvertaken
			}
			if err != nil {
				_ = tx.AddError(err)
				return
			}
			tfservice.AutoCancelConflictingRuns(runs, ws.ID, models.RunOperationPlanAndApply)
		})
		if errors.Is(err, repository.ErrCaptureLinkChanged) {
			continue // the workspace has another repository or branch by now, so the change is not for it
		}
		r := reached.of(*ws.VCSConnectionID)
		if errors.Is(err, errStalePush) || errors.Is(err, errHeadUnknown) {
			// A change that was overtaken meanwhile is superseded, wherever the provider says the branch is.
			if at, readErr := overtaken(ctx, d.Polls, t, c.Commit); readErr == nil && at != "" {
				newer, err = at, errOvertaken
			}
		}
		if errors.Is(err, errOvertaken) {
			c.stop(t, r, newer)
			continue
		}
		if errors.Is(err, errStalePush) {
			logger.Infof("Push to %s@%s (%s): %v", c.Repository, c.Branch, c.Source, err)
			r.Stale = append(r.Stale, ws)
			continue
		}
		if err != nil {
			logger.Errorf("Push to %s@%s (%s): %v", c.Repository, c.Branch, c.Source, err)
			r.Failed = append(r.Failed, ws)
			errs = append(errs, repeatable(err))
			continue
		}
		r.Workspaces = append(r.Workspaces, ws)
		switch {
		case !created:
			logger.Infof("Push to %s@%s (%s): workspace %s already has a run at %s", c.Repository, c.Branch, c.Source, ws.ID, c.Commit)
		default:
			logger.Infof("Push to %s@%s (%s): created run %s for workspace %s at %s", c.Repository, c.Branch, c.Source, run.ID, ws.ID, c.Commit)
		}
	}
	return errors.Join(errs...)
}

// stop ends the change's dispatch through a target that a newer commit took over.
func (c *PushChange) stop(t *Target, r *Reached, newer string) {
	logger.Infof("Push to %s@%s (%s): %s was overtaken by %s", c.Repository, c.Branch, c.Source, c.Commit, newer)
	t.NewerCommit, r.newerCommit = newer, newer
}

// goesOn reports whether the change is still the latest of its branch through a connection, and stops
// it when it is not.
func (d *Dispatcher) goesOn(ctx context.Context, c *PushChange, conn uuid.UUID, reached *byOrganization) (bool, error) {
	t := c.target(conn)
	if !current(t) {
		return false, nil
	}
	newer, err := overtaken(ctx, d.Polls, t, c.Commit)
	if err != nil {
		return false, repeatable(err)
	}
	if newer != "" {
		c.stop(t, reached.of(conn), newer)
		return false, nil
	}
	return true, nil
}

// PushAnsible syncs the inventories and playbooks of a push's branch and launches the playbooks'
// push-launched templates, without the runs and the event of Push.
func (d *Dispatcher) PushAnsible(ctx context.Context, c PushChange) (Reached, error) {
	reached := newByOrganization(c.Targets)
	err := d.pushAnsible(ctx, &c, reached)
	return reached.total(), err
}

func (d *Dispatcher) pushAnsible(ctx context.Context, c *PushChange, reached *byOrganization) error {
	conns := connections(c.Targets, ownsAnsible)
	if len(conns) == 0 {
		return nil
	}
	var errs []error
	if d.Inventories != nil {
		inventories, err := d.Inventories.MatchRepositoryDelivery(ctx, c.Provider, c.Repository, c.RepositoryID, slices.Collect(maps.Keys(conns)), c.Branch)
		if err != nil {
			logger.Errorf("Finding the inventories of %s@%s: %v", c.Repository, c.Branch, err)
			errs = append(errs, repeatable(err))
		}
		for _, inv := range d.KeepInventories(ctx, inventories, conns) {
			if on, err := d.goesOn(ctx, c, *inv.VCSConnectionID, reached); !on {
				errs = append(errs, err)
				continue
			}
			counted, err := d.RequestInventorySync(ctx, &inv, c.Source)
			errs = append(errs, err)
			if counted {
				reached.of(*inv.VCSConnectionID).Inventories++
			}
		}
	}
	if d.Playbooks != nil {
		playbooks, err := d.Playbooks.MatchRepositoryDelivery(ctx, c.Provider, c.Repository, c.RepositoryID, slices.Collect(maps.Keys(conns)), c.Branch)
		if err != nil {
			logger.Errorf("Finding the playbooks of %s@%s: %v", c.Repository, c.Branch, err)
			errs = append(errs, repeatable(err))
		}
		errs = append(errs, d.pushPlaybooks(ctx, c, d.KeepPlaybooks(ctx, playbooks, conns), reached))
	}
	return errors.Join(errs...)
}

// SyncPlaybooks is the part of PushAnsible for playbooks that are already matched.
func (d *Dispatcher) SyncPlaybooks(ctx context.Context, c PushChange, playbooks []models.AnsiblePlaybook) (Reached, error) {
	reached := newByOrganization(c.Targets)
	err := d.pushPlaybooks(ctx, &c, playbooks, reached)
	return reached.total(), err
}

// pushPlaybooks requests the snapshot of each playbook and launches its push-launched templates.
func (d *Dispatcher) pushPlaybooks(ctx context.Context, c *PushChange, playbooks []models.AnsiblePlaybook, reached *byOrganization) error {
	if d.PlaybooksLoaded != nil {
		d.PlaybooksLoaded(playbooks)
	}
	var errs []error
	for i := range playbooks {
		pb := &playbooks[i]
		if on, err := d.goesOn(ctx, c, *pb.VCSConnectionID, reached); !on {
			errs = append(errs, err)
			continue
		}
		capture, err := d.RequestPlaybookSync(ctx, pb, c.Source)
		if notForChange(err) {
			continue
		}
		r := reached.of(*pb.VCSConnectionID)
		if err != nil {
			r.FailedPlaybooks = append(r.FailedPlaybooks, pb.Name)
			errs = append(errs, repeatable(err))
			continue
		}
		r.Playbooks++
		if d.CaptureRequested != nil {
			d.CaptureRequested(capture)
		}
		_, err = d.LaunchTemplates(ctx, pb, c, capture)
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// notForChange reports whether err says that what a change was matched to has another source by now or was
// deleted, so the change is not for it.
func notForChange(err error) bool {
	return errors.Is(err, coreansible.ErrSyncSourceChanged) || errors.Is(err, repository.ErrWorkItemParentGone)
}

// LaunchTemplates launches every template of the playbook that opted into push launches, once for the push,
// and returns how many it launched. The jobs wait for capture and run it, so they run what was pushed.
// Without one they would run what was published before the push, so none is launched. The opt-in is checked
// on every attempt of a launch.
func (d *Dispatcher) LaunchTemplates(ctx context.Context, pb *models.AnsiblePlaybook, c *PushChange, capture *models.WorkItem) (launched int, err error) {
	if d.Templates == nil || d.Jobs == nil || capture == nil {
		return 0, nil
	}
	templates, err := d.Templates.WithContext(ctx).ListWebhookLaunchByPlaybook(pb.ID)
	if err != nil {
		logger.Errorf("Push launch: listing the templates of playbook %s: %v", pb.ID, err)
		return 0, repeatable(err)
	}
	var errs []error
	for i := range templates {
		template := &templates[i]
		launch := func(atHead bool) (*models.AnsibleJob, error) {
			return d.Jobs.LaunchUnattended(ctx, template.ID, coreansible.TemplateLaunchOverrides{
				PlaybookCapture: capture.ID, LaunchType: models.JobLaunchWebhook,
				Push: &coreansible.PushLaunch{Ref: c.Branch, Commit: c.Commit, AtHead: atHead},
			}, nil)
		}
		job, err := launch(c.AtHead)
		if errors.Is(err, coreansible.ErrPushPassed) && d.playbookAt(ctx, pb, c.Commit) {
			// Not an old delivery: the branch has returned to the commit.
			job, err = launch(true)
		}
		switch {
		case errors.Is(err, coreansible.ErrPushLaunched), errors.Is(err, coreansible.ErrPushPassed):
			logger.Infof("Push launch: push to %s@%s at %s starts no job of template %q: %v", c.Repository, c.Branch, c.Commit, template.Name, err)
		case errors.Is(err, coreansible.ErrWebhookLaunchOff):
			logger.Infof("Push launch: launch on push of template %q was turned off meanwhile", template.Name)
		case err != nil:
			logger.Warnf("Push launch: launching template %q: %v", template.Name, err)
			errs = append(errs, repeatable(err))
		default:
			logger.Infof("Push launch: push to %s@%s launched template %q (playbook %q) as job %s", c.Repository, c.Branch, template.Name, pb.Name, job.ID)
			launched++
		}
	}
	return launched, errors.Join(errs...)
}

// defaultSyncTimeout bounds a push-triggered inventory sync request and its failure record,
// including every lock wait in them (#1113, D2).
const defaultSyncTimeout = 30 * time.Second

// RequestPlaybookSync requests the snapshot of a playbook, for the source the change matched it by, and
// returns its work item, nil when syncs are turned off. A request that fails is recorded as the playbook's
// last sync and returned. The error is ErrSyncSourceChanged when the playbook has another source by now:
// the change is not for it, so the caller neither launches its templates nor counts it. The same holds for
// ErrWorkItemParentGone, when the playbook was deleted.
func (d *Dispatcher) RequestPlaybookSync(ctx context.Context, pb *models.AnsiblePlaybook, triggeredBy string) (*models.WorkItem, error) {
	if d.WorkItems == nil {
		return nil, nil //nolint:nilnil // without the service nothing is requested, and nothing failed
	}
	if triggeredBy != models.VCSChangeSourcePoll {
		ctx = context.WithoutCancel(ctx)
	}
	item, err := d.WorkItems.RequestPlaybookSnapshotOf(ctx, pb, triggeredBy, pb.SnapshotSource())
	if err == nil {
		return item, nil
	}
	if errors.Is(err, repository.ErrWorkItemParentGone) {
		logger.Infof("Skipping playbook %s: it was deleted after the push was matched to it", pb.ID)
		return nil, err
	}
	if !errors.Is(err, coreansible.ErrSyncSourceChanged) {
		reason := coreansible.PushSyncRetryReason
		if errors.Is(err, repository.ErrWorkItemParentDeleting) {
			reason = coreansible.PushedPlaybookDeletingReason
			logger.Warnf("Playbook %q (%s) gets no sync for this push, and its push-launched templates do not launch: its project or organization is being deleted", pb.Name, pb.ID)
		} else {
			logger.Errorf("Requesting a sync of playbook %s, whose push-launched templates do not launch: %v", pb.ID, err)
		}
		recordCtx, cancel := context.WithTimeout(ctx, cmp.Or(d.SyncTimeout, defaultSyncTimeout))
		defer cancel()
		recErr := d.WorkItems.RecordPlaybookSyncFailure(recordCtx, pb, reason)
		if recErr == nil {
			return nil, err
		}
		if errors.Is(recErr, gorm.ErrRecordNotFound) {
			return nil, repository.ErrWorkItemParentGone // the delete went through
		}
		if !errors.Is(recErr, coreansible.ErrSyncSourceChanged) {
			logger.Errorf("%v", recErr)
			return nil, err
		}
		err = recErr
	}
	logger.Infof("Skipping playbook %s: its source changed after the push was matched to it", pb.ID)
	return nil, err
}

// RequestInventorySync requests the push-triggered sync of an inventory as a work item. The
// credential the clone needs is resolved when a launcher runs it, never carried on the request. A
// refused or failed file sync request is recorded on the inventory unless a file sync of it is
// waiting or running; a request whose wait timed out writes nothing (#1113, D2). The request is for the
// source the change matched inv by: an inventory whose source changed since gets no sync and no
// record. counted is whether the change counts the inventory: true when it queued
// a sync, recorded the refusal or failure, or left it to an active sync; false when the source
// changed before the queueing or the record, or when the queueing or the record failed.
//
// Webhook requests outlive the cancellation of ctx. The error is one a repeat of the push may get past.
func (d *Dispatcher) RequestInventorySync(ctx context.Context, inv *models.AnsibleInventory, triggeredBy string) (counted bool, retry error) {
	if d.WorkItems == nil {
		return true, nil
	}
	base := ctx
	if triggeredBy != models.VCSChangeSourcePoll {
		base = context.WithoutCancel(ctx)
	}
	timeout := cmp.Or(d.SyncTimeout, defaultSyncTimeout)
	ctx, cancel := context.WithTimeout(base, timeout)
	defer cancel()
	source := coreansible.SourceOf(inv)
	_, err := d.WorkItems.RequestInventorySyncOf(ctx, inv, triggeredBy, source)
	if errors.Is(err, coreansible.ErrSyncSourceChanged) {
		return false, nil
	}
	if err == nil {
		return true, nil
	}
	if errors.Is(err, repository.ErrWorkItemParentGone) {
		logger.Infof("Skipping inventory %s: it was deleted after the push was matched to it", inv.ID)
		return false, nil
	}
	deleting := errors.Is(err, repository.ErrWorkItemParentDeleting)
	if deleting {
		logger.Warnf("Inventory %q (%s) gets no sync for this push: its project or organization is being deleted", inv.Name, inv.ID)
	} else {
		logger.Errorf("Requesting a sync of inventory %s: %v", inv.ID, err)
	}
	// A queueing that failed or timed out started nothing and records nothing, so it is not counted.
	if inv.Type == models.InventoryTypeConstructed || ctx.Err() != nil {
		return false, repeatable(err)
	}
	reason, refused := coreansible.FileSyncRefusal(err)
	switch {
	case deleting:
		reason, retry = coreansible.PushedInventoryDeletingReason, err
	case !refused:
		reason = coreansible.FirstSyncRetryReason
	}
	recordCtx, recordCancel := context.WithTimeout(base, timeout)
	defer recordCancel()
	// The refusal or failure is counted once it is recorded, or left to an active sync of the
	// inventory or a later status write; a record refused because the source changed, or one that
	// failed, is not.
	if recErr := d.WorkItems.RecordFileSyncFailure(recordCtx, inv.ID, reason, coreansible.WebhookSyncFailure, coreansible.ForSource(source), coreansible.ObservedVersion(inv.SyncStatusVersion)); recErr != nil {
		if errors.Is(recErr, coreansible.ErrSyncSourceChanged) {
			return false, nil
		}
		logger.Errorf("Recording the refused sync of inventory %s: %v", inv.ID, recErr)
		return false, repeatable(errors.Join(retry, recErr))
	}
	return true, retry
}

// repeatable is err when a repeat of the change may get past it, and nil otherwise. A delete that refused a
// request may itself be refused, and then the request is still due.
func repeatable(err error) error {
	if transient(err) || errors.Is(err, errHeadUnknown) || errors.Is(err, keyqueue.ErrQueueFull) ||
		errors.Is(err, repository.ErrPushOvertaken) ||
		errors.Is(err, repository.ErrWorkItemParentDeleting) {
		return err
	}
	return nil
}
