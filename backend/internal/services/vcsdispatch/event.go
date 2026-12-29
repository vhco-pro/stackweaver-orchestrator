// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsdispatch

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// Reached is what a change triggered, in total or in one organization.
type Reached struct {
	Workspaces             []models.Workspace // each has a run at the change's commit
	Failed                 []models.Workspace // matched, but their run could not be queued
	matchedCancellation    bool               // a workspace on the delivery's connections matched
	failedCancellations    []string           // errors canceling pending plans
	Stale                  []models.Workspace // matched, but their branch has left the change's commit
	Playbooks, Inventories int
	FailedPlaybooks        []string // the names of those matched whose sync could not be requested
	// newerCommit is set for an organization the change was too old for.
	newerCommit string
}

// byOrganization is what a change reached in each organization. Several organizations can connect
// one GitHub App installation or one Azure DevOps organization, so a change is recorded once in
// each, naming only what it reached through that organization's own connection (#938).
type byOrganization struct {
	orgs  []uuid.UUID // each once, in target order
	orgOf map[uuid.UUID]uuid.UUID
	reach map[uuid.UUID]*Reached
}

func newByOrganization(targets []Target) *byOrganization {
	b := &byOrganization{orgOf: map[uuid.UUID]uuid.UUID{}, reach: map[uuid.UUID]*Reached{}}
	for i := range targets {
		conn := &targets[i].Connection
		if conn.OrganizationID == uuid.Nil {
			continue
		}
		b.orgOf[conn.ID] = conn.OrganizationID
		if b.reach[conn.OrganizationID] == nil {
			b.orgs = append(b.orgs, conn.OrganizationID)
			b.reach[conn.OrganizationID] = &Reached{}
		}
		if targets[i].NewerCommit != "" {
			b.reach[conn.OrganizationID].newerCommit = targets[i].NewerCommit
		}
	}
	return b
}

// superseded records that the change was too old for the organization of a targeted connection.
func (b *byOrganization) superseded(conn uuid.UUID, newer string) {
	if r := b.of(conn); r != nil {
		r.newerCommit = newer
	}
}

// of returns the tally of the organization that owns a targeted connection.
func (b *byOrganization) of(conn uuid.UUID) *Reached { return b.reach[b.orgOf[conn]] }

func (b *byOrganization) total() Reached {
	var all Reached
	for _, org := range b.orgs {
		r := b.reach[org]
		all.Workspaces = append(all.Workspaces, r.Workspaces...)
		all.Failed = append(all.Failed, r.Failed...)
		all.failedCancellations = append(all.failedCancellations, r.failedCancellations...)
		all.Stale = append(all.Stale, r.Stale...)
		all.FailedPlaybooks = append(all.FailedPlaybooks, r.FailedPlaybooks...)
		all.Playbooks += r.Playbooks
		all.Inventories += r.Inventories
	}
	return all
}

// Event describes a change in the event log.
type Event struct {
	Type       string // push or pull_request
	Provider   models.VCSProvider
	Repository string
	Branch     string
	Commit     string
	// DefaultBranch is the repository's default branch as the change names it.
	DefaultBranch string
	Source        string // models.VCSChangeSourceWebhook or models.VCSChangeSourcePoll
	Payload       string // the delivery's body, empty for a poll
	// ResponseCode is what a webhook's sender was answered; zero is 200.
	ResponseCode int
}

// Refused records a delivery that was turned away in every organization it belongs to.
func (d *Dispatcher) Refused(targets []Target, e Event, message string) {
	d.record(newByOrganization(targets), e, func(*Reached) (string, string) { return "failed", message })
}

// Ignored records a change that triggered nothing in every organization it belongs to, or once
// without an organization when no connection was targeted.
func (d *Dispatcher) Ignored(targets []Target, e Event, message string) {
	d.record(newByOrganization(targets), e, func(*Reached) (string, string) { return "ignored", message })
}

func (d *Dispatcher) record(b *byOrganization, e Event, summarize func(*Reached) (status, message string)) {
	d.recordWithContext(context.Background(), b, e, summarize)
}

func (d *Dispatcher) recordWithContext(ctx context.Context, b *byOrganization, e Event, summarize func(*Reached) (status, message string)) {
	if d.Events == nil {
		return
	}
	create := func(org *uuid.UUID, r *Reached) {
		row := &models.WebhookEvent{
			OrganizationID: org, EventType: e.Type, Provider: string(e.Provider), Repository: e.Repository,
			Branch: e.Branch, Commit: e.Commit, Source: e.Source, Payload: e.Payload, DeliveredAt: time.Now(),
		}
		row.Status, row.Message = summarize(r)
		if e.Source == models.VCSChangeSourceWebhook {
			row.ResponseCode = cmp.Or(e.ResponseCode, http.StatusOK)
			if e.DefaultBranch == "" {
				// First, because the Webhooks page reads the triggered workspaces from the message's end.
				row.Message = "The delivery had no default branch, so workspaces following the default branch were not considered; " + row.Message
			}
		}
		if err := d.Events.WithContext(ctx).Create(row); err != nil {
			logger.Errorf("Recording the %s event of %s: %v", e.Type, e.Repository, err)
		}
	}
	if len(b.orgs) == 0 {
		logger.Infof("A %s event of %s comes from no connected installation or organization, recording without one", e.Type, e.Repository)
		create(nil, &Reached{})
	}
	for _, org := range b.orgs {
		create(&org, b.reach[org])
	}
}

// Summary is the event status and message of a push: "ignored" when it reached nothing, "failed" when
// a workspace's run or a playbook's sync could not be queued, otherwise "success". Ansible counts come first, because the Webhooks page reads the workspace names from the
// end of the message ("N workspace(s) triggered: a, b").
func (r *Reached) Summary() (status, message string) {
	return r.withFailures(r.summary())
}

func (r *Reached) summary() (status, message string) {
	if len(r.Workspaces) == 0 && r.Playbooks == 0 && r.Inventories == 0 {
		if r.newerCommit != "" {
			return "ignored", fmt.Sprintf("Superseded: the branch is already at the newer commit %s", r.newerCommit)
		}
		return "ignored", "No workspace, playbook or inventory tracks the changed files"
	}
	message = fmt.Sprintf("%d workspace(s) triggered", len(r.Workspaces))
	if len(r.Workspaces) > 0 {
		message += ": " + names(r.Workspaces)
	}
	if r.Playbooks > 0 || r.Inventories > 0 {
		message = fmt.Sprintf("%d playbook(s) and %d inventory(ies) synced; %s", r.Playbooks, r.Inventories, message)
	}
	return "success", message
}

// withFailures adds the workspaces that got no run, and the playbooks whose sync could not be requested, to
// an event's status and message. A workspace whose branch has moved on is not a failure. They come first,
// because the Webhooks page reads the triggered workspaces from the message's end.
func (r *Reached) withFailures(status, message string) (string, string) {
	parts := append([]string(nil), r.failedCancellations...)
	if n := len(r.Failed); n > 0 {
		parts = append(parts, fmt.Sprintf("%d workspace(s) failed to queue: %s", n, names(r.Failed)))
	}
	if n := len(r.FailedPlaybooks); n > 0 {
		parts = append(parts, fmt.Sprintf("%d playbook(s) failed to sync: %s", n, strings.Join(r.FailedPlaybooks, ", ")))
	}
	failed := len(parts) > 0
	if n := len(r.Stale); n > 0 {
		parts = append(parts, fmt.Sprintf("%d workspace(s) not run, the branch is at another commit: %s", n, names(r.Stale)))
	}
	if len(parts) == 0 {
		return status, message
	}
	if status != "ignored" {
		parts = append(parts, message)
	}
	if failed {
		status = "failed"
	}
	return status, strings.Join(parts, "; ")
}

func names(workspaces []models.Workspace) string {
	list := make([]string, 0, len(workspaces))
	for i := range workspaces {
		list = append(list, workspaces[i].Name)
	}
	return strings.Join(list, ", ")
}

// RecordComparisonEvent writes the poll's outcome in the transition transaction. The payload
// carries only the typed summary, independent of how long the comparison row is retained.
func RecordComparisonEvent(tx *gorm.DB, row *models.VCSComparison, cp *models.VCSRefCheckpoint) error {
	var target models.VCSPollTarget
	if err := tx.Select("id", "repository").Take(&target, "id = ? AND organization_id = ?", cp.TargetID, row.OrganizationID).Error; err != nil {
		return err
	}
	var effects []models.VCSComparisonEffect
	if err := tx.Where("comparison_id = ?", row.ID).Order("resource_type, resource_id").Find(&effects).Error; err != nil {
		return err
	}
	summary := models.ComparisonEventSummary{Result: row.Result, Reason: row.Reason}
	reached := Reached{}
	for _, e := range effects {
		switch e.Outcome {
		case models.VCSComparisonEffectStarted, models.VCSComparisonEffectExisting:
			if e.Outcome == models.VCSComparisonEffectStarted {
				summary.Counts.Started++
			} else {
				summary.Counts.Existing++
			}
			switch e.ResourceType {
			case comparisonPlaybook:
				reached.Playbooks++
			case comparisonInventory:
				reached.Inventories++
			case comparisonWorkspace:
				var workspaces []models.Workspace
				if err := tx.Select("workspaces.name").Joins("JOIN projects p ON p.id = workspaces.project_id AND p.deleted_at IS NULL").
					Where("workspaces.id = ? AND p.organization_id = ?", e.ResourceID, row.OrganizationID).Find(&workspaces).Error; err != nil {
					return err
				}
				reached.Workspaces = append(reached.Workspaces, workspaces...)
			}
		case models.VCSComparisonEffectNoMatch:
			summary.Counts.NoMatch++
		case models.VCSComparisonEffectIneligible:
			summary.Counts.Ineligible++
		case models.VCSComparisonEffectFailed:
			summary.Counts.Failed++
		case models.VCSComparisonEffectCancelled:
			summary.Counts.Cancelled++
		}
	}

	status, message := comparisonEventMessage(row, &summary, &reached, len(effects))
	data, err := json.Marshal(summary)
	if err != nil {
		return err
	}
	commit := row.HeadCommit
	if commit == "" {
		commit = row.BaseCommit
	}
	return repository.NewWebhookEventRepository(tx).Create(&models.WebhookEvent{
		OrganizationID: &row.OrganizationID, EventType: "push", Provider: string(models.VCSProviderGit),
		Repository: target.Repository, Branch: cp.Branch, Commit: commit, Status: status,
		Message: message, Source: models.VCSChangeSourcePoll, Payload: string(data),
		DeliveredAt: row.RequestedAt, ProcessedAt: row.FinishedAt,
	})
}

func comparisonEventMessage(row *models.VCSComparison, summary *models.ComparisonEventSummary, reached *Reached, total int) (string, string) {
	counts := summary.Counts
	details := fmt.Sprintf("%d ineligible, %d failed, %d cancelled", counts.Ineligible, counts.Failed, counts.Cancelled)
	if row.Status == models.VCSComparisonVoid {
		summary.Result = ""
		details = "The branch was deleted. " + details
	}
	if counts.Started+counts.Existing > 0 {
		_, reachedMessage := reached.summary()
		if len(reached.Workspaces)+reached.Playbooks+reached.Inventories == 0 {
			reachedMessage = "0 workspace(s) triggered"
		}
		return "success", fmt.Sprintf("%s. %d started, %d existing. %s", details, counts.Started, counts.Existing, reachedMessage)
	}
	if total > 0 && counts.NoMatch == total && summary.Result == models.VCSComparisonComplete {
		return "ignored", "No workspace, playbook or inventory tracks the changed files"
	}
	if counts.Failed > 0 {
		return "failed", "No work started. " + details
	}
	return "ignored", "No work started. " + details
}
