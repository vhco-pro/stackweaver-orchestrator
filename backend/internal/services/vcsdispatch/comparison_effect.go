// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsdispatch

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	tfservice "github.com/michielvha/stackweaver/backend/internal/services/terraform"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// DispatchComparisonEffect gives a candidate its outcome under the same locks and in the same
// transaction as any work it starts.
func (d *Dispatcher) DispatchComparisonEffect(ctx context.Context, tx *gorm.DB, source *repository.ComparisonEffectSource, now time.Time) error {
	resource, err := lockComparisonResource(tx, source)
	if err != nil {
		return err
	}
	var key struct{ ID uuid.UUID }
	err = tx.Model(&models.VCSConnection{}).Select("id").Clauses(clause.Locking{Strength: "SHARE"}).Take(&key,
		"id = ? AND organization_id = ? AND provider = ?", source.ConnectionID, source.OrganizationID, models.VCSProviderGit).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil // the connection delete cascades to the effect
	}
	if err != nil {
		return err
	}
	if resource.value != nil {
		scope := repository.NewOrganizationScope(tx)
		switch target := resource.value.(type) {
		case *models.Workspace:
			_, err = scope.VCSConnectionForProject(source.ConnectionID, target.ProjectID)
		case *models.AnsiblePlaybook:
			_, err = scope.VCSConnectionForProject(source.ConnectionID, target.ProjectID)
		case *models.AnsibleInventory:
			_, err = scope.VCSConnectionForInventory(source.ConnectionID, target.OrganizationID, target.ProjectID)
		}
		if errors.Is(err, gorm.ErrRecordNotFound) {
			resource = comparisonResource{}
		} else if err != nil {
			return fmt.Errorf("checking the comparison candidate's connection: %w", err)
		}
	}
	var row models.VCSComparison
	err = tx.Clauses(clause.Locking{Strength: "SHARE"}).Take(&row,
		"id = ? AND organization_id = ? AND status = ?", source.ComparisonID, source.OrganizationID, models.VCSComparisonDecided).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	var effect models.VCSComparisonEffect
	err = tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&effect,
		"comparison_id = ? AND resource_type = ? AND resource_id = ? AND outcome = ?",
		source.ComparisonID, source.ResourceType, source.ResourceID, models.VCSComparisonEffectOwed).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	outcome, id := models.VCSComparisonEffectIneligible, ""
	switch {
	case resource.value == nil:
	case row.Result == models.VCSComparisonComplete && !resource.matches(row.Paths):
		outcome = models.VCSComparisonEffectNoMatch
	case effect.Detail != "" && row.DecidedAt != nil && !now.Before(row.DecidedAt.Add(10*time.Minute)):
		return tx.Model(&effect).Update("outcome", models.VCSComparisonEffectFailed).Error
	default:
		outcome, id, err = d.startComparisonEffect(ctx, tx, source, resource, &row)
		if err != nil || outcome == models.VCSComparisonEffectOwed {
			return err
		}
	}
	return tx.Model(&effect).Updates(map[string]any{"outcome": outcome, "effect_id": id, "detail": ""}).Error
}

type comparisonResource struct {
	value    any
	template *models.AnsibleJobTemplate
}

func (r comparisonResource) matches(paths []string) bool {
	if !NeedsFileList(r.value) {
		return true
	}
	files := Files{Paths: paths, Complete: true}
	switch resource := r.value.(type) {
	case *models.Workspace:
		return WorkspaceAffected(resource, files)
	case *models.AnsiblePlaybook:
		return PlaybookAffected(resource, files)
	case *models.AnsibleInventory:
		return InventoryAffected(resource, files)
	}
	return false
}

// lockComparisonResource reads only rows of this organization. An inventory's sync lock precedes
// the resource lock, including the inventory a job launch will use in its dependency gate.
func lockComparisonResource(tx *gorm.DB, source *repository.ComparisonEffectSource) (comparisonResource, error) {
	scoped := func(db *gorm.DB, table string) *gorm.DB {
		return db.Where(table+".vcs_connection_id = ? AND "+table+".vcs_repository = ? AND "+table+".vcs_branch = ?",
			source.ConnectionID, source.Repository, source.Branch).
			Clauses(clause.Locking{Strength: "NO KEY UPDATE", Table: clause.Table{Name: table}})
	}
	var resource comparisonResource
	var err error
	switch source.ResourceType {
	case comparisonWorkspace:
		// The capture takes the mutation guard before it locks the workspace row.
		if err := repository.NewWorkspaceRepository(tx).LockMutation(source.ResourceID); err != nil {
			return resource, err
		}
		var ws models.Workspace
		err = scoped(tx.Joins("JOIN projects p ON p.id = workspaces.project_id AND p.deleted_at IS NULL"), "workspaces").
			Take(&ws, "workspaces.id = ? AND p.organization_id = ? AND workspaces.auto_queue_runs", source.ResourceID, source.OrganizationID).Error
		resource.value = &ws
	case comparisonInventory:
		id, parseErr := uuid.Parse(source.ResourceID)
		if parseErr != nil {
			return resource, parseErr
		}
		if err := repository.LockInventorySync(tx, id); err != nil {
			return resource, err
		}
		var inventory models.AnsibleInventory
		err = scoped(tx.Scopes(repository.LiveScope("ansible_inventories")), "ansible_inventories").Take(&inventory, "id = ? AND organization_id = ? AND type = ?", id, source.OrganizationID, models.InventoryTypeVCS).Error
		resource.value = &inventory
	case comparisonPlaybook, comparisonTemplate:
		var pb models.AnsiblePlaybook
		playbookID := source.ResourceID
		var template models.AnsibleJobTemplate
		if source.ResourceType == comparisonTemplate {
			template, err = lockComparisonTemplate(tx, source)
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return comparisonResource{}, nil
			}
			if err != nil {
				return resource, err
			}
			playbookID, resource.template = template.PlaybookID.String(), &template
		}
		err = scoped(tx.Joins("JOIN projects p ON p.id = ansible_playbooks.project_id AND p.deleted_at IS NULL").Scopes(repository.LiveScope("ansible_playbooks")), "ansible_playbooks").
			Take(&pb, "ansible_playbooks.id = ? AND p.organization_id = ?", playbookID, source.OrganizationID).Error
		if err == nil && resource.template != nil && resource.template.ProjectID != pb.ProjectID {
			return comparisonResource{}, nil
		}
		resource.value = &pb
	default:
		return resource, nil
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return comparisonResource{}, nil
	}
	return resource, err
}

func lockComparisonTemplate(tx *gorm.DB, source *repository.ComparisonEffectSource) (models.AnsibleJobTemplate, error) {
	load := func() *gorm.DB {
		return tx.Joins("JOIN projects p ON p.id = ansible_job_templates.project_id AND p.deleted_at IS NULL").
			Joins("JOIN ansible_inventories i ON i.id = ansible_job_templates.inventory_id AND i.organization_id = p.organization_id AND "+repository.LiveScopeSQL("ansible_inventories", "i")).
			Scopes(repository.LiveScope("ansible_job_templates")).
			Where("ansible_job_templates.id = ? AND p.organization_id = ? AND ansible_job_templates.launch_on_webhook AND NOT ansible_job_templates.disabled",
				source.ResourceID, source.OrganizationID)
	}
	var template models.AnsibleJobTemplate
	if err := load().Take(&template).Error; err != nil {
		return template, err
	}
	if err := repository.LockInventorySync(tx, template.InventoryID); err != nil {
		return template, err
	}
	inventoryID := template.InventoryID
	err := load().Clauses(clause.Locking{Strength: "NO KEY UPDATE", Table: clause.Table{Name: "ansible_job_templates"}}).Take(&template).Error
	if err == nil && template.InventoryID != inventoryID {
		return template, ansible.ErrTemplateChanged
	}
	return template, err
}

func (d *Dispatcher) startComparisonEffect(ctx context.Context, tx *gorm.DB, source *repository.ComparisonEffectSource,
	resource comparisonResource, row *models.VCSComparison,
) (string, string, error) {
	switch value := resource.value.(type) {
	case *models.Workspace:
		runs := tx.Model(&models.Run{})
		if value.AutoApply {
			// The commit is to be applied without a person. A run that somebody started at it and that waits
			// for a confirmation does not do that, so it is not the commit's own run.
			runs = runs.Where("runs.created_by IS NULL OR runs.auto_apply")
		}
		var existing string
		err := runs.Joins("JOIN configuration_versions cv ON cv.id = runs.configuration_version_id").
			Where("runs.workspace_id = ? AND cv.commit_hash = ? AND cv.source = 'tfe-vcs' AND NOT cv.speculative AND cv.vcs_link_generation = ?",
				value.ID, row.HeadCommit, value.VCSLinkGeneration).
			Order("runs.created_at DESC").Limit(1).Pluck("runs.id", &existing).Error
		if err != nil || existing != "" {
			return models.VCSComparisonEffectExisting, existing, err
		}
		dispatch := *d
		dispatch.Runs = repository.NewRunRepository(tx)
		// tx holds the workspace's row, for which a capture in the queue may be waiting. Effects start one at a time.
		dispatch.Captures = nil
		run, created, err := dispatch.QueueRun(ctx, value, Capture{
			Commit: row.HeadCommit, FetchRef: "refs/heads/" + source.Branch, Branch: source.Branch, Committer: row.Author, AtHead: true,
		},
			func(_ *gorm.DB, runs *repository.RunRepository, _ *repository.ConfigurationVersionRepository) {
				tfservice.AutoCancelConflictingRuns(runs, value.ID, models.RunOperationPlanAndApply)
			})
		if errors.Is(err, repository.ErrCaptureLinkChanged) {
			return models.VCSComparisonEffectIneligible, "", nil
		}
		if err != nil {
			return "", "", err
		}
		if !created {
			return models.VCSComparisonEffectExisting, run.ID, nil
		}
		return models.VCSComparisonEffectStarted, run.ID, nil
	case *models.AnsibleInventory:
		item, err := d.WorkItems.InTx(tx).RequestInventorySyncOf(ctx, value, models.VCSChangeSourcePoll, ansible.SourceOf(value))
		return comparisonSync(item, err)
	case *models.AnsiblePlaybook:
		if resource.template == nil {
			item, err := d.WorkItems.InTx(tx).RequestPlaybookSnapshotOf(ctx, value, models.VCSChangeSourcePoll, value.SnapshotSource())
			return comparisonSync(item, err)
		}
		return d.launchComparisonTemplate(ctx, tx, source, value, resource.template, row.HeadCommit)
	default:
		return "", "", fmt.Errorf("dispatching comparison resource %s: unsupported type", source.ResourceType)
	}
}

func comparisonSync(item *models.WorkItem, err error) (string, string, error) {
	if notForChange(err) || (err == nil && item == nil) {
		return models.VCSComparisonEffectIneligible, "", nil
	}
	if err != nil {
		return "", "", err
	}
	return models.VCSComparisonEffectStarted, item.ID, nil
}

func (d *Dispatcher) launchComparisonTemplate(ctx context.Context, tx *gorm.DB, source *repository.ComparisonEffectSource,
	playbook *models.AnsiblePlaybook, template *models.AnsibleJobTemplate, commit string,
) (string, string, error) {
	var existing string
	err := tx.Model(&models.AnsibleJob{}).Where("template_id = ? AND push_ref = ? AND push_commit = ?", template.ID, source.Branch, commit).
		Order("created_at").Limit(1).Pluck("id", &existing).Error
	if err != nil || existing != "" {
		return models.VCSComparisonEffectExisting, existing, err
	}
	var capture models.VCSComparisonEffect
	err = tx.Take(&capture, "comparison_id = ? AND resource_type = ? AND resource_id = ?", source.ComparisonID, comparisonPlaybook, playbook.ID.String()).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return "", "", err
	}
	if capture.Outcome == models.VCSComparisonEffectOwed {
		return models.VCSComparisonEffectOwed, "", nil
	}
	captureID := capture.EffectID
	if captureID == "" {
		item, err := d.WorkItems.InTx(tx).RequestPlaybookSnapshotOf(ctx, playbook, models.VCSChangeSourcePoll, playbook.SnapshotSource())
		if err != nil || item == nil {
			return comparisonSync(item, err)
		}
		captureID = item.ID
	}
	job, err := d.Jobs.InTx(tx).LaunchUnattended(ctx, template.ID, ansible.TemplateLaunchOverrides{
		PlaybookCapture: captureID, LaunchType: models.JobLaunchWebhook,
		Push: &ansible.PushLaunch{Ref: source.Branch, Commit: commit, AtHead: true},
	}, nil)
	if errors.Is(err, ansible.ErrWebhookLaunchOff) || errors.Is(err, ansible.ErrTemplateDisabled) || notForChange(err) {
		return models.VCSComparisonEffectIneligible, "", nil
	}
	if err != nil {
		return "", "", err
	}
	return models.VCSComparisonEffectStarted, job.ID.String(), nil
}
