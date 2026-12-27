// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsdispatch

import (
	"context"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

const (
	comparisonWorkspace = "workspace"
	comparisonPlaybook  = "playbook"
	comparisonInventory = "inventory"
	comparisonTemplate  = "job_template"
)

// ComparisonCandidates uses the push dispatcher's connection scope and repository matching.
func ComparisonCandidates(ctx context.Context, tx *gorm.DB, conn *models.VCSConnection, repo, branch string) (repository.ComparisonCandidates, error) {
	var found repository.ComparisonCandidates
	d := Dispatcher{
		Connections: repository.NewVCSConnectionRepository(tx), Workspaces: repository.NewWorkspaceRepository(tx),
		Playbooks: repository.NewAnsiblePlaybookRepository(tx), Inventories: repository.NewAnsibleInventoryRepository(tx),
		Templates: repository.NewAnsibleJobTemplateRepository(tx),
	}
	conns := map[uuid.UUID]bool{conn.ID: true}
	add := func(kind, id string, resource any) {
		found.Effects = append(found.Effects, models.VCSComparisonEffect{ResourceType: kind, ResourceID: id})
		found.NeedsFileList = found.NeedsFileList || NeedsFileList(resource)
	}
	workspaces, err := d.PushedWorkspaces(conn.Provider, repo, branch, false)
	if err != nil {
		return found, err
	}
	for _, ws := range d.KeepWorkspaces(workspaces, conns) {
		add(comparisonWorkspace, ws.ID, &ws)
	}
	inventories, err := d.pushedInventories(conn.Provider, repo, branch)
	if err != nil {
		return found, err
	}
	for _, inv := range d.KeepInventories(ctx, inventories, conns) {
		add(comparisonInventory, inv.ID.String(), &inv)
	}
	playbooks, err := d.pushedPlaybooks(conn.Provider, repo, branch)
	if err != nil {
		return found, err
	}
	for _, pb := range d.KeepPlaybooks(ctx, playbooks, conns) {
		add(comparisonPlaybook, pb.ID.String(), &pb)
		templates, err := d.Templates.ListWebhookLaunchByPlaybook(pb.ID)
		if err != nil {
			return found, err
		}
		for _, template := range templates {
			if template.ProjectID == pb.ProjectID {
				add(comparisonTemplate, template.ID.String(), &pb)
			}
		}
	}
	return found, nil
}
