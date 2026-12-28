// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

type effectiveTeamAccess struct {
	TeamID             string                            `json:"team-id"`
	TeamName           string                            `json:"team-name"`
	Source             string                            `json:"source"`
	ProjectID          string                            `json:"project-id,omitempty"`
	GrantID            string                            `json:"grant-id,omitempty"`
	Access             string                            `json:"access,omitempty"`
	Permissions        *TeamWorkspacePermissions         `json:"permissions,omitempty"`
	ProjectAccess      *TeamProjectProjectAccess         `json:"project-access,omitempty"`
	WorkspaceAccess    *TeamProjectWorkspaceAccess       `json:"workspace-access,omitempty"`
	OrganizationAccess *TeamOrganizationAccessAttributes `json:"organization-access,omitempty"`
}

func writeEffectiveTeamAccess(c *gin.Context, repo *repository.TeamRepository, viewer teamViewer, orgID, projectID uuid.UUID, workspaceID string) {
	rows, err := effectiveTeamAccessRows(repo.WithContext(c.Request.Context()), viewer, orgID, projectID, workspaceID)
	if err != nil {
		logger.Warnf("reading effective team access: %v", err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not read team access")
		return
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, rows, jsonapi.NewFullPageMeta(len(rows)))
}

// effectiveTeamAccessRows reports each stored grant separately, even if its values confer no
// permission. Only organization grants are filtered by the flags that reach the target.
func effectiveTeamAccessRows(repo *repository.TeamRepository, viewer teamViewer, orgID, projectID uuid.UUID, workspaceID string) ([]jsonapi.Resource[effectiveTeamAccess], error) {
	rows := make([]jsonapi.Resource[effectiveTeamAccess], 0)
	sees := func(team *models.Team) bool {
		return team.OrganizationID == orgID && viewer.sees(team)
	}
	appendRow := func(id string, team *models.Team, attrs effectiveTeamAccess) {
		attrs.TeamID, attrs.TeamName = team.ID.String(), team.Name
		rows = append(rows, jsonapi.Resource[effectiveTeamAccess]{ID: id, Type: "effective-team-access", Attributes: attrs})
	}

	if workspaceID != "" {
		grants, err := repo.GetWorkspaceAccess(workspaceID)
		if err != nil {
			return nil, fmt.Errorf("reading grants of workspace %s: %w", workspaceID, err)
		}
		for i := range grants {
			grant := &grants[i]
			if !sees(&grant.Team) {
				continue
			}
			doc := formatTeamWorkspaceAccessResponse(grant)
			appendRow(doc.ID, &grant.Team, effectiveTeamAccess{
				Source: "workspace", GrantID: doc.ID, Access: doc.Attributes.Access, Permissions: doc.Attributes.Permissions,
			})
		}
	}

	grants, err := repo.GetProjectAccess(projectID)
	if err != nil {
		return nil, fmt.Errorf("reading grants of project %s: %w", projectID, err)
	}
	for i := range grants {
		grant := &grants[i]
		if !sees(&grant.Team) {
			continue
		}
		doc := formatTeamProjectAccessResponse(grant)
		attrs := effectiveTeamAccess{
			Source: "project", ProjectID: projectID.String(), Access: doc.Attributes.Access,
			ProjectAccess: doc.Attributes.ProjectAccess, WorkspaceAccess: doc.Attributes.WorkspaceAccess,
		}
		if workspaceID == "" {
			attrs.GrantID = doc.ID
		}
		appendRow(doc.ID, &grant.Team, attrs)
	}

	teams, err := repo.ListWithAnyAccess(orgID, projectID, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("reading grants of organization %s: %w", orgID, err)
	}
	for i := range teams {
		team := &teams[i]
		if !sees(team) {
			continue
		}
		flags := formatTeamOrganizationAccess(team.OrganizationAccess)
		reaches := flags.ReadProjects || flags.ManageProjects
		if workspaceID != "" {
			reaches = flags.ReadWorkspaces || flags.ManageWorkspaces
		}
		if reaches || team.Name == models.TeamNameOwners {
			appendRow("organization-"+team.ID.String(), team, effectiveTeamAccess{
				Source: "organization", OrganizationAccess: &flags,
			})
		}
	}
	return rows, nil
}
