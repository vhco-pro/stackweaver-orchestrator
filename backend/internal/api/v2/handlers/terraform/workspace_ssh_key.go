// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/repository"
)

// AssignSSHKeyRequest is TFE's body for the workspace ssh-key relationship: data.attributes.id names
// the key, and null unassigns it (go-tfe AssignSSHKey and UnassignSSHKey).
type AssignSSHKeyRequest struct {
	Data *struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type"`
		Attributes struct {
			ID sshKeyIDAttribute `json:"id" binding:"required"`
		} `json:"attributes"`
	} `json:"data" binding:"required"`
}

// sshKeyIDAttribute is data.attributes.id as sent, so AssignSSHKey can tell a missing member, a null
// and another type apart. The API reference describes it as a required, nullable string: binding's
// required is read by the document only, the validator skips it on a struct.
type sshKeyIDAttribute struct{ json.RawMessage }

// NullableElem reports the type the member carries.
func (sshKeyIDAttribute) NullableElem() reflect.Type { return reflect.TypeFor[string]() }

// PrimaryType reports data.type and whether data was sent (jsonapi.TypedDocument).
func (r *AssignSSHKeyRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// AssignSSHKey handles PATCH /api/v2/workspaces/:id/relationships/ssh-key. It needs admin access to
// the workspace and the organization's manage VCS settings permission, and answers the workspace.
func (h *WorkspaceHandlerV2) AssignSSHKey(c *gin.Context) {
	workspace, err := h.workspaceRepo.GetByID(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Workspace not found")
		return
	}
	if !h.authorizeWorkspaceAdmin(c, workspace) {
		return
	}
	project, err := h.projectRepo.GetByID(workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to resolve workspace organization")
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, jsonapi.TitleUnauthorized, "Authentication required")
		return
	}
	canManage, err := h.rbacService.CheckOrgManageVCSSettings(c.Request.Context(), user.ID, project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to check permissions")
		return
	}
	if !canManage {
		jsonapi.WriteError(c, http.StatusForbidden, jsonapi.TitleForbidden,
			"Assigning an SSH key needs the organization's manage VCS settings permission as well as admin access to the workspace")
		return
	}
	var req AssignSSHKeyRequest
	if !jsonapi.BindDocument(c, &req, "workspaces") {
		return
	}
	if !jsonapi.ValidatePatchID(c, req.Data.ID, workspace.ID, "resource") {
		return
	}
	raw := req.Data.Attributes.ID.RawMessage
	if len(raw) == 0 {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "data.attributes.id: is required (pass null to unassign the SSH key)")
		return
	}
	var keyID *string
	if string(raw) != "null" {
		var id string
		if err := json.Unmarshal(raw, &id); err != nil || id == "" {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "data.attributes.id: must be an SSH key ID or null")
			return
		}
		keyID = &id
	}
	repo := repository.NewGitCredentialRepository(h.db)
	if err := repo.AssignSSHKeyInOrganization(c.Request.Context(), project.OrganizationID, workspace.ID, keyID); err != nil {
		switch {
		case errors.Is(err, repository.ErrGitCredentialNotFound):
			jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "SSH key not found")
		case errors.Is(err, repository.ErrGitCredentialWrongKind):
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "data.attributes.id: names a Git credential that is not an SSH key")
		default:
			jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to assign the SSH key")
		}
		return
	}
	workspace.SSHKeyID = keyID
	jsonapi.WriteDocument(c, http.StatusOK, h.workspaceResponse(c, workspace))
}
