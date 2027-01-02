// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"errors"
	"net/http"
	"slices"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// SetCredentialRepo wires the credential repository used by the template
// multi-credential endpoints (optional setter to avoid constructor churn).
func (h *PlaybookHandler) SetCredentialRepo(repo *repository.AnsibleCredentialRepository) {
	h.credentialRepo = repo
}

// resolveTemplateForCredentialOp loads the template and checks the caller's
// permission. Writes the error response and returns nil on failure.
func (h *PlaybookHandler) resolveTemplateForCredentialOp(c *gin.Context, permission rbac.Permission) *models.AnsibleJobTemplate {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid job template ID")
		return nil
	}
	template, err := h.templateRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job template not found")
		return nil
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(), user.ID, rbac.ResourceTypeAnsibleJobTemplate, template.ID.String(), permission, &template.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return nil
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, template.ProjectID, "You do not have permission to manage this job template", "Job template not found")
		return nil
	}
	return template
}

func formatTemplateCredential(cred *models.AnsibleCredential) jsonapi.Resource[TemplateCredentialAttributes] {
	return jsonapi.Resource[TemplateCredentialAttributes]{
		ID:   cred.ID.String(),
		Type: "ansible-credentials",
		Attributes: TemplateCredentialAttributes{
			Name:               cred.Name,
			CredentialType:     cred.Type,
			CredentialTypeName: customTypeName(cred),
			VaultID:            cred.VaultID,
			Username:           cred.Username,
		},
	}
}

// GetTemplateAccess returns a read-only summary of which teams can read,
// edit, and execute this job template (org + project access combined).
// GET /api/v2/ansible/job-templates/:id/access
func (h *PlaybookHandler) GetTemplateAccess(c *gin.Context) {
	template := h.resolveTemplateForCredentialOp(c, rbac.PermissionAnsibleJobTemplateRead)
	if template == nil {
		return
	}
	access, err := h.rbacService.GetTeamAccessForAnsibleTemplate(c.Request.Context(), template.Project.OrganizationID, template.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to compute team access")
		return
	}
	// Only the teams the caller may see: a secret team's access is not shown to someone outside it
	// (team visibility rule).
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	seesAll, visible, err := h.rbacService.VisibleTeamIDs(c.Request.Context(), user.ID, template.Project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to resolve team visibility")
		return
	}
	data := make([]jsonapi.Resource[TeamAccessAttributes], 0, len(access))
	for _, a := range access {
		if !seesAll && !visible[a.TeamID] {
			continue
		}
		data = append(data, jsonapi.Resource[TeamAccessAttributes]{
			ID:   a.TeamID.String(),
			Type: "team-access",
			Attributes: TeamAccessAttributes{
				TeamName: a.TeamName,
				Read:     a.Read,
				Write:    a.Write,
				Execute:  a.Execute,
			},
		})
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewFullPageMeta(len(data)))
}

// ListTemplateCredentials lists the template's attached credentials.
// GET /api/v2/ansible/job-templates/:id/credentials
func (h *PlaybookHandler) ListTemplateCredentials(c *gin.Context) {
	template := h.resolveTemplateForCredentialOp(c, rbac.PermissionAnsibleJobTemplateRead)
	if template == nil {
		return
	}
	creds, err := h.templateRepo.ListCredentials(template.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list credentials")
		return
	}
	data := make([]jsonapi.Resource[TemplateCredentialAttributes], 0, len(creds))
	for i := range creds {
		data = append(data, formatTemplateCredential(&creds[i]))
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewFullPageMeta(len(data)))
}

// CredentialIdentifierRequest attaches an existing credential by identity alone, so its data is
// a resource identifier object: {"data": {"type": "ansible-credentials", "id": "<uuid>"}}
// (#858, D5).
type CredentialIdentifierRequest struct {
	Data *struct {
		Type string `json:"type"`
		ID   string `json:"id" binding:"required"`
	} `json:"data" binding:"required"`
}

// PrimaryType reports data.type and whether data was sent (jsonapi.TypedDocument).
func (r *CredentialIdentifierRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// changeCredentials makes one change of the template's credential set through change, under the lock
// an update that replaces the set holds. The credentials are part of what the template runs with, so
// it takes what naming the template's inventory takes. A refusal is answered here and returned as
// errUpdateAnswered. A link that is to be attached and is there, or to be detached and is not, changes
// nothing and asks nothing.
func (h *PlaybookHandler) changeCredentials(c *gin.Context, userID, templateID, credentialID uuid.UUID, attached bool, change func(*repository.AnsibleJobTemplateRepository) error) error {
	_, err := h.templateRepo.UpdateLocked(c.Request.Context(), templateID, func(tx *gorm.DB, locked *models.AnsibleJobTemplate) (map[string]any, error) {
		held := slices.ContainsFunc(locked.Credentials, func(cred models.AnsibleCredential) bool { return cred.ID == credentialID })
		if held != attached && !namedInventoryAccepted(c, tx, h.rbacService.On(tx), userID, locked.Project.OrganizationID, locked.ProjectID, locked.InventoryID, "") {
			return nil, errUpdateAnswered
		}
		return nil, change(repository.NewAnsibleJobTemplateRepository(tx))
	})
	return err
}

// AttachTemplateCredential attaches a credential to the template's set,
// enforcing the AWX multi-credential rule (one per type; multiple vaults with
// distinct vault IDs).
// POST /api/v2/ansible/job-templates/:id/credentials  {"credential_id": "..."}
func (h *PlaybookHandler) AttachTemplateCredential(c *gin.Context) {
	template := h.resolveTemplateForCredentialOp(c, rbac.PermissionAnsibleJobTemplateWrite)
	if template == nil {
		return
	}
	var req CredentialIdentifierRequest
	if !jsonapi.BindIdentifier(c, &req, "ansible-credentials") {
		return
	}
	credID, err := uuid.Parse(req.Data.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid credential ID")
		return
	}
	if h.credentialRepo == nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Credential repository not configured")
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	if !authorizeCredentialUse(c, h.rbacService, user.ID, &template.ProjectID) {
		return
	}
	// The credential must be one the template's project may use. The check is the one a template create and update
	// make, so a credential of another organization gets the same answer here as there, and the
	// same answer as one that does not exist: this handler used to tell the two apart with a
	// 400 and a 404.
	if !h.templateReferentsAccepted(c, user.ID, template.ProjectID, nil, nil, []uuid.UUID{credID}, "Failed to attach credential") {
		return
	}
	cred, err := h.credentialRepo.GetByID(credID)
	if err != nil {
		// It was there a moment ago: deleted in between, or the database failed.
		apierror.Internal(c, "Failed to attach credential", err)
		return
	}
	// Under the template's lock, so the one-per-type check never reads a set an update is replacing.
	if err := h.changeCredentials(c, user.ID, template.ID, credID, true, func(repo *repository.AnsibleJobTemplateRepository) error {
		return repo.AttachCredentialLocked(c.Request.Context(), template.ID, cred)
	}); err != nil {
		if errors.Is(err, errUpdateAnswered) {
			return
		}
		var conflict *repository.CredentialSetConflictError
		if errors.As(err, &conflict) && conflict.Variable != "" {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", conflict.Error())
			return
		}
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", err.Error())
		return
	}
	jsonapi.WriteDocument(c, http.StatusCreated, formatTemplateCredential(cred))
}

// DetachTemplateCredential removes a credential from the template's set.
// DELETE /api/v2/ansible/job-templates/:id/credentials/:credential_id
func (h *PlaybookHandler) DetachTemplateCredential(c *gin.Context) {
	template := h.resolveTemplateForCredentialOp(c, rbac.PermissionAnsibleJobTemplateWrite)
	if template == nil {
		return
	}
	credID, err := uuid.Parse(c.Param("credential_id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid credential ID")
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	if err := h.changeCredentials(c, user.ID, template.ID, credID, false, func(repo *repository.AnsibleJobTemplateRepository) error {
		return repo.DetachCredentialLocked(c.Request.Context(), template.ID, credID)
	}); err != nil {
		if errors.Is(err, errUpdateAnswered) {
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to detach credential")
		return
	}
	c.Status(http.StatusNoContent)
}
