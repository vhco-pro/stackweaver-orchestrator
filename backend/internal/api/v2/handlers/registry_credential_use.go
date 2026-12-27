// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

// registryCredentialUse is where a pull Secret or run image sends a registry credential: which
// credential, and to which registry host. The zero value sends none.
type registryCredentialUse struct {
	credential uuid.UUID
	registry   string
}

func pullSecretCredentialUse(p *models.PullSecret) registryCredentialUse {
	// A referenced Secret is written elsewhere; its credential goes nowhere.
	if p.Reference || p.RegistryCredentialID == nil {
		return registryCredentialUse{}
	}
	return registryCredentialUse{credential: *p.RegistryCredentialID, registry: p.Registry}
}

func runImageCredentialUse(r *models.RunImage) registryCredentialUse {
	if r.RegistryCredentialID == nil {
		return registryCredentialUse{}
	}
	return registryCredentialUse{credential: *r.RegistryCredentialID, registry: imageRegistryHost(r.Image)}
}

// authorizeRegistryCredentialUse checks that the caller may manage the credential a write starts
// sending somewhere, by the rule the credential's own update applies: write access in its project,
// or managing Ansible for one the organization holds. Managing agent pools is not enough, because
// the launchers of a pool receive the credential's password. Attaching a credential to a run image
// offers it to every pool that runs jobs with that image, now and later: selecting an image that
// already carries a credential is not checked against the credential. A write that leaves the use as it was
// needs nothing more. It writes the response and returns false on a refusal.
func authorizeRegistryCredentialUse(c *gin.Context, db *gorm.DB, authService *auth.Service, rbacService *rbac.Service, orgID uuid.UUID, before, after registryCredentialUse) bool {
	if after == before || after.credential == uuid.Nil {
		return true
	}
	user, err := authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false
	}
	var cred models.AnsibleCredential
	err = db.Select("id", "organization_id", "project_id").First(&cred, "id = ? AND organization_id = ?", after.credential, orgID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "registry-credential-id must name a registry credential of the organization")
		return false
	}
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return false
	}
	var allowed bool
	if cred.ProjectID != nil {
		allowed, err = rbacService.CheckAnsibleResourcePermission(c.Request.Context(), user.ID,
			rbac.ResourceTypeAnsibleCredential, cred.ID.String(), rbac.PermissionAnsibleCredentialWrite, cred.ProjectID)
	} else {
		allowed, err = rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, cred.OrganizationID)
	}
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return false
	}
	if !allowed {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to use this registry credential; it needs write access to the credential")
		return false
	}
	return true
}
