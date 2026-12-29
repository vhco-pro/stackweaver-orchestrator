// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

const oidcConfigManageRefusal = "You do not have permission to manage OIDC configurations. This requires membership of the organization's owners team."

// authorizeOIDCConfig checks the organization that owns the configuration. The owners team
// may change configurations. VCS settings managers may also read them.
func authorizeOIDCConfig(c *gin.Context, authService *auth.Service, rbacService *rbac.Service, orgID uuid.UUID) bool {
	user, err := authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false
	}
	ctx := c.Request.Context()
	refusal := oidcConfigManageRefusal
	ok, err := rbacService.CheckOrgManageWorkloadIdentity(ctx, user.ID, orgID)
	if c.Request.Method == http.MethodGet {
		refusal = "You do not have permission to read OIDC configurations"
		if !ok && err == nil {
			ok, err = rbacService.CheckOrgManageVCSSettings(ctx, user.ID, orgID)
		}
	}
	if err != nil {
		logger.Errorf("Checking the OIDC configuration permission of user %s: %v", user.ID, err)
	}
	if err != nil || !ok {
		if c.Param("id") != "" {
			apierror.RefuseInOrganization(c, rbacService, user.ID, orgID, refusal, "OIDC configuration not found")
			return false
		}
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", refusal)
		return false
	}
	return true
}

// writeOIDCConfigCreateError answers a failed create.
func writeOIDCConfigCreateError(c *gin.Context, provider string, err error) {
	if errors.Is(err, repository.ErrOIDCConfigurationExists) {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity",
			"The organization already has "+provider+" OIDC configuration. Update that one, or delete it first.")
		return
	}
	logger.Errorf("Creating %s OIDC configuration: %v", provider, err)
	jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not create the OIDC configuration")
}

// writeOIDCConfigChangeError answers a failed update or delete.
func writeOIDCConfigChangeError(c *gin.Context, action string, err error) {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "OIDC configuration not found")
		return
	}
	logger.Errorf("OIDC configuration %s: %v", action, err)
	jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not "+action+" the OIDC configuration")
}

// recordOIDCConfigChange records a create, update or delete in its transaction, so the change commits
// with its event or not at all. The attributes are identifiers, never credentials.
func recordOIDCConfigChange(c *gin.Context, recorder coreaudit.Recorder, tx *gorm.DB, action, configType, id string, orgID uuid.UUID, attributes map[string]any) error {
	if recorder == nil {
		return nil
	}
	changes := map[string]any{"provider": configType}
	maps.Copy(changes, attributes)
	ev := audit.ResourceEvent(action, "oidc_configuration", id, configType, changes, audit.Scope{OrganizationID: &orgID}, audit.RequestMeta(c))
	if err := recorder.WithTx(tx).Record(c.Request.Context(), ev); err != nil {
		audit.ReportWriteFailure(c.Request.Context(), action+" OIDC configuration", err)
		return fmt.Errorf("recording the audit event: %w", err)
	}
	return nil
}

// validateOIDCRegistrationField checks a required field on create or when supplied on update.
func validateOIDCRegistrationField(c *gin.Context, field, value string) bool {
	var detail string
	switch {
	case strings.TrimSpace(value) == "":
		detail = field + " is required"
	case field == "role-arn" && !iamRoleARN.MatchString(value):
		detail = "role-arn must be an IAM role ARN, such as arn:aws:iam::123456789012:role/example"
	case field == "client-id" && !azureUUID.MatchString(value):
		detail = "client-id must be a UUID"
	default:
		return true
	}
	jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", detail)
	return false
}

// validVaultAddress reports whether address is an https:// base URL. Every job sends its signed token
// there, so it must reach the registered server and no other.
func validVaultAddress(address string) bool {
	u, err := url.Parse(address)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}

const vaultAddressRefusal = "address must be an https:// URL, such as https://vault.example.com:8200"
