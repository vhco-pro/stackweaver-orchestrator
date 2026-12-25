// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// authorizeInventoryResource gates a caller against an inventory's RBAC. It is the
// shared authorization check for the inventory sub-resource handlers (hosts,
// groups, inventory sources), which own no organization of their own and inherit
// their parent inventory's project/org scope. When the inventory is project-scoped
// it defers to CheckAnsibleResourcePermission; otherwise it falls back to the
// org-level manage/read check - mirroring inventories.go exactly. write=true
// requires inventory-write / manage-ansible, else inventory-read / read-ansible.
//
// It writes the JSON:API error response and returns false when the caller is
// unauthorized: 401 (no auth), 403 (no permission), 500 (permission lookup error).
// AUD-100: these sub-resource handlers previously performed no authorization, so
// any authenticated JWT identity (which bypasses the org wall) could read, mutate
// or delete any tenant's hosts/groups/sources - and read plaintext connection
// secrets in host/group variables - by UUID.
func authorizeInventoryResource(
	c *gin.Context,
	authService *auth.Service,
	rbacService *rbac.Service,
	inventory *models.AnsibleInventory,
	write bool,
) bool {
	user, err := authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false
	}

	hasPermission, err := inventoryPermission(c, rbacService, user.ID, inventory, write)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to access this inventory")
		return false
	}
	return true
}

// inventoryPermission reports whether the user may read the inventory, or write it: the permission on
// the inventory in its project, or the organization's read or manage permission for an inventory of
// no project. It writes no response, for a caller that answers in its own way.
func inventoryPermission(c *gin.Context, rbacService *rbac.Service, userID uuid.UUID, inventory *models.AnsibleInventory, write bool) (bool, error) {
	perm := rbac.PermissionAnsibleInventoryRead
	if write {
		perm = rbac.PermissionAnsibleInventoryWrite
	}
	switch {
	case inventory.ProjectID != nil:
		return rbacService.CheckAnsibleResourcePermission(c.Request.Context(), userID, rbac.ResourceTypeAnsibleInventory, inventory.ID.String(), perm, inventory.ProjectID)
	case write:
		return rbacService.CheckOrgManageAnsible(c.Request.Context(), userID, inventory.OrganizationID)
	default:
		return rbacService.CheckOrgReadAnsible(c.Request.Context(), userID, inventory.OrganizationID)
	}
}

// authorizeCredentialUse gates a caller who names a credential for something that will run with it.
// It takes credential read in the project the credential is used in; which credentials a project
// may use is the service's rule (ansible.CheckTemplateReferents). A nil project is an
// organization-wide inventory, whose write check (manage Ansible) already covers every credential.
//
// It writes the JSON:API error response and returns false when the caller may not.
func authorizeCredentialUse(c *gin.Context, rbacService *rbac.Service, userID uuid.UUID, projectID *uuid.UUID) bool {
	allowed, ok := mayUseCredentials(c, rbacService, userID, projectID)
	if ok && !allowed {
		refuseCredentialUse(c)
	}
	return ok && allowed
}

// mayUseCredentials reports whether the caller may name credentials in the project, for an edit that
// decides on the locked row whether it adds one. When it cannot tell, it writes a 500 and ok is false.
func mayUseCredentials(c *gin.Context, rbacService *rbac.Service, userID uuid.UUID, projectID *uuid.UUID) (allowed, ok bool) {
	if projectID == nil {
		return true, true
	}
	allowed, err := rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(), userID, rbac.ResourceTypeAnsibleCredential, "", rbac.PermissionAnsibleCredentialRead, projectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false, false
	}
	return allowed, true
}

func refuseCredentialUse(c *gin.Context) {
	jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to use credentials in this project")
}

// authorizeAdHoc gates a caller who runs an ad hoc command, new or relaunched: ad hoc execute in the
// project the job runs under and in the inventory's own project, inventory read, and credential use
// when the command names a credential.
//
// It writes the JSON:API error response and returns false when the caller may not.
func authorizeAdHoc(
	c *gin.Context,
	authService *auth.Service,
	rbacService *rbac.Service,
	userID, projectID uuid.UUID,
	inventory *models.AnsibleInventory,
	withCredential bool,
) bool {
	projects := []uuid.UUID{projectID}
	if inventory.ProjectID != nil && *inventory.ProjectID != projectID {
		projects = append(projects, *inventory.ProjectID)
	}
	for i := range projects {
		// Ad hoc execute is AWX's adhoc_role, distinct from template execute.
		allowed, err := rbacService.CheckAnsibleResourcePermission(
			c.Request.Context(), userID, rbac.ResourceTypeAnsibleJob, "", rbac.PermissionAnsibleAdHocExecute, &projects[i],
		)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
			return false
		}
		if !allowed {
			jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You don't have permission to run ad hoc commands in this project")
			return false
		}
	}
	if !authorizeInventoryResource(c, authService, rbacService, inventory, false) {
		return false
	}
	return !withCredential || authorizeCredentialUse(c, rbacService, userID, &projectID)
}

// authorizeLaunchVariables gates the variables a caller launches a job template or a workflow with. A
// caller who may edit it, which checkEdit reports, may send any; one who may only launch it, those
// CheckLaunchVariables accepts.
//
// It writes the JSON:API error response and returns false when the caller may not.
func authorizeLaunchVariables(c *gin.Context, vars map[string]any, checkEdit func() (bool, error)) bool {
	refusal := ansible.CheckLaunchVariables(vars)
	if refusal == nil {
		return true
	}
	mayEdit, err := checkEdit()
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !mayEdit {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", refusal.Error()+" without permission to edit what you launch")
	}
	return mayEdit
}

// authorizeTemplateVariables is authorizeLaunchVariables for a job template.
func authorizeTemplateVariables(c *gin.Context, rbacService *rbac.Service, userID uuid.UUID, template *models.AnsibleJobTemplate, vars map[string]any) bool {
	return authorizeLaunchVariables(c, vars, func() (bool, error) {
		return rbacService.CheckAnsibleResourcePermission(
			c.Request.Context(), userID, rbac.ResourceTypeAnsibleJobTemplate, template.ID.String(), rbac.PermissionAnsibleJobTemplateWrite, &template.ProjectID,
		)
	})
}

// authorizeNodeTemplates gates a caller who sets what the workflow's nodes run, or launches it. The
// workflow's own permissions are its project's, and a node may run a template of another project, so
// the caller needs what launching each template directly needs: job execute in the template's
// project and, for a template outside the workflow's project, variables authorizeLaunchVariables
// accepts there.
//
// It writes the JSON:API error response and returns false when the caller may not.
func (h *WorkflowHandler) authorizeNodeTemplates(
	c *gin.Context, userID uuid.UUID, workflow *models.AnsibleWorkflow, nodes []models.AnsibleWorkflowNode, variables ...map[string]any,
) bool {
	for i := range nodes {
		template := nodes[i].JobTemplate
		if template == nil || nodes[i].NodeType != models.WorkflowNodeTypeJobTemplate {
			continue // it runs no template
		}
		allowed, err := h.rbacService.CheckAnsibleResourcePermission(
			c.Request.Context(), userID, rbac.ResourceTypeAnsibleJob, "", rbac.PermissionAnsibleJobExecute, &template.ProjectID,
		)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
			return false
		}
		if !allowed {
			jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", fmt.Sprintf(
				"You do not have permission to launch the job template of node %q in its project", nodes[i].Identifier,
			))
			return false
		}
		if template.ProjectID == workflow.ProjectID {
			continue
		}
		for _, vars := range variables {
			if !authorizeTemplateVariables(c, h.rbacService, userID, template, vars) {
				return false
			}
		}
	}
	return true
}
