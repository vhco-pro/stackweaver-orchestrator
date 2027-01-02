// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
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
	missing string,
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
		apierror.RefuseInOrganization(c, rbacService, user.ID, inventory.OrganizationID, "You do not have permission to access this inventory", missing)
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

// checkNodeSourcePermission applies the same inventory write check as direct sync.
func (h *WorkflowHandler) checkNodeSourcePermission(c *gin.Context, userID, organizationID, sourceID uuid.UUID) (bool, error) {
	inventory, err := h.workflowRepo.GetNodeSourceInventory(c.Request.Context(), organizationID, sourceID)
	if err != nil {
		return false, err
	}
	return inventoryPermission(c, h.rbacService, userID, inventory, true)
}

func nodeSourcePermissionAccepted(c *gin.Context, allowed bool, err error) bool {
	return nodeSourcePermissionAcceptedAt(c, allowed, err, "")
}

// nodeSourcePermissionAcceptedAt is nodeSourcePermissionAccepted for a request that holds several steps:
// pointer is where it names the source.
func nodeSourcePermissionAcceptedAt(c *gin.Context, allowed bool, err error, pointer string) bool {
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WritePointedErrors(c, http.StatusBadRequest, jsonapi.TitleBadRequest, jsonapi.PointedDetail{Pointer: pointer, Detail: "inventory source not found"})
	case err != nil:
		apierror.Internal(c, "Checking inventory source permissions", err)
	case !allowed:
		jsonapi.WritePointedErrors(c, http.StatusForbidden, jsonapi.TitleForbidden, jsonapi.PointedDetail{Pointer: pointer, Detail: "You do not have permission to sync this inventory source"})
	default:
		return true
	}
	return false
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
// It writes the JSON:API error response and returns false when the caller may not. To a caller outside the
// organization the object the route names does not exist, which is answered with missing.
func authorizeAdHoc(
	c *gin.Context,
	authService *auth.Service,
	rbacService *rbac.Service,
	userID, projectID uuid.UUID,
	inventory *models.AnsibleInventory,
	withCredential bool,
	missing string,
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
			apierror.RefuseInOrganization(c, rbacService, userID, inventory.OrganizationID, "You don't have permission to run ad hoc commands in this project", missing)
			return false
		}
	}
	if !authorizeInventoryResource(c, authService, rbacService, inventory, false, missing) {
		return false
	}
	return !withCredential || authorizeCredentialUse(c, rbacService, userID, &projectID)
}

// directLaunchReferents is what a launch without a template names.
type directLaunchReferents struct {
	playbookID, inventoryID uuid.UUID
	// namedProject is the project relationship of the request, nil when it names none.
	namedProject    *uuid.UUID
	withCredentials bool
}

// authorizeDirectLaunch gates a caller who launches a job without a template, in the project of
// the playbook the launch names (#1438). In this order: read of the playbook, else it answers as a
// playbook that does not exist; job template write and job execute, because the caller composes the
// job as a template's author does; the project the request names, which must be the playbook's;
// read of the inventory, else it answers as one that does not exist, and job execute in the
// inventory's project when that is another one, as authorizeAdHoc requires ad hoc execute in both;
// and credential use when the launch names credentials.
//
// Every check is CheckAnsibleResourcePermission or CheckOrgReadAnsible, which know three kinds of key.
// A team's key is judged as the team. A project-scoped key needs the right in its scope and from
// its owner, and holds nothing in another project or on the organization. An organization key that
// the org wall admitted is judged as its owner. A refused scope is never made up for by the owner.
//
// It writes the JSON:API error response and returns false when the caller may not, and the
// playbook's project, which the job runs in, when the caller may.
func authorizeDirectLaunch(
	c *gin.Context,
	rbacService *rbac.Service,
	jobService *ansible.JobService,
	userID, orgID uuid.UUID,
	launch directLaunchReferents,
) (uuid.UUID, bool) {
	ctx := c.Request.Context()
	failed := func(err error) (uuid.UUID, bool) {
		apierror.Internal(c, "Failed to check permissions", err)
		return uuid.Nil, false
	}
	refused := func(status int, title, detail string) (uuid.UUID, bool) {
		jsonapi.WriteError(c, status, title, detail)
		return uuid.Nil, false
	}
	playbookNotFound := func() (uuid.UUID, bool) {
		return refused(http.StatusNotFound, "Not Found", "Playbook not found")
	}
	inventoryNotFound := func() (uuid.UUID, bool) {
		return refused(http.StatusNotFound, "Not Found", "Inventory not found")
	}

	playbook, err := jobService.PlaybookInOrganization(ctx, orgID, launch.playbookID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return playbookNotFound()
	}
	if err != nil {
		return failed(err)
	}
	projectID := playbook.ProjectID
	mayRead, err := rbacService.CheckAnsibleResourcePermission(
		ctx, userID, rbac.ResourceTypeAnsiblePlaybook, playbook.ID.String(), rbac.PermissionAnsiblePlaybookRead, &projectID,
	)
	if err != nil {
		return failed(err)
	}
	if !mayRead {
		return playbookNotFound()
	}

	for _, permission := range []rbac.Permission{rbac.PermissionAnsibleJobTemplateWrite, rbac.PermissionAnsibleJobExecute} {
		resource := rbac.ResourceTypeAnsibleJobTemplate
		if permission == rbac.PermissionAnsibleJobExecute {
			resource = rbac.ResourceTypeAnsibleJob
		}
		allowed, err := rbacService.CheckAnsibleResourcePermission(ctx, userID, resource, "", permission, &projectID)
		if err != nil {
			return failed(err)
		}
		if !allowed {
			return refused(http.StatusForbidden, "Forbidden", "You don't have permission to launch jobs directly in this project; it needs job template write and job execute")
		}
	}

	// Compared only now: a caller who may not read the playbook does not learn its project.
	if launch.namedProject != nil && *launch.namedProject != projectID {
		return refused(http.StatusBadRequest, jsonapi.TitleBadRequest, "The playbook does not belong to the project the request names")
	}

	inventory, err := jobService.InventoryInOrganization(ctx, orgID, launch.inventoryID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return inventoryNotFound()
	}
	if err != nil {
		return failed(err)
	}
	mayRead, err = inventoryPermission(c, rbacService, userID, inventory, false)
	if err != nil {
		return failed(err)
	}
	if !mayRead {
		return inventoryNotFound()
	}
	if inventory.ProjectID != nil && *inventory.ProjectID != projectID {
		// A job shows the hosts and the variables of its inventory in its output.
		allowed, err := rbacService.CheckAnsibleResourcePermission(
			ctx, userID, rbac.ResourceTypeAnsibleJob, "", rbac.PermissionAnsibleJobExecute, inventory.ProjectID,
		)
		if err != nil {
			return failed(err)
		}
		if !allowed {
			return refused(http.StatusForbidden, "Forbidden", "You don't have permission to run jobs in the inventory's project")
		}
	}

	if launch.withCredentials && !authorizeCredentialUse(c, rbacService, userID, &projectID) {
		return uuid.Nil, false
	}
	return projectID, true
}

// authorizeLaunchVariables gates the variables a caller launches a job template or a workflow with. A
// caller who may edit it, which checkEdit reports, may send any; one who may only launch it, those
// CheckLaunchVariables accepts. refusal is that check's answer, and pointer the member of the request
// that holds the variables, empty when the request sent none itself.
//
// It writes the JSON:API error response and returns false when the caller may not.
func authorizeLaunchVariables(c *gin.Context, refusal error, pointer string, checkEdit func() (bool, error)) bool {
	if refusal == nil {
		return true
	}
	mayEdit, err := checkEdit()
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !mayEdit {
		jsonapi.WritePointedErrors(c, http.StatusForbidden, jsonapi.TitleForbidden,
			jsonapi.PointedDetail{Pointer: pointer, Detail: refusal.Error() + " without permission to edit what you launch"})
	}
	return mayEdit
}

// templateCredentials reports whether a job template holds a credential.
type templateCredentials func(ctx context.Context, templateID uuid.UUID) (bool, error)

// authorizeStoredTemplateVariables is authorizeLaunchVariables for a job template. It is all that
// variables the caller does not send are held to: ones a workflow or its node already stores, which a
// launch runs as they are. Variables the caller sends are also held to the template's credentials,
// by authorizeCredentialVariables or by the launch itself (launchWithoutCredentials).
func authorizeStoredTemplateVariables(c *gin.Context, rbacService *rbac.Service, userID uuid.UUID, template *models.AnsibleJobTemplate, refusal error, pointer string) bool {
	return authorizeLaunchVariables(c, refusal, pointer, func() (bool, error) {
		return rbacService.CheckAnsibleResourcePermission(
			c.Request.Context(), userID, rbac.ResourceTypeAnsibleJobTemplate, template.ID.String(), rbac.PermissionAnsibleJobTemplateWrite, &template.ProjectID,
		)
	})
}

// authorizeCredentialVariables gates the variables a caller sends to a job template that holds
// credentials. Those CheckLaunchVariables refuses decide how and where a play connects, so they are
// part of what the template's credentials are used with (templateCredentialUse): sending them takes
// credential read in the template's project, as storing them on the template does. Plain variables,
// and any variable for a template that holds no credential, pass. refusal is that check's answer.
//
// It writes the JSON:API error response and returns false when the caller may not.
func authorizeCredentialVariables(c *gin.Context, rbacService *rbac.Service, holds templateCredentials, userID uuid.UUID, template *models.AnsibleJobTemplate, refusal error, pointer string) bool {
	if refusal == nil {
		return true
	}
	held, err := holds(c.Request.Context(), template.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !held {
		return true
	}
	allowed, ok := mayUseCredentials(c, rbacService, userID, &template.ProjectID)
	if ok && !allowed {
		refuseCredentialVariables(c, refusal, pointer)
	}
	return ok && allowed
}

// refuseCredentialVariables answers a caller who sent the variables refusal names to a job template
// that holds credentials, and may not use credentials in its project. pointer is where the request holds
// them, or empty when it does not.
func refuseCredentialVariables(c *gin.Context, refusal error, pointer string) {
	jsonapi.WritePointedErrors(c, http.StatusForbidden, jsonapi.TitleForbidden, jsonapi.PointedDetail{
		Pointer: pointer,
		Detail:  refusal.Error() + " for a job template that holds credentials without permission to use credentials in its project",
	})
}

// launchWithoutCredentials reports whether a launch of the template with vars must be one that uses
// no credential (ansible.TemplateLaunchOverrides.WithoutCredentials): the caller sends variables
// CheckLaunchVariables refuses and may not use credentials in the template's project. The launch
// itself then decides, on the credentials the job stores. When it cannot tell, it writes a 500 and
// ok is false.
func launchWithoutCredentials(c *gin.Context, rbacService *rbac.Service, userID uuid.UUID, template *models.AnsibleJobTemplate, vars map[string]any) (without, ok bool) {
	if ansible.CheckLaunchVariables(vars) == nil {
		return false, true
	}
	allowed, ok := mayUseCredentials(c, rbacService, userID, &template.ProjectID)
	return !allowed, ok
}

// authorizeNodeTemplates gates a caller who sets what the workflow's nodes run, or launches it. The
// workflow's own permissions are its project's, and a node may run a template of another project, so
// the caller needs what launching each template directly needs: job execute in the template's
// project and, for a template outside the workflow's project, variables authorizeLaunchVariables
// accepts there. sent are the variables this request makes reach the templates, which are also held
// to authorizeCredentialVariables, and pointer is where the request holds them, or empty when it does
// not; stored are ones a launch finds on the workflow's nodes, which it runs as they are. check is
// CheckLaunchVariables, or for a caller who may not learn a variable's name CheckReplayedVariables.
//
// It writes the JSON:API error response and returns false when the caller may not.
func (h *WorkflowHandler) authorizeNodeTemplates(
	c *gin.Context, userID uuid.UUID, workflow *models.AnsibleWorkflow, nodes []models.AnsibleWorkflowNode, sent []map[string]any, pointer string, stored []map[string]any,
	check func(vars map[string]any) error,
) bool {
	for i := range nodes {
		if !h.authorizeNodeTemplate(c, userID, workflow, &nodes[i], "", sentVariables(pointer, sent...), stored, check) {
			return false
		}
	}
	return true
}

// reachingVariables are variables a request makes reach a job template, and where the request holds them,
// empty when it does not.
type reachingVariables struct {
	vars    map[string]any
	pointer string
}

func sentVariables(pointer string, sent ...map[string]any) []reachingVariables {
	reaching := make([]reachingVariables, len(sent))
	for i := range sent {
		reaching[i] = reachingVariables{sent[i], pointer}
	}
	return reaching
}

// authorizeNodeTemplate is authorizeNodeTemplates for one node. pointer is where the request names the
// template, or empty when it does not.
func (h *WorkflowHandler) authorizeNodeTemplate(
	c *gin.Context, userID uuid.UUID, workflow *models.AnsibleWorkflow, node *models.AnsibleWorkflowNode, pointer string, sent []reachingVariables, stored []map[string]any,
	check func(vars map[string]any) error,
) bool {
	template := node.JobTemplate
	if template == nil || node.NodeType != models.WorkflowNodeTypeJobTemplate {
		return true // it runs no template
	}
	allowed, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(), userID, rbac.ResourceTypeAnsibleJob, "", rbac.PermissionAnsibleJobExecute, &template.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !allowed {
		jsonapi.WritePointedErrors(c, http.StatusForbidden, jsonapi.TitleForbidden, jsonapi.PointedDetail{Pointer: pointer, Detail: fmt.Sprintf(
			"You do not have permission to launch the job template of node %q in its project", node.Identifier,
		)})
		return false
	}
	// In the workflow's own project the caller's permission to edit is the workflow's.
	sameProject := template.ProjectID == workflow.ProjectID
	for _, s := range sent {
		if !sameProject && !authorizeStoredTemplateVariables(c, h.rbacService, userID, template, check(s.vars), s.pointer) {
			return false
		}
		if !authorizeCredentialVariables(c, h.rbacService, h.workflowRepo.NodeTemplateHoldsCredentials, userID, template, check(s.vars), s.pointer) {
			return false
		}
	}
	for _, vars := range stored {
		if !sameProject && !authorizeStoredTemplateVariables(c, h.rbacService, userID, template, check(vars), "") {
			return false
		}
	}
	return true
}

// unreadTemplates returns the job templates of nodes that the caller may not read. What a save of a
// node or its workflow answers does not depend on the values such a template stores.
//
// It writes the JSON:API error response and ok is false when it cannot tell.
func (h *WorkflowHandler) unreadTemplates(c *gin.Context, userID uuid.UUID, nodes ...models.AnsibleWorkflowNode) (unread map[uuid.UUID]bool, ok bool) {
	unread = map[uuid.UUID]bool{}
	for i := range nodes {
		template := nodes[i].JobTemplate
		if template == nil {
			continue
		}
		mayRead, err := h.rbacService.CheckAnsibleResourcePermission(
			c.Request.Context(), userID, rbac.ResourceTypeAnsibleJobTemplate, template.ID.String(), rbac.PermissionAnsibleJobTemplateRead, &template.ProjectID,
		)
		if err != nil {
			apierror.Internal(c, "Failed to check permissions", err)
			return nil, false
		}
		unread[template.ID] = !mayRead
	}
	return unread, true
}
