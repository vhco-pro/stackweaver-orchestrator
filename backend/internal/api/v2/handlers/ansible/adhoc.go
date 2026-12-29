// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// AdHocHandler serves AWX-style ad hoc commands: run a single module against
// an inventory through the normal job pipeline (transient generated playbook).
type AdHocHandler struct {
	inventoryRepo *repository.AnsibleInventoryRepository
	orgRepo       *repository.OrganizationRepository
	projectRepo   *repository.ProjectRepository
	agentPoolRepo *repository.AgentPoolRepository
	jobService    *ansible.JobService
	authService   *auth.Service
	rbacService   *rbac.Service
}

// NewAdHocHandler creates an ad hoc command handler.
func NewAdHocHandler(
	inventoryRepo *repository.AnsibleInventoryRepository,
	orgRepo *repository.OrganizationRepository,
	projectRepo *repository.ProjectRepository,
	agentPoolRepo *repository.AgentPoolRepository,
	jobService *ansible.JobService,
	authService *auth.Service,
	rbacService *rbac.Service,
) *AdHocHandler {
	return &AdHocHandler{
		inventoryRepo: inventoryRepo,
		orgRepo:       orgRepo,
		projectRepo:   projectRepo,
		agentPoolRepo: agentPoolRepo,
		jobService:    jobService,
		authService:   authService,
		rbacService:   rbacService,
	}
}

// AdHocModules returns the effective module allowlist for an organization
// (its configured comma-separated list, or the AWX default). Thin wrapper over
// the core resolver so the HTTP allowlist and the launch-time allowlist stay
// identical.
func AdHocModules(org *models.Organization) []string {
	return ansible.ResolveAdHocModules(org.AnsibleAdHocModules)
}

// modeSwitch is a mode a command can be launched in: off when the member is absent, else true or false.
// encoding/json reads a null into a plain bool as false, which would run for real a command whose
// sender asked for a dry run, and of a member sent twice it keeps the last. Neither ends the decode, so
// that the refusal can name the attribute.
type modeSwitch struct {
	jsonapi.NotNull[bool]
	sent    bool
	refusal string // why the member is refused, empty when it is not
}

func (m *modeSwitch) UnmarshalJSON(data []byte) error {
	switch {
	case m.sent:
		m.refusal = "may be sent only once"
	case m.NotNull.UnmarshalJSON(data) != nil || m.Null:
		m.refusal = "must be true or false"
	}
	m.sent = true
	return nil
}

// accepted writes a 400 and returns false when the member is sent more than once, or is neither true
// nor false.
func (m *modeSwitch) accepted(c *gin.Context, attribute string) bool {
	if m.refusal != "" {
		jsonapi.WritePointedErrors(c, http.StatusBadRequest, "Bad Request",
			jsonapi.PointedDetail{Pointer: attributePointer(attribute), Detail: attribute + " " + m.refusal})
	}
	return m.refusal == ""
}

// RunCommand launches an ad hoc command against an inventory.
// POST /api/v2/ansible/inventories/:id/actions/run-command
func (h *AdHocHandler) RunCommand(c *gin.Context) {
	inventoryID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory ID")
		return
	}

	var req struct {
		Data struct {
			Type       string `json:"type"`
			Attributes struct {
				Module        string                `json:"module" binding:"required"`
				ModuleArgs    string                `json:"module-args"`
				Limit         string                `json:"limit"`
				ProjectID     string                `json:"project-id"`
				CredentialID  string                `json:"credential-id"`
				AgentPoolID   string                `json:"agent-pool-id"`
				Verbosity     int                   `json:"verbosity"`
				Forks         *int                  `json:"forks" doc:"Parallelism for this command. 0, omission or null leaves forks unset so the executor omits -f and the applicable ansible.cfg or Ansible's default of 5 applies. A positive integer passes -f <n>. A negative value answers 400 with a source.pointer to /data/attributes/forks."`
				BecomeEnabled bool                  `json:"become-enabled"`
				CheckMode     modeSwitch            `json:"check-mode" doc:"Runs the module with --check: it reports what it would change. command and shell are skipped unless they carry creates or removes, a module that does not support check mode may be skipped, and a module that ignores it can change the hosts. Absent means false. Any value but true or false, and a repeated member, answers 400."`
				DiffMode      modeSwitch            `json:"diff-mode" doc:"Runs the module with --diff, which puts the changes a module reports, usually to files and templates, in the job's output. They show file contents to everyone who can read the job. Absent means false. Any value but true or false, and a repeated member, answers 400."`
				ExtraVars     models.ExtraVariables `json:"extra-vars"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if req.Data.Type != ansibleJobsType {
		jsonapi.WriteWrongType(c, ansibleJobsType, req.Data.Type)
		return
	}
	attrs := req.Data.Attributes
	if !attrs.CheckMode.accepted(c, "check-mode") || !attrs.DiffMode.accepted(c, "diff-mode") {
		return
	}

	inventory, err := h.inventoryRepo.GetByID(inventoryID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	// Before anything the request names is judged by the inventory's organization.
	inside, err := apierror.InsideOrganization(c, h.rbacService, user.ID, inventory.OrganizationID)
	if err != nil {
		apierror.Internal(c, "Failed to check permissions", err)
		return
	}
	if !inside {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return
	}

	// Resolve the project the job runs under: explicit attribute, else the
	// inventory's own project scope.
	var projectID uuid.UUID
	switch {
	case attrs.ProjectID != "":
		projectID, err = uuid.Parse(attrs.ProjectID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project-id")
			return
		}
		// Org boundary: the project must belong to the inventory's org, like the credential and
		// the agent pool below. Asked before the permission check, with the organization in the
		// query, so that a project of another organization and one that does not exist get one
		// answer: the permission check answers the first 403 and fails on the second, which
		// told a caller which project identifiers are real.
		scope := h.projectRepo.WithContext(c.Request.Context()).OrganizationScope()
		inOrganization, err := scope.ProjectInOrganization(projectID, inventory.OrganizationID)
		if err != nil {
			apierror.Internal(c, "Failed to check the project", err)
			return
		}
		if !inOrganization {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Project not found in this organization")
			return
		}
	default:
		projectID, err = adHocLaunchProject(h.projectRepo, inventory)
		if errors.Is(err, errNoDefaultProject) {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", errNoDefaultProject.Error())
			return
		}
		if err != nil {
			apierror.Internal(c, "Could not resolve the inventory's project", err)
			return
		}
	}

	if !authorizeAdHoc(c, h.authService, h.rbacService, user.ID, projectID, inventory, attrs.CredentialID != "", "Inventory not found") {
		return
	}

	// Enforce the org module allowlist server-side.
	org, err := h.orgRepo.GetByID(inventory.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to load organization")
		return
	}
	allowed := false
	for _, m := range AdHocModules(org) {
		if m == attrs.Module {
			allowed = true
			break
		}
	}
	if !allowed {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Module "+attrs.Module+" is not in the organization's ad hoc module allowlist")
		return
	}

	// Ad hoc commands take a single credential (as in AWX); the job stores it as
	// a one-element set like any other launch.
	var credentialIDs []uuid.UUID
	if attrs.CredentialID != "" {
		id, err := uuid.Parse(attrs.CredentialID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid credential-id")
			return
		}
		// The credential must be one the project may use: another organization's, another
		// project's and one that does not exist get one answer.
		usable, err := h.projectRepo.WithContext(c.Request.Context()).OrganizationScope().CredentialInProject(id, projectID)
		if err != nil {
			apierror.Internal(c, "Failed to check the credential", err)
			return
		}
		if !usable {
			answeredProjectReferent(c, &ansible.ProjectReferentError{Resource: "credential", ProjectID: projectID},
				h.projectRepo, h.rbacService, user.ID, "the command's project")
			return
		}
		credentialIDs = append(credentialIDs, id)
	}

	// A named pool, which the service holds to the organization and to the project's use of it,
	// in the transaction that creates the job (#1376). With none, the command takes the project's
	// or the organization's agent-mode default, else hosted capacity.
	var agentPoolID *uuid.UUID
	if attrs.AgentPoolID != "" {
		id, err := uuid.Parse(attrs.AgentPoolID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid agent-pool-id")
			return
		}
		agentPoolID = &id
	}

	forks := 0
	if attrs.Forks != nil {
		forks = *attrs.Forks
	}

	job, err := h.jobService.LaunchAdHoc(c.Request.Context(), ansible.LaunchAdHocInput{
		ProjectID:     projectID,
		InventoryID:   inventoryID,
		Module:        attrs.Module,
		ModuleArgs:    attrs.ModuleArgs,
		Limit:         attrs.Limit,
		Verbosity:     attrs.Verbosity,
		Forks:         forks,
		CredentialIDs: credentialIDs,
		AgentPoolID:   agentPoolID,
		BecomeEnabled: attrs.BecomeEnabled,
		CheckMode:     attrs.CheckMode.Value,
		DiffMode:      attrs.DiffMode.Value,
		ExtraVars:     models.JobExtraVars(attrs.ExtraVars),
		CreatedBy:     &user.ID,
	})
	// The service holds the project, the credentials, the pool, the limit, the arguments and the
	// extra variables to its own rules, since it is what a relaunch goes through too, with no
	// handler in front of it; launchAccepted answers its refusals. Anything else is logged and
	// answered with an operator-authored message.
	if answeredRefusedFields(c, err, attributePointer) ||
		answeredProjectReferent(c, err, h.projectRepo, h.rbacService, user.ID, "the command's project") ||
		!launchAccepted(c, err, "Failed to launch ad hoc command") {
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, newJobReader(c.Request.Context(), user.ID, h.rbacService, h.projectRepo).one(job))
}

// ListModules returns the effective ad hoc module allowlist of an organization.
// GET /api/v2/organizations/:name/ansible/adhoc-modules
func (h *AdHocHandler) ListModules(c *gin.Context) {
	org, err := h.orgRepo.GetByName(c.Param("name"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckOrgReadAnsible(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You don't have permission to view this organization's ad hoc modules")
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[AdHocModulesAttributes]{
		ID:   org.ID.String(),
		Type: "adhoc-modules",
		Attributes: AdHocModulesAttributes{
			Modules:           AdHocModules(org),
			SupportsCheckMode: true,
			SupportsDiffMode:  true,
		},
	})
}

// errNoDefaultProject refuses a command on an organization-scoped inventory whose organization has
// no project named "default" and whose request names no project.
var errNoDefaultProject = errors.New("project-id is required: this inventory is org-scoped and the organization has no default project")

// adHocLaunchProject is the project a Run Command on inventory runs under when the request names
// none: the inventory's own project, else, for an organization-scoped inventory, the organization's
// project named "default", as inventory creation resolves one. The launch-pools read of an inventory
// answers for the same project (#1376).
func adHocLaunchProject(projectRepo *repository.ProjectRepository, inventory *models.AnsibleInventory) (uuid.UUID, error) {
	if inventory.ProjectID != nil {
		return *inventory.ProjectID, nil
	}
	project, err := projectRepo.GetByOrganizationAndName(inventory.OrganizationID, "default")
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return uuid.Nil, errNoDefaultProject
	}
	if err != nil {
		return uuid.Nil, err
	}
	return project.ID, nil
}
