// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"reflect"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/keyqueue"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/levelrefs"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/vcsbinding"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	vcs "github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
)

// InventoryHandler handles Ansible inventory API endpoints
type InventoryHandler struct {
	inventoryService *ansible.InventoryService
	inventoryRepo    *repository.AnsibleInventoryRepository
	orgRepo          *repository.OrganizationRepository
	projectRepo      *repository.ProjectRepository
	authService      *auth.Service
	rbacService      *rbac.Service
	workItems        *ansible.WorkItemService
	vcsRegistry      *vcs.ProviderRegistry
	// providers resolves a connection's VCS provider for the default branch lookup. It is the
	// registry in production; a test serves a fixed answer through it.
	providers         providerSource
	vcsConnectionRepo *repository.VCSConnectionRepository
	levelRefs         *levelrefs.Checker
	// deletes queues the deletes of an inventory by its ID (SetDeleteQueue).
	deletes *keyqueue.Queue
}

// SetDeleteQueue makes the deletes of one inventory wait for each other in q, so that they hold one
// pooled connection between them. The queue's timeout bounds the wait, not the delete.
func (h *InventoryHandler) SetDeleteQueue(q *keyqueue.Queue) { h.deletes = q }

// SetLevelRefs sets the checker of the identity binding a VCS inventory selects (#1113, D1).
func (h *InventoryHandler) SetLevelRefs(c *levelrefs.Checker) { h.levelRefs = c }

// identityBinding checks the identity-binding-id a create or update sends for an inventory of
// typ in org (#1113, D1): absent leaves the selection, null or empty inherits, an id must name a
// binding of the organization or the hosted binding. Only an inventory of type vcs selects one, and null
// for another type, which is what its GET answers, does nothing;
// the file sync of a static or dynamic inventory with a VCS source inherits the binding of its
// project or organization. It writes the error and returns false when the request must stop.
func (h *InventoryHandler) identityBinding(c *gin.Context, typ models.InventoryType, org uuid.UUID, attr jsonapi.Nullable[string]) (id *uuid.UUID, set, ok bool) {
	if !attr.Present {
		return nil, false, true
	}
	if typ != models.InventoryTypeVCS && attr.Null {
		return nil, false, true
	}
	if typ != models.InventoryTypeVCS {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "identity-binding-id is set only on an inventory of type vcs; every file sync, of any inventory type, inherits the binding of its project or organization")
		return nil, false, false
	}
	if h.levelRefs == nil {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "identity bindings are not configured")
		return nil, false, false
	}
	raw := attr.Value
	id, set, err := h.levelRefs.IdentityBinding(org, &raw)
	if errors.Is(err, levelrefs.ErrInvalid) {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", err.Error())
		return nil, false, false
	}
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return nil, false, false
	}
	return id, set, true
}

// sourceUseRefusal answers an edit that puts an inventory's credential to another use without the right
// to use credentials (#1320, D2).
const sourceUseRefusal = "Changing where this inventory's credential is used needs the right to use credentials. Remove the credential in the same request to change the source without it."

// credentialType is the resource type of the credential relationship.
const credentialType = "ansible-credentials" //nolint:gosec // G101: a resource type

// credentialLinkage reads the credential relationship of a create or update. Only an absent one leaves
// the credential as it is and only {"data": null} removes it. Anything else must name a credential in
// full, so a malformed write never detaches one or passes for no change; it returns what is wrong.
func credentialLinkage(rel jsonapi.NotNull[jsonapi.RelationshipUpdate]) (change ansible.CredentialChange, wrong *jsonapi.PointedDetail) {
	const at = "/data/relationships/credential"
	data := rel.Value.Data
	switch {
	case !rel.Present:
		return change, nil
	case !data.Present:
		return change, &jsonapi.PointedDetail{Pointer: at, Detail: `The credential relationship needs a data member: the credential to use, or null for none`}
	case data.Null:
		return ansible.CredentialChange{Set: true}, nil
	case data.Value.Type != credentialType:
		return change, &jsonapi.PointedDetail{Pointer: at + "/data/type", Detail: fmt.Sprintf("The credential's type must be %q", credentialType)}
	}
	id, err := uuid.Parse(data.Value.ID)
	if err != nil || id == uuid.Nil {
		return change, &jsonapi.PointedDetail{Pointer: at + "/data/id", Detail: "Invalid credential ID"}
	}
	return ansible.CredentialChange{Set: true, ID: &id}, nil
}

// credentialEdit reads the credential a create or update sends for an inventory of the project, and
// asks what the caller may do with credentials when the request names one or changes the source it is
// used with (editsSource). The service decides on the locked row. It writes the error and returns
// false when the request must stop.
func (h *InventoryHandler) credentialEdit(c *gin.Context, userID uuid.UUID, projectID *uuid.UUID, credential jsonapi.NotNull[jsonapi.RelationshipUpdate], editsSource bool) (edit ansible.InventoryEdit, ok bool) {
	change, wrong := credentialLinkage(credential)
	if wrong != nil {
		jsonapi.WritePointedErrors(c, http.StatusBadRequest, jsonapi.TitleBadRequest, *wrong)
		return edit, false
	}
	edit.Credential = change
	if change.ID == nil && !editsSource {
		return edit, true
	}
	edit.MayUseCredentials, ok = mayUseCredentials(c, h.rbacService, userID, projectID)
	return edit, ok
}

// approveRepository looks up the repository an inventory's credential is approved for and adds it to
// edit. before is the inventory as it was read, nil for one that is being created, and after is what the
// write makes of it. It asks the provider only when the write puts the credential to another use by
// someone who may do that; the service decides everything else. It writes the error and returns false
// when the repository cannot be looked up.
func (h *InventoryHandler) approveRepository(c *gin.Context, before, after *models.AnsibleInventory, edit *ansible.InventoryEdit) bool {
	if after.Type != models.InventoryTypeVCS || after.VCSConnectionID == nil || after.VCSRepository == "" ||
		!edit.MayUseCredentials || !ansible.ChangesCredentialUse(before, after) {
		return true
	}
	conn, ok := h.namedVCSConnection(c, after.OrganizationID, after.ProjectID, after.VCSConnectionID)
	if !ok {
		return false
	}
	name := after.VCSRepository
	if after.VCSRepositoryCurrent != nil {
		name = *after.VCSRepositoryCurrent
	}
	id, err := h.repositoryID(c.Request.Context(), conn, name)
	if errors.Is(err, vcs.ErrNoRepositoryLookup) && conn.Provider == models.VCSProviderGit {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity",
			"A Generic Git connection can't approve a repository for a credential. Use an identity binding or connect through the GitHub or Azure DevOps integration.")
		return false
	}
	if err != nil || (after.VCSRepositoryID != nil && *after.VCSRepositoryID != id) {
		logger.Warnf("Repository of inventory credential: %v", err)
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", fmt.Sprintf(
			"The repository %s could not be read from its VCS provider, so its use of the credential cannot be approved. Check the repository's name and what the VCS connection may read.", after.VCSRepository))
		return false
	}
	edit.CredentialRepository = &ansible.RepositoryIdentity{ConnectionID: *after.VCSConnectionID, Name: after.VCSRepository, ID: id}
	return true
}

func (h *InventoryHandler) repositoryID(ctx context.Context, conn *models.VCSConnection, repository string) (string, error) {
	if conn == nil || h.providers == nil {
		return "", errors.New("no VCS provider to ask")
	}
	provider, err := h.providers.GetProvider(conn)
	if err != nil {
		return "", fmt.Errorf("selecting the VCS provider: %w", err)
	}
	return vcs.RepositoryID(ctx, provider, conn, repository)
}

// writeCredentialRefusal answers a write the inventory's credential does not allow, and reports
// whether err was one.
func writeCredentialRefusal(c *gin.Context, err error) bool {
	var refused *ansible.InventoryCredentialError
	switch {
	case errors.Is(err, ansible.ErrCredentialNotHeld):
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", sourceUseRefusal)
	case errors.As(err, &refused):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", refused.Detail)
	default:
		return false
	}
	return true
}

// maxUpdateCacheTimeout is the longest cache timeout an inventory or a playbook takes, in seconds.
const maxUpdateCacheTimeout = math.MaxInt32

// updateOnLaunch checks the launch refresh a create or update sends for an inventory of type typ: only
// a VCS inventory can turn it on or have a timeout. Another type may send the values it always has. It
// writes the error and returns false when the request must stop.
func updateOnLaunch(c *gin.Context, typ models.InventoryType, enabled *bool, timeout *int64) (edit ansible.InventoryEdit, ok bool) {
	if timeout != nil && (*timeout < 0 || *timeout > maxUpdateCacheTimeout) {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", fmt.Sprintf("update-cache-timeout must be between 0 and %d seconds", maxUpdateCacheTimeout))
		return edit, false
	}
	if typ != models.InventoryTypeVCS && ((enabled != nil && *enabled) || (timeout != nil && *timeout > 0)) {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "update-on-launch and update-cache-timeout apply only to VCS inventories")
		return edit, false
	}
	edit.UpdateOnLaunch = enabled
	if timeout != nil {
		seconds := int(*timeout)
		edit.UpdateCacheTimeout = &seconds
	}
	return edit, true
}

// identityRefusal is the reason a refused identity binding is reported with, without the wrapping
// of the layers it passed through.
func identityRefusal(err error) string {
	msg := err.Error()
	if i := strings.Index(msg, ansible.ErrIdentityBindingRefused.Error()+": "); i >= 0 {
		return msg[i+len(ansible.ErrIdentityBindingRefused.Error())+2:]
	}
	return msg
}

// NewInventoryHandler creates a new inventory handler
func NewInventoryHandler(
	inventoryService *ansible.InventoryService,
	inventoryRepo *repository.AnsibleInventoryRepository,
	orgRepo *repository.OrganizationRepository,
	projectRepo *repository.ProjectRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
	workItems *ansible.WorkItemService,
	vcsRegistry *vcs.ProviderRegistry,
	vcsConnectionRepo *repository.VCSConnectionRepository,
) *InventoryHandler {
	h := &InventoryHandler{
		inventoryService:  inventoryService,
		inventoryRepo:     inventoryRepo,
		orgRepo:           orgRepo,
		projectRepo:       projectRepo,
		authService:       authService,
		rbacService:       rbacService,
		workItems:         workItems,
		vcsRegistry:       vcsRegistry,
		vcsConnectionRepo: vcsConnectionRepo,
	}
	if vcsRegistry != nil {
		h.providers = vcsRegistry
	}
	return h
}

// storedVCSConnection loads the connection a stored inventory names, within the inventory's
// organization (ansible.InventoryVCSConnectionForProject). It is nil when the inventory names none or
// names one outside its organization, which a row stored before the write path checked may.
func (h *InventoryHandler) storedVCSConnection(ctx context.Context, inventory *models.AnsibleInventory) *models.VCSConnection {
	if inventory.VCSConnectionID == nil || h.vcsConnectionRepo == nil {
		return nil
	}
	scope := h.vcsConnectionRepo.OrganizationScope().WithContext(ctx)
	conn, err := ansible.InventoryVCSConnectionForProject(scope, inventory.OrganizationID, *inventory.VCSConnectionID, inventory.ProjectID)
	if err != nil {
		if !errors.Is(err, ansible.ErrInvalidInput) {
			logger.Warnf("Inventory %s: loading its VCS connection failed: %v", inventory.ID, err)
		}
		return nil
	}
	return conn
}

// namedVCSConnection loads the connection a write names, within the inventory's organization. It
// is nil for a write that names none. One the inventory may not name gets the answer the write
// itself gives (ansible.ErrInvalidInput), and false.
func (h *InventoryHandler) namedVCSConnection(c *gin.Context, organizationID uuid.UUID, projectID, connectionID *uuid.UUID) (*models.VCSConnection, bool) {
	if connectionID == nil || h.vcsConnectionRepo == nil {
		return nil, true
	}
	scope := h.vcsConnectionRepo.OrganizationScope().WithContext(c.Request.Context())
	conn, err := ansible.InventoryVCSConnectionForProject(scope, organizationID, *connectionID, projectID)
	if errors.Is(err, ansible.ErrInvalidInput) {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
		return nil, false
	}
	if err != nil {
		logger.Warnf("Loading VCS connection %s: %v", *connectionID, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check the VCS connection")
		return nil, false
	}
	return conn, true
}

// maybeRegisterADOWebhook registers Azure DevOps service hook subscriptions for a specific repo
// in a background goroutine (vcs.RegisterRepoWebhooksInBackground). A registration it cannot make,
// such as one without STACKWEAVER_WEBHOOK_BASE_URL, is logged as a warning.
//
// It takes the connection, not its identifier: the registration is made with the connection's
// token, so the caller hands over a connection held to the inventory's organization
// (storedVCSConnection).
func (h *InventoryHandler) maybeRegisterADOWebhook(conn *models.VCSConnection, repoPath string) {
	vcs.RegisterRepoWebhooksInBackground(h.vcsRegistry, conn, repoPath, "inventory")
}

// CreateInventoryRequest represents the request to create an inventory
type CreateInventoryRequest struct {
	Data struct {
		Type       string `json:"type"`
		Attributes struct {
			Name            string                    `json:"name" binding:"required"`
			Description     string                    `json:"description"`
			Type            string                    `json:"inventory-type"`
			Source          string                    `json:"source"`
			Variables       models.InventoryVariables `json:"variables"`
			VCSRepositoryID *string                   `json:"vcs-repository-id,omitempty"`
			VCSRepository   string                    `json:"vcs-repository"`
			VCSBranch       string                    `json:"vcs-branch"`
			InventoryPath   string                    `json:"inventory-path"`
			// Constructed inventory fields
			SourceVars              string   `json:"source-vars"`
			ConstructedLimit        string   `json:"constructed-limit"`
			ConstructedCacheTimeout int      `json:"constructed-cache-timeout"`
			InputInventoryIDs       []string `json:"input-inventory-ids"`
			// IdentityBindingID is a VCS inventory's identity binding (#1113, D1).
			IdentityBindingID jsonapi.Nullable[string] `json:"identity-binding-id"`
			// UpdateOnLaunch and UpdateCacheTimeout (seconds) apply to a VCS inventory; an absent one
			// is false or 0.
			UpdateOnLaunch     *bool  `json:"update-on-launch" doc:"Whether a job launched on the inventory waits for a sync of its repository file. A launch does not wait while the inventory has no VCS connection, repository or path. Absent or null means false. Only a VCS inventory accepts true; another type answers 422."`
			UpdateCacheTimeout *int64 `json:"update-cache-timeout" doc:"How old, in seconds, a successful sync of the inventory's current source may be for a launch to reuse it: 0 to 2147483647, and 422 outside that range. 0 reuses no finished sync; a running one is still shared. Absent or null means 0. Only a VCS inventory accepts a value above 0; another type answers 422."`
			// RequireRefresh applies to every inventory type: an absent one is false.
			RequireRefresh *bool `json:"require-refresh" doc:"Whether a job on the inventory fails instead of running on the hosts it holds when a refresh before the job fails, is canceled, does not finish or cannot be requested. Absent or null means false. Every inventory type accepts it."`
		} `json:"attributes"`
		Relationships struct {
			VCSConnection struct {
				Data *struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"vcs-connection"`
			Project struct {
				Data *struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"project"`
			// Credential is the cloud credential a VCS inventory's file sync uses (#1320).
			Credential jsonapi.NotNull[jsonapi.RelationshipUpdate] `json:"credential" doc:"The cloud credential the inventory's file sync hands to the inventory plugin: one of type aws, azure, gcp or vmware that is the organization's or the inventory's project's. Absent, or with null data, means none. Only a VCS inventory without an identity binding of its own takes one; anything else answers 422. Naming one takes the right to use credentials, else 403."`
		} `json:"relationships"`
	} `json:"data"`
}

// UpdateInventoryRequest represents the request to update an inventory
type UpdateInventoryRequest struct {
	Data struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type"`
		Attributes struct {
			Name            *string                    `json:"name"`
			Description     *string                    `json:"description"`
			Source          *string                    `json:"source"`
			Variables       *models.InventoryVariables `json:"variables"`
			VCSRepositoryID jsonapi.NotNull[string]    `json:"vcs-repository-id,omitempty"`
			VCSRepository   *string                    `json:"vcs-repository"`
			VCSBranch       *string                    `json:"vcs-branch"`
			InventoryPath   *string                    `json:"inventory-path"`
			// Constructed inventory fields
			SourceVars              *string                   `json:"source-vars"`
			ConstructedLimit        *string                   `json:"constructed-limit"`
			ConstructedCacheTimeout *int                      `json:"constructed-cache-timeout"`
			InputInventoryIDs       jsonapi.NotNull[[]string] `json:"input-inventory-ids"`
			// IdentityBindingID is a VCS inventory's identity binding: null or empty inherits
			// (#1113, D1).
			IdentityBindingID jsonapi.Nullable[string] `json:"identity-binding-id"`
			// UpdateOnLaunch and UpdateCacheTimeout (seconds) apply to a VCS inventory; an absent one
			// is left as it is.
			UpdateOnLaunch     *bool  `json:"update-on-launch" doc:"Whether a job launched on the inventory waits for a sync of its repository file. A launch does not wait while the inventory has no VCS connection, repository or path. Absent or null leaves the stored value; false turns it off. Only a VCS inventory accepts true; another type answers 422."`
			UpdateCacheTimeout *int64 `json:"update-cache-timeout" doc:"How old, in seconds, a successful sync of the inventory's current source may be for a launch to reuse it: 0 to 2147483647, and 422 outside that range. 0 reuses no finished sync; a running one is still shared. Absent or null leaves the stored value. Only a VCS inventory accepts a value above 0; another type answers 422."`
			// RequireRefresh applies to every inventory type: an absent one is left
			// as it is.
			RequireRefresh *bool `json:"require-refresh" doc:"Whether a job on the inventory fails instead of running on the hosts it holds when a refresh before the job fails, is canceled, does not finish or cannot be requested. Absent or null leaves the stored value; false turns it off. Every inventory type accepts it."`
		} `json:"attributes"`
		Relationships struct {
			VCSConnection jsonapi.RelationshipUpdate `json:"vcs-connection"`
			Project       jsonapi.RelationshipUpdate `json:"project"`
			// Credential is the cloud credential a VCS inventory's file sync uses: null data removes it,
			// and an absent one is left as it is (#1320).
			Credential jsonapi.NotNull[jsonapi.RelationshipUpdate] `json:"credential" doc:"The cloud credential the inventory's file sync hands to the inventory plugin: one of type aws, azure, gcp or vmware that is the organization's or the inventory's project's. Leaving the relationship out keeps the stored one; null data removes it; any other linkage names the credential by type and id, else 400. Only a VCS inventory without an identity binding of its own takes one; anything else answers 422. Attaching or replacing one, or changing the connection, repository, branch or path of an inventory that keeps one, takes the right to use credentials, else 403; naming the stored one again with an unchanged source does not."`
		} `json:"relationships"`
	} `json:"data"`
}

// List lists the inventories of an organization that the caller may read
// GET /api/v2/organizations/:name/ansible/inventories
func (h *InventoryHandler) List(c *gin.Context) {
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// The list holds what the caller may read one by one (Get), so its total and its pages do too.
	projects, orgInventories, err := h.rbacService.InventoryReadScope(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}

	if !orgInventories && !projects.All && len(projects.ProjectIDs) == 0 {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, org.ID, "You do not have permission to list inventories in this organization", "Organization not found")
		return
	}

	page, perPage := jsonapi.PageParams(c, 20, 100)
	offset := jsonapi.Offset(page, perPage)

	inventories, total, err := h.inventoryService.ListInventories(c.Request.Context(), org.ID, projects, orgInventories, perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list inventories")
		return
	}

	resources := formatInventoriesResponse(inventories)
	if !h.addSyncedVariables(c, resources...) {
		return
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, resources, jsonapi.NewPaginationMeta(page, perPage, total))
}

// Create creates a new inventory
// POST /api/v2/organizations/:name/ansible/inventories
func (h *InventoryHandler) Create(c *gin.Context) {
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	// RBAC: check org-level write permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to create inventories in this organization")
		return
	}

	var req CreateInventoryRequest
	if !bindInventory(c, &req) {
		return
	}
	if req.Data.Type != "ansible-inventories" {
		jsonapi.WriteWrongType(c, "ansible-inventories", req.Data.Type)
		return
	}

	if utf8.RuneCountInString(req.Data.Attributes.Name) > 255 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "name", "name must be at most 255 characters")
		return
	}
	if refused := ansible.RefusedFields(ansible.CheckSourceLocationLengths(
		ansible.SentValue{Attribute: "vcs-repository", Value: &req.Data.Attributes.VCSRepository},
		ansible.SentValue{Attribute: "vcs-branch", Value: &req.Data.Attributes.VCSBranch},
		ansible.SentValue{Attribute: "inventory-path", Value: &req.Data.Attributes.InventoryPath})); len(refused) != 0 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", refused[0].Field, refused[0].Detail)
		return
	}

	// Parse inventory type
	invType := models.InventoryTypeStatic
	switch req.Data.Attributes.Type {
	case "static":
		invType = models.InventoryTypeStatic
	case "dynamic":
		invType = models.InventoryTypeDynamic
	case "vcs":
		invType = models.InventoryTypeVCS
	case "constructed":
		invType = models.InventoryTypeConstructed
	}

	// Constructed inventories need at least one valid input
	if invType == models.InventoryTypeConstructed {
		if utf8.RuneCountInString(req.Data.Attributes.ConstructedLimit) > 500 {
			jsonapi.WriteAttributeError(c, "Unprocessable Entity", "constructed-limit", "constructed-limit must be at most 500 characters")
			return
		}
		if len(req.Data.Attributes.InputInventoryIDs) == 0 {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Constructed inventories need at least one input inventory")
			return
		}
	}

	// Parse VCS connection ID if provided
	var vcsConnectionID *uuid.UUID
	if req.Data.Relationships.VCSConnection.Data != nil {
		vid, err := uuid.Parse(req.Data.Relationships.VCSConnection.Data.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid VCS connection ID")
			return
		}
		vcsConnectionID = &vid
	}

	// Checked before the project is resolved, so a refused create writes nothing (#1274, D3).
	if err := h.inventoryService.CheckVariablesStorable(c.Request.Context(), req.Data.Attributes.Variables); err != nil {
		if !writeVariablesNotStorable(c, err) {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		}
		return
	}

	// Parse project ID if provided, otherwise use default project
	var projectID *uuid.UUID
	if req.Data.Relationships.Project.Data != nil {
		pid, err := uuid.Parse(req.Data.Relationships.Project.Data.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID")
			return
		}
		// Verify project belongs to organization
		project, err := h.projectRepo.GetByID(pid)
		if err != nil || project.OrganizationID != org.ID {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Project not found or does not belong to organization")
			return
		}
		projectID = &pid
	} else {
		if org.DefaultProjectID == nil {
			jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Create a project before creating an inventory without a project relationship.")
			return
		}
		projectID = org.DefaultProjectID
	}

	identityID, identitySet, ok := h.identityBinding(c, invType, org.ID, req.Data.Attributes.IdentityBindingID)
	if !ok {
		return
	}

	// A constructed inventory's ordered inputs are validated before anything is written, and its
	// rules and inputs are inserted with the row in one transaction (#1166, D2 rule 1).
	launchRefresh, ok := updateOnLaunch(c, invType, req.Data.Attributes.UpdateOnLaunch, req.Data.Attributes.UpdateCacheTimeout)
	if !ok {
		return
	}
	launchRefresh.RequireRefresh = req.Data.Attributes.RequireRefresh
	credential, ok := h.credentialEdit(c, user.ID, projectID, req.Data.Relationships.Credential, false)
	if !ok {
		return
	}
	edits := []ansible.InventoryEdit{launchRefresh}
	if invType == models.InventoryTypeConstructed {
		inputs, _, ok := h.constructedInputs(c, user.ID, &models.AnsibleInventory{OrganizationID: org.ID, ProjectID: projectID}, req.Data.Attributes.InputInventoryIDs)
		if !ok {
			return
		}
		attrs := req.Data.Attributes
		edits = append(edits, ansible.InventoryEdit{
			SourceVars: &attrs.SourceVars, ConstructedLimit: &attrs.ConstructedLimit,
			ConstructedCacheTimeout: &attrs.ConstructedCacheTimeout, ConstructedInputs: &inputs,
		})
	}

	var repositoryEdit ansible.InventoryEdit
	// Without a branch a VCS inventory follows its repository's default branch, read once here and
	// stored by name (#1608).
	if invType == models.InventoryTypeVCS {
		conn, ok := h.namedVCSConnection(c, org.ID, projectID, vcsConnectionID)
		attrs := &req.Data.Attributes
		if !ok || !validateGitSource(c, conn, attrs.VCSRepository, attrs.VCSBranch) {
			return
		}
		repositoryEdit.VCSBinding, ok = vcsbinding.Resolve(c, h.providers, conn, attrs.VCSRepository, attrs.VCSRepositoryID)
		if !ok {
			return
		}
		if attrs.VCSBranch == "" && attrs.VCSRepository != "" {
			branch, _, ok := defaultBranchForWrite(c, h.providers, conn, attrs.VCSRepository, nil)
			if !ok {
				return
			}
			attrs.VCSBranch = branch
		}
	}
	after := &models.AnsibleInventory{
		OrganizationID: org.ID, ProjectID: projectID, Type: invType, VCSConnectionID: vcsConnectionID,
		VCSRepository: req.Data.Attributes.VCSRepository, CredentialID: credential.Credential.ID,
	}
	if repositoryEdit.VCSBinding != nil {
		after.VCSRepositoryID, after.VCSRepositoryCurrent = repositoryEdit.VCSBinding.ID, repositoryEdit.VCSBinding.CurrentName
	}
	if !h.approveRepository(c, nil, after, &credential) {
		return
	}
	edits = append(edits, credential, repositoryEdit)

	inventory, err := h.inventoryService.CreateInventory(
		c.Request.Context(),
		org.ID,
		projectID,
		req.Data.Attributes.Name,
		req.Data.Attributes.Description,
		invType,
		req.Data.Attributes.Source,
		req.Data.Attributes.Variables,
		vcsConnectionID,
		req.Data.Attributes.VCSRepository,
		req.Data.Attributes.VCSBranch,
		req.Data.Attributes.InventoryPath,
		// The binding is inserted with the inventory, in the transaction that locks and checks
		// it, before the first sync is requested (#1113, D1, D2).
		ansible.IdentityChange{Set: identitySet, ID: identityID},
		edits...,
	)
	if apierror.ProjectNotFound(c, err) || writeCredentialRefusal(c, err) || writeVariablesNotStorable(c, err) {
		return
	}
	if errors.Is(err, ansible.ErrIdentityBindingRefused) {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", identityRefusal(err))
		return
	}
	if errors.Is(err, ansible.ErrInvalidInput) {
		// A VCS connection the inventory may not name: one of another organization and one
		// that does not exist get this same answer.
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
		return
	}
	if repository.IsUniqueViolationOn(err, "idx_org_inventory") {
		jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "An inventory with this name already exists in this organization")
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	// Register ADO webhooks if this inventory is linked to an Azure DevOps repository
	h.maybeRegisterADOWebhook(h.storedVCSConnection(c.Request.Context(), inventory), inventory.VCSRepository)

	// Constructed inventories: the rules and ordered inputs were inserted with the row; request the
	// initial build.
	if inventory.Type == models.InventoryTypeConstructed {
		// The request marks the inventory syncing in the transaction that queues the build; a failed
		// request is recorded only while nothing newer wrote the status (#1166, D2 rules 1 and 2).
		if h.workItems != nil {
			observed := inventory.SyncStatusVersion
			if _, err := h.workItems.RequestInventorySync(c.Request.Context(), inventory, "manual"); err != nil {
				logger.Warnf("Failed to request the initial constructed inventory build: %v", err)
				if recErr := h.workItems.RecordFileSyncFailure(c.Request.Context(), inventory.ID, "Failed to request the build: "+err.Error(),
					ansible.FirstSyncFailure, ansible.ObservedVersion(observed)); recErr != nil {
					logger.Warnf("recording the failed first build of inventory %s: %v", inventory.ID, recErr)
				}
			} else {
				inventory.LastSyncStatus, inventory.LastSyncError = "syncing", ""
			}
		}
		h.writeInventory(c, http.StatusCreated, inventory)
		return
	}

	// Auto-trigger sync for VCS-backed inventories. The inventory is already created, so the
	// request answers 201 whatever happens to its first sync: a refusal or a database error is
	// recorded as the inventory's last sync, only when no file sync of it exists yet (#1113, D2).
	if inventory.VCSConnectionID != nil && inventory.VCSRepository != "" && inventory.InventoryPath != "" && h.workItems != nil {
		// The failure record is bound to the status and source this request read, so it never
		// overwrites a status written since, such as another refusal that queued nothing (#1166, D2
		// rule 2).
		observed, source := inventory.SyncStatusVersion, ansible.SourceOf(inventory)
		if _, err := h.workItems.RequestInventorySync(c.Request.Context(), inventory, "manual"); err != nil {
			reason, refused := ansible.FileSyncRefusal(err)
			if !refused {
				logger.Warnf("requesting the first sync of inventory %s: %v", inventory.ID, err)
				reason = ansible.FirstSyncRetryReason
			}
			if recErr := h.workItems.RecordFileSyncFailure(c.Request.Context(), inventory.ID, reason, ansible.FirstSyncFailure,
				ansible.ObservedVersion(observed), ansible.ForSource(source)); recErr != nil {
				logger.Warnf("recording the failed first sync of inventory %s: %v", inventory.ID, recErr)
			}
			if stored, getErr := h.inventoryRepo.GetByID(inventory.ID); getErr == nil {
				inventory.LastSyncStatus, inventory.LastSyncError = stored.LastSyncStatus, stored.LastSyncError
			}
		} else {
			inventory.LastSyncStatus, inventory.LastSyncError = "syncing", ""
		}
	}

	h.writeInventory(c, http.StatusCreated, inventory)
}

// Get retrieves an inventory by ID
// GET /api/v2/ansible/inventories/:id
func (h *InventoryHandler) Get(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory ID")
		return
	}

	inventory, err := h.inventoryService.GetInventory(c.Request.Context(), id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return
	}

	// RBAC: check resource-level read permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	var hasPermission bool
	if inventory.ProjectID != nil {
		hasPermission, err = h.rbacService.CheckAnsibleResourcePermission(
			c.Request.Context(),
			user.ID,
			rbac.ResourceTypeAnsibleInventory,
			inventory.ID.String(),
			rbac.PermissionAnsibleInventoryRead,
			inventory.ProjectID,
		)
	} else {
		hasPermission, err = h.rbacService.CheckOrgReadAnsible(c.Request.Context(), user.ID, inventory.OrganizationID)
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, inventory.OrganizationID, "You do not have permission to access this inventory", "Inventory not found")
		return
	}

	resp := formatInventoryResponse(inventory)
	if !h.addSyncedVariables(c, resp) {
		return
	}
	// Constructed inventories also list their ordered inputs
	if inventory.Type == models.InventoryTypeConstructed {
		inputs, err := h.inventoryRepo.ListConstructedInputs(inventory.ID)
		if err != nil {
			logger.Errorf("listing constructed inputs for inventory %s: %v", inventory.ID, err)
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not read the constructed inventory inputs")
			return
		}
		inputList := make([]ConstructedInputEntry, 0, len(inputs))
		for i := range inputs {
			inputList = append(inputList, ConstructedInputEntry{ID: inputs[i].ID.String(), Name: inputs[i].Name})
		}
		resp.Attributes.InputInventories = &inputList
	}
	jsonapi.WriteDocument(c, http.StatusOK, resp)
}

// mayEdit checks that the caller may edit the inventory where it is. It writes the response and
// returns false on a refusal.
func (h *InventoryHandler) mayEdit(c *gin.Context, userID uuid.UUID, inventory *models.AnsibleInventory) bool {
	var allowed bool
	var err error
	if inventory.ProjectID != nil {
		allowed, err = h.rbacService.CheckAnsibleResourcePermission(
			c.Request.Context(),
			userID,
			rbac.ResourceTypeAnsibleInventory,
			inventory.ID.String(),
			rbac.PermissionAnsibleInventoryWrite,
			inventory.ProjectID,
		)
	} else {
		allowed, err = h.rbacService.CheckOrgManageAnsible(c.Request.Context(), userID, inventory.OrganizationID)
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !allowed {
		apierror.RefuseInOrganization(c, h.rbacService, userID, inventory.OrganizationID, "You do not have permission to update this inventory", "Inventory not found")
		return false
	}
	return true
}

// keepsProject reports whether an update leaves the inventory in the project it has: it names none, or
// names that one. An inventory's project is chosen when it is created and cannot change. It writes the
// response and returns false otherwise.
func (h *InventoryHandler) keepsProject(c *gin.Context, inventory *models.AnsibleInventory, projectID string) bool {
	named, err := uuid.Parse(projectID)
	if err == nil && inventory.ProjectID != nil && named == *inventory.ProjectID {
		return true
	}
	jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "The project of an inventory cannot be changed. Create the inventory in the other project and delete this one.")
	return false
}

const inventoryTriggerSourcePermissionDetail = "Changing this inventory's repository, branch or path requires permission to launch jobs in every project with an active inventory trigger for it"

var errInventoryTriggerSourcePermission = errors.New("changing the inventory source needs launch permission for its inventory triggers")

// updateInventory writes every attribute the request changes, the binding included, in one
// transaction on the locked row; the binding only when the request sends it (#1113, D1).
func (h *InventoryHandler) updateInventory(ctx context.Context, id uuid.UUID, vcsConnectionID *uuid.UUID, req *UpdateInventoryRequest, identity ansible.IdentityChange, edits ...ansible.InventoryEdit) (*models.AnsibleInventory, error) {
	attrs := &req.Data.Attributes
	return h.inventoryService.UpdateInventory(ctx, id, attrs.Name, attrs.Description, attrs.Source, attrs.Variables,
		vcsConnectionID, attrs.VCSRepository, attrs.VCSBranch, attrs.InventoryPath, identity, edits...)
}

// Update updates an inventory
// PATCH /api/v2/ansible/inventories/:id
func (h *InventoryHandler) Update(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory ID")
		return
	}

	// RBAC: fetch inventory and check resource-level write permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	rbacInventory, err := h.inventoryRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return
	}
	if !h.mayEdit(c, user.ID, rbacInventory) {
		return
	}

	var req UpdateInventoryRequest
	if !bindInventory(c, &req) {
		return
	}
	if req.Data.Type != "ansible-inventories" {
		jsonapi.WriteWrongType(c, "ansible-inventories", req.Data.Type)
		return
	}
	if !jsonapi.ValidatePatchUUID(c, req.Data.ID, rbacInventory.ID) {
		return
	}
	if utf8.RuneCountInString(derefString(req.Data.Attributes.Name)) > 255 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "name", "name must be at most 255 characters")
		return
	}
	if utf8.RuneCountInString(derefString(req.Data.Attributes.ConstructedLimit)) > 500 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "constructed-limit", "constructed-limit must be at most 500 characters")
		return
	}
	if refused := ansible.RefusedFields(ansible.CheckSourceLocationLengths(
		ansible.SentValue{Attribute: "vcs-repository", Value: req.Data.Attributes.VCSRepository},
		ansible.SentValue{Attribute: "vcs-branch", Value: req.Data.Attributes.VCSBranch},
		ansible.SentValue{Attribute: "inventory-path", Value: req.Data.Attributes.InventoryPath})); len(refused) != 0 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", refused[0].Field, refused[0].Detail)
		return
	}
	identityID, identitySet, ok := h.identityBinding(c, rbacInventory.Type, rbacInventory.OrganizationID, req.Data.Attributes.IdentityBindingID)
	if !ok {
		return
	}

	launchRefresh, ok := updateOnLaunch(c, rbacInventory.Type, req.Data.Attributes.UpdateOnLaunch, req.Data.Attributes.UpdateCacheTimeout)
	if !ok {
		return
	}
	launchRefresh.RequireRefresh = req.Data.Attributes.RequireRefresh

	if req.Data.Attributes.VCSRepositoryID.Null {
		jsonapi.WriteNullRefused(c, "data.attributes.vcs-repository-id", "omit the ID to keep the repository binding")
		return
	}

	// Parse VCS connection ID if provided
	var vcsConnectionID *uuid.UUID
	connection := req.Data.Relationships.VCSConnection
	if connection.Clears() && rbacInventory.Type == models.InventoryTypeVCS {
		jsonapi.WriteNullRefused(c, "data.relationships.vcs-connection.data", "an inventory of type vcs reads its hosts through its connection")
		return
	}
	if connection.Names() {
		vid, err := uuid.Parse(connection.Data.Value.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid VCS connection ID")
			return
		}
		vcsConnectionID = &vid
	}

	project := req.Data.Relationships.Project.Data
	if project.Null && rbacInventory.ProjectID != nil {
		jsonapi.WriteNullRefused(c, "data.relationships.project.data", "the project of an inventory cannot be changed")
		return
	}
	if project.Present && !project.Null && !h.keepsProject(c, rbacInventory, project.Value.ID) {
		return
	}

	var inputs *[]uuid.UUID
	var inputsKept []uuid.UUID
	inputIDs := req.Data.Attributes.InputInventoryIDs
	if inputIDs.Null {
		jsonapi.WriteNullRefused(c, "data.attributes.input-inventory-ids", "only a constructed inventory has input inventories, and it needs at least one")
		return
	}
	if rbacInventory.Type == models.InventoryTypeConstructed && inputIDs.Present {
		ids, kept, ok := h.constructedInputs(c, user.ID, rbacInventory, inputIDs.Value)
		if !ok {
			return
		}
		inputs, inputsKept = &ids, kept
	}

	attrs := &req.Data.Attributes
	credential, ok := h.credentialEdit(c, user.ID, rbacInventory.ProjectID, req.Data.Relationships.Credential,
		vcsConnectionID != nil || attrs.VCSRepository != nil || attrs.VCSRepositoryID.Present || attrs.VCSBranch != nil || attrs.InventoryPath != nil)
	if !ok {
		return
	}
	after := *rbacInventory
	if credential.Credential.Set {
		after.CredentialID = credential.Credential.ID
	}
	if vcsConnectionID != nil {
		after.VCSConnectionID = vcsConnectionID
	}
	for _, field := range []struct{ to, from *string }{
		{&after.VCSRepository, attrs.VCSRepository}, {&after.VCSBranch, attrs.VCSBranch}, {&after.InventoryPath, attrs.InventoryPath},
	} {
		if field.from != nil {
			*field.to = *field.from
		}
	}
	var repositoryEdit ansible.InventoryEdit
	if vcsConnectionID != nil || attrs.VCSRepository != nil || attrs.VCSRepositoryID.Present || connection.Clears() {
		repositoryEdit.VCSBefore = rbacInventory
	}
	if after.Type == models.InventoryTypeVCS && !connection.Clears() {
		conn, ok := h.namedVCSConnection(c, after.OrganizationID, after.ProjectID, after.VCSConnectionID)
		if !ok {
			return
		}
		if attrs.VCSRepositoryID.Present || after.VCSRepository != rbacInventory.VCSRepository ||
			!reflect.DeepEqual(after.VCSConnectionID, rbacInventory.VCSConnectionID) {
			repositoryEdit.VCSBinding, ok = vcsbinding.Resolve(c, h.providers, conn, after.VCSRepository, attrs.VCSRepositoryID.Pointer())
			if !ok {
				return
			}
			after.VCSRepositoryID, after.VCSRepositoryCurrent = repositoryEdit.VCSBinding.ID, repositoryEdit.VCSBinding.CurrentName
		}
		// A repository changed without a branch, or a branch cleared, follows the default
		// branch of the repository the inventory will have (#1608).
		if after.VCSRepository != "" && leavesBranchToDefault(rbacInventory.VCSRepository, attrs.VCSRepository, attrs.VCSBranch) {
			repositoryEdit.VCSBefore = rbacInventory
			name := after.VCSRepository
			var tracked *defaultBranchBinding
			if repositoryEdit.VCSBinding != nil && after.VCSRepositoryCurrent != nil {
				name = *after.VCSRepositoryCurrent
			}
			if repositoryEdit.VCSBinding == nil && after.VCSRepositoryID != nil {
				tracked = &defaultBranchBinding{
					db: h.vcsConnectionRepo.DB(), resource: &models.AnsibleInventory{}, id: after.ID,
					binding: vcs.RepositoryBinding{ID: after.VCSRepositoryID, ConfiguredName: name, CurrentName: after.VCSRepositoryCurrent},
				}
			}
			branch, checkedName, ok := defaultBranchForWrite(c, h.providers, conn, name, tracked)
			if !ok {
				return
			}
			attrs.VCSBranch, after.VCSBranch = &branch, branch
			if tracked != nil {
				after.VCSRepositoryCurrent = &checkedName
			}
		}
		if !validateGitSource(c, conn, after.VCSRepository, after.VCSBranch) {
			return
		}
	}
	if !h.approveRepository(c, rbacInventory, &after, &credential) {
		return
	}

	ctx := c.Request.Context()
	inventory, err := h.updateInventory(ctx, id, vcsConnectionID, &req, ansible.IdentityChange{Set: identitySet, ID: identityID}, ansible.InventoryEdit{
		ClearVCSConnection:      connection.Clears(),
		SourceVars:              req.Data.Attributes.SourceVars,
		ConstructedLimit:        req.Data.Attributes.ConstructedLimit,
		ConstructedCacheTimeout: req.Data.Attributes.ConstructedCacheTimeout,
		ConstructedInputs:       inputs,
		ConstructedInputsKept:   inputsKept,
		AuthorizeTriggerSourceEdit: func(tx *gorm.DB, projectID uuid.UUID) error {
			may, err := h.rbacService.On(tx).CheckAnsibleResourcePermission(ctx, user.ID,
				rbac.ResourceTypeAnsibleJob, "", rbac.PermissionAnsibleJobExecute, &projectID)
			if err != nil {
				return fmt.Errorf("checking permission to launch jobs from inventory changes: %w", err)
			}
			if !may {
				return errInventoryTriggerSourcePermission
			}
			return nil
		},
	}, launchRefresh, credential, repositoryEdit)
	if errors.Is(err, ansible.ErrInventoryRefreshPending) {
		jsonapi.WriteCodedError(c, http.StatusConflict, "edit_conflict", "Conflict",
			"A job started by an inventory change still waits for this inventory to refresh. This request saved no changes. Change the source after the refresh finishes.")
		return
	}
	if writeCredentialRefusal(c, err) || writeVariablesNotStorable(c, err) || apierror.StateMutationConflict(c, err) {
		return
	}
	if errors.Is(err, errInventoryTriggerSourcePermission) {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", inventoryTriggerSourcePermissionDetail)
		return
	}
	if errors.Is(err, ansible.ErrIdentityBindingRefused) {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", identityRefusal(err))
		return
	}
	if errors.Is(err, ansible.ErrInvalidInput) {
		// As on create: the one answer for a VCS connection the inventory may not name.
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
		return
	}
	if repository.IsUniqueViolationOn(err, "idx_org_inventory") {
		jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "An inventory with this name already exists in this organization")
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	// Register ADO webhooks if this inventory is linked to an Azure DevOps repository
	h.maybeRegisterADOWebhook(h.storedVCSConnection(c.Request.Context(), inventory), inventory.VCSRepository)

	h.writeInventory(c, http.StatusOK, inventory)
}

// constructedInputs validates the ordered input list of a constructed inventory. On failure it writes
// the error response and returns false. Inputs must belong to the same organization and cannot
// themselves be constructed (no nesting in v1).
//
// An input is an inventory the user may read: the constructed inventory receives its hosts, groups and
// variables. Adding one hands those to everyone who may read the constructed inventory, for as long
// as it stays an input, also after the person who added it loses their own access. One the user may
// not read answers as one that does not exist, before anything else about it is said. A job on the
// constructed inventory runs on those hosts, so an input of another project also takes job execute there.
//
// An input the inventory already has is not checked again, so an edit can keep or reorder what someone
// else put there; it gives the user nothing the inventory did not hold already. Those are returned as
// kept, and the write refuses one that is no longer an input by then (ansible.InventoryEdit).
func (h *InventoryHandler) constructedInputs(c *gin.Context, userID uuid.UUID, inventory *models.AnsibleInventory, inputIDs []string) (ids, kept []uuid.UUID, ok bool) {
	if len(inputIDs) == 0 {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Constructed inventories need at least one input inventory")
		return nil, nil, false
	}
	has := map[uuid.UUID]bool{}
	if inventory.ID != uuid.Nil {
		stored, err := h.inventoryRepo.ListConstructedInputs(inventory.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to read the inventory's inputs")
			return nil, nil, false
		}
		for i := range stored {
			has[stored[i].ID] = true
		}
	}
	ids = make([]uuid.UUID, 0, len(inputIDs))
	for _, raw := range inputIDs {
		inputID, err := uuid.Parse(raw)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid input inventory ID "+raw)
			return nil, nil, false
		}
		input, err := h.inventoryRepo.GetByID(inputID)
		found := err == nil && input.OrganizationID == inventory.OrganizationID
		if found && has[inputID] {
			kept = append(kept, inputID)
		} else if found {
			project := uuid.Nil // of an inventory of the whole organization, which has none
			if inventory.ProjectID != nil {
				project = *inventory.ProjectID
			}
			use, err := mayUseInventories(c, h.rbacService, userID, project, rbac.PermissionAnsibleJobExecute, []models.AnsibleInventory{*input})
			if err != nil {
				jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
				return nil, nil, false
			}
			if use.read && !use.run {
				jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You don't have permission to run jobs in the project of input inventory "+raw)
				return nil, nil, false
			}
			found = use.read
		}
		if !found {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Input inventory "+raw+" not found in this organization")
			return nil, nil, false
		}
		if input.Type == models.InventoryTypeConstructed {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Constructed inventories cannot be inputs of other constructed inventories")
			return nil, nil, false
		}
		if input.ID == inventory.ID {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "An inventory cannot be its own input")
			return nil, nil, false
		}
		ids = append(ids, inputID)
	}
	return ids, kept, true
}

// Delete deletes an inventory
// DELETE /api/v2/ansible/inventories/:id
func (h *InventoryHandler) Delete(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory ID")
		return
	}

	// RBAC: fetch inventory and check resource-level write permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	inventoryForRBAC, err := h.inventoryRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return
	}
	// ?force=true cascades over every dependent resource (templates, jobs,
	// schedules, workflow nodes, sources). It deletes resources well beyond the
	// inventory itself, so it additionally requires org-level Ansible manage.
	force := c.Query("force") == "true"
	if err := mayDeleteInventory(c, h.rbacService, user.ID, inventoryForRBAC, force); err != nil {
		h.writeDeleteRefusal(c, user.ID, inventoryForRBAC.OrganizationID, err)
		return
	}
	// The caller may lose the permission while the delete waits, and the inventory may change its project.
	stillAllowed := func(tx *gorm.DB) error {
		current, err := repository.NewAnsibleInventoryRepository(tx).GetByID(id)
		if err != nil {
			return err
		}
		return mayDeleteInventory(c, h.rbacService.On(tx), user.ID, current, force)
	}

	ctx := c.Request.Context()
	var deleteErr error
	if err := h.deletes.DoInTime(ctx, id.String(), func() { deleteErr = h.deleteInTurn(ctx, id, force, stillAllowed) }); err != nil {
		apierror.QueueRefused(c, http.StatusServiceUnavailable, "earlier deletes of this inventory are still running")
		return
	}
	if err := deleteErr; err != nil {
		if ctx.Err() != nil { // the client has gone, and the delete ended with it
			c.Abort()
			return
		}
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
			return
		}
		if _, refused := errors.AsType[*deleteRefusal](err); refused {
			h.writeDeleteRefusal(c, user.ID, inventoryForRBAC.OrganizationID, err)
			return
		}
		if inUse, ok := errors.AsType[*ansible.InventoryIsInputError](err); ok {
			detail, err := h.isInputDetail(c, user.ID, inUse.ConstructedBy)
			if err != nil {
				jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
				return
			}
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", detail)
			return
		}

		// Check if it's a dependency error (contains "cannot delete" or "referenced")
		errStr := err.Error()
		if strings.Contains(errStr, "cannot delete") || strings.Contains(errStr, "referenced") {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", err.Error())
			return
		}

		// A template or job that appeared after the dependency count is refused by its foreign key.
		if detail, ok := deleteConflictDetail(err, inventoryConflicts); ok {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", detail)
			return
		}

		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	c.Status(http.StatusNoContent)
}

// deleteRefusal is what a caller who may not delete an inventory is told.
type deleteRefusal struct{ detail string }

func (e *deleteRefusal) Error() string { return e.detail }

// mayDeleteInventory returns a deleteRefusal unless the user may delete the inventory, with force also
// everything that references it.
func mayDeleteInventory(c *gin.Context, rbacService *rbac.Service, userID uuid.UUID, inventory *models.AnsibleInventory, force bool) error {
	allowed, err := inventoryPermission(c, rbacService, userID, inventory, true)
	if err != nil {
		return err
	}
	if !allowed {
		return &deleteRefusal{"You do not have permission to delete this inventory"}
	}
	if !force {
		return nil
	}
	if allowed, err = rbacService.CheckOrgManageAnsible(c.Request.Context(), userID, inventory.OrganizationID); err != nil {
		return err
	}
	if !allowed {
		return &deleteRefusal{"Force delete requires organization-level Ansible management permission"}
	}
	return nil
}

// writeDeleteRefusal answers a request that mayDeleteInventory ended with err.
func (h *InventoryHandler) writeDeleteRefusal(c *gin.Context, userID, orgID uuid.UUID, err error) {
	if refusal, ok := errors.AsType[*deleteRefusal](err); ok {
		apierror.RefuseInOrganization(c, h.rbacService, userID, orgID, refusal.detail, "Inventory not found")
		return
	}
	jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
}

// deleteInTurn deletes the inventory, with everything that references it when force is set, unless a
// delete it waited for has: it then returns gorm.ErrRecordNotFound.
func (h *InventoryHandler) deleteInTurn(ctx context.Context, id uuid.UUID, force bool, check repository.DeleteCheck) error {
	if _, err := h.inventoryRepo.WithContext(ctx).TypeOf(id); err != nil {
		return fmt.Errorf("reading the inventory: %w", err)
	}
	if force {
		return h.inventoryService.ForceDeleteInventory(ctx, id, check)
	}
	return h.inventoryService.DeleteInventory(ctx, id, check)
}

// isInputDetail is the refusal to delete an inventory that constructedBy use: it names those the caller
// may read, and says when there are others.
func (h *InventoryHandler) isInputDetail(c *gin.Context, userID uuid.UUID, constructedBy []models.AnsibleInventory) (string, error) {
	var users []string
	hidden := false
	for i := range constructedBy {
		readable, err := inventoryPermission(c, h.rbacService, userID, &constructedBy[i], false)
		if err != nil {
			return "", err
		}
		if readable {
			users = append(users, constructedBy[i].Name)
		} else {
			hidden = true
		}
	}
	switch {
	case hidden && len(users) == 0:
		return "cannot delete inventory: it is an input of constructed inventories that you may not read. Someone who may edit them has to remove it from them first", nil
	case hidden:
		return "cannot delete inventory: it is an input of constructed inventory " + strings.Join(users, ", ") + ", and of others that you may not read. Remove it from those inventories first", nil
	default:
		return "cannot delete inventory: it is an input of constructed inventory " + strings.Join(users, ", ") + ". Remove it from those inventories first", nil
	}
}

// GetInventoryINI returns the inventory in INI format
// GET /api/v2/ansible/inventories/:id/ini
func (h *InventoryHandler) GetInventoryINI(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory ID")
		return
	}

	// RBAC: fetch inventory and check resource-level read permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	inventory, err := h.inventoryRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return
	}
	var hasPermission bool
	if inventory.ProjectID != nil {
		hasPermission, err = h.rbacService.CheckAnsibleResourcePermission(
			c.Request.Context(),
			user.ID,
			rbac.ResourceTypeAnsibleInventory,
			inventory.ID.String(),
			rbac.PermissionAnsibleInventoryRead,
			inventory.ProjectID,
		)
	} else {
		hasPermission, err = h.rbacService.CheckOrgReadAnsible(c.Request.Context(), user.ID, inventory.OrganizationID)
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, inventory.OrganizationID, "You do not have permission to access this inventory", "Inventory not found")
		return
	}

	content, err := h.inventoryService.GenerateInventoryINI(c.Request.Context(), id)
	if err != nil {
		if errors.Is(err, ansible.ErrInvalidInput) {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", err.Error())
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	c.Header("Content-Type", "text/plain")
	c.String(http.StatusOK, content)
}

// GetInventoryJSON returns the inventory in JSON format
// GET /api/v2/ansible/inventories/:id/json
func (h *InventoryHandler) GetInventoryJSON(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory ID")
		return
	}

	// RBAC: fetch inventory and check resource-level read permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	inventory, err := h.inventoryRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return
	}
	var hasPermission bool
	if inventory.ProjectID != nil {
		hasPermission, err = h.rbacService.CheckAnsibleResourcePermission(
			c.Request.Context(),
			user.ID,
			rbac.ResourceTypeAnsibleInventory,
			inventory.ID.String(),
			rbac.PermissionAnsibleInventoryRead,
			inventory.ProjectID,
		)
	} else {
		hasPermission, err = h.rbacService.CheckOrgReadAnsible(c.Request.Context(), user.ID, inventory.OrganizationID)
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, inventory.OrganizationID, "You do not have permission to access this inventory", "Inventory not found")
		return
	}

	content, err := h.inventoryService.GenerateInventoryJSON(c.Request.Context(), id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	c.Header("Content-Type", "application/json")
	c.String(http.StatusOK, content)
}

// SyncInventory syncs a VCS inventory from repository
// POST /api/v2/ansible/inventories/:id/actions/sync
func (h *InventoryHandler) SyncInventory(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory ID")
		return
	}

	inventory, err := h.inventoryRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return
	}

	// RBAC: check resource-level write permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	var hasPermission bool
	if inventory.ProjectID != nil {
		hasPermission, err = h.rbacService.CheckAnsibleResourcePermission(
			c.Request.Context(),
			user.ID,
			rbac.ResourceTypeAnsibleInventory,
			inventory.ID.String(),
			rbac.PermissionAnsibleInventoryWrite,
			inventory.ProjectID,
		)
	} else {
		hasPermission, err = h.rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, inventory.OrganizationID)
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, inventory.OrganizationID, "You do not have permission to sync this inventory", "Inventory not found")
		return
	}

	// Constructed inventories rebuild from their inputs; VCS inventories need
	// their VCS configuration.
	if inventory.Type != models.InventoryTypeConstructed &&
		(inventory.VCSConnectionID == nil || inventory.VCSRepository == "" || inventory.InventoryPath == "") {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Inventory has no VCS connection configured")
		return
	}

	if inventory.Type == models.InventoryTypeConstructed {
		// The request marks the inventory syncing in the transaction that queues the rebuild; a failed
		// request is recorded only while nothing newer wrote the status (#1166, D2 rules 1 and 2).
		if h.workItems != nil {
			observed := inventory.SyncStatusVersion
			if _, err := h.workItems.RequestInventorySync(c.Request.Context(), inventory, "manual"); err != nil {
				if answeredDeletedParent(c, err) {
					return
				}
				if recErr := h.workItems.RecordFileSyncFailure(c.Request.Context(), inventory.ID, "Failed to request the sync: "+err.Error(),
					ansible.WebhookSyncFailure, ansible.ObservedVersion(observed)); recErr != nil {
					logger.Warnf("recording the failed rebuild request of inventory %s: %v", inventory.ID, recErr)
				}
				jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to request the sync")
				return
			}
			inventory.LastSyncStatus, inventory.LastSyncError = "syncing", ""
		}
		h.writeInventory(c, http.StatusAccepted, inventory)
		return
	}

	// A file sync request is checked before anything is written: it marks the inventory syncing in
	// the transaction that queues the work item, so a refusal or a failure leaves the status as it
	// was, and nothing this request writes later can overwrite a fast completion (#1113, D2).
	if h.workItems != nil {
		if _, err := h.workItems.RequestInventorySync(c.Request.Context(), inventory, "manual"); err != nil {
			if reason, refused := ansible.FileSyncRefusal(err); refused {
				jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", reason)
				return
			}
			if answeredDeletedParent(c, err) {
				return
			}
			logger.Warnf("requesting a sync of inventory %s: %v", inventory.ID, err)
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to request the sync")
			return
		}
		inventory.LastSyncStatus, inventory.LastSyncError = "syncing", ""
	}

	h.writeInventory(c, http.StatusAccepted, inventory)
}

// writeInventory answers with the inventory and what its syncs set on all.
func (h *InventoryHandler) writeInventory(c *gin.Context, status int, inventory *models.AnsibleInventory) {
	resource := formatInventoryResponse(inventory)
	if h.addSyncedVariables(c, resource) {
		jsonapi.WriteDocument(c, status, resource)
	}
}

// addSyncedVariables sets what the syncs set on all of each inventory. It writes the response and
// returns false on a failure.
func (h *InventoryHandler) addSyncedVariables(c *gin.Context, resources ...*jsonapi.Resource[InventoryAttributes]) bool {
	ids := make([]uuid.UUID, len(resources))
	for i, resource := range resources {
		ids[i] = uuid.MustParse(resource.ID)
	}
	synced, err := h.inventoryService.SyncedInventoryVariables(c.Request.Context(), ids...)
	if err != nil {
		logger.Errorf("Reading what the syncs set on inventories: %v", err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to read the synced variables")
		return false
	}
	for i, resource := range resources {
		resource.Attributes.SyncedVariables = synced[ids[i]]
		resource.Attributes.SyncedVariablesDisplay = displayVariables(synced[ids[i]])
	}
	return true
}

// formatInventoryResponse formats an inventory for JSON:API response. The caller adds the synced
// variables (addSyncedVariables).
func formatInventoryResponse(inv *models.AnsibleInventory) *jsonapi.Resource[InventoryAttributes] {
	attributes := InventoryAttributes{
		Name:                    inv.Name,
		Description:             inv.Description,
		InventoryType:           inv.Type,
		Source:                  inv.Source,
		Variables:               shownVariables(inv.Variables),
		VariablesDisplay:        displayVariables(inv.Variables),
		LastSyncAt:              jsonapi.FormatTimePtr(inv.LastSyncAt),
		LastSyncStatus:          inv.LastSyncStatus,
		LastSyncError:           inv.LastSyncError,
		LastSyncHostsDiscovered: inv.LastSyncHostsDiscovered,
		LastSyncLog:             inv.LastSyncLog,
		SyncSchedulable:         ansible.InventorySyncReady(inv) == nil,
		SourceVars:              inv.SourceVars,
		ConstructedLimit:        inv.ConstructedLimit,
		ConstructedCacheTimeout: inv.ConstructedCacheTimeout,
		CreatedAt:               jsonapi.FormatTime(inv.CreatedAt),
		UpdatedAt:               jsonapi.FormatTime(inv.UpdatedAt),
	}

	// Add VCS fields if present
	if inv.VCSConnectionID != nil {
		attributes.VCSConnectionID = inv.VCSConnectionID.String()
	}
	attributes.Attributes = vcsbinding.Describe(inv.VCSRepository, inv.VCSConnectionID, inv.VCSRepositoryID, inv.VCSRepositoryCurrent, inv.VCSRepositoryStatus)
	if inv.VCSConnectionID == nil {
		if inv.VCSDetachedProvider != nil {
			attributes.VCSProvider = string(*inv.VCSDetachedProvider)
		}
		if inv.VCSDetachedAccountName != nil {
			attributes.VCSAccountName = *inv.VCSDetachedAccountName
		}
	}
	attributes.VCSRepository = inv.VCSRepository
	attributes.VCSBranch = inv.VCSBranch
	attributes.InventoryPath = inv.InventoryPath
	attributes.IdentityBindingID = levelrefs.UUIDString(inv.IdentityBindingID)
	attributes.UpdateOnLaunch, attributes.UpdateCacheTimeout = inv.UpdateOnLaunch, inv.UpdateCacheTimeout
	attributes.RequireRefresh = inv.RequireRefresh

	relationships := InventoryRelationships{
		Organization: jsonapi.ToOne(inv.OrganizationID.String(), "organizations"),
	}
	if inv.ProjectID != nil {
		relationships.Project = jsonapi.ToOne(inv.ProjectID.String(), "projects")
	}

	// Add VCS connection relationship if present
	if inv.VCSConnectionID != nil {
		r := jsonapi.ToOne(inv.VCSConnectionID.String(), "vcs-connections")
		relationships.VCSConnection = &r
	}

	if inv.CredentialID != nil {
		relationships.Credential = jsonapi.ToOne(inv.CredentialID.String(), credentialType)
	}
	if inv.Credential != nil {
		attributes.CredentialName = inv.Credential.Name
	}

	return &jsonapi.Resource[InventoryAttributes]{
		ID:            inv.ID.String(),
		Type:          "ansible-inventories",
		Attributes:    attributes,
		Relationships: relationships,
	}
}

// formatInventoriesResponse formats multiple inventories for JSON:API response
func formatInventoriesResponse(inventories []models.AnsibleInventory) []*jsonapi.Resource[InventoryAttributes] {
	result := make([]*jsonapi.Resource[InventoryAttributes], len(inventories))
	for i, inv := range inventories {
		result[i] = formatInventoryResponse(&inv)
	}
	return result
}
