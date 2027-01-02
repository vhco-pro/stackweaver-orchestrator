// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/levelrefs"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/vcsbinding"
	"github.com/michielvha/stackweaver/backend/internal/services/activity"
	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/autoapply"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/preparation"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/services/vcs/gitremote"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
)

type WorkspaceHandlerV2 struct {
	workspaceRepo        *repository.WorkspaceRepository
	projectRepo          *repository.ProjectRepository
	orgRepo              *repository.OrganizationRepository
	vcsConnectionRepo    *repository.VCSConnectionRepository
	teamRepo             *repository.TeamRepository
	poolRepo             *repository.AgentPoolRepository
	runRepo              *repository.RunRepository
	authService          *auth.Service
	activityService      *activity.Service
	isolationAuthority   RunnerIsolationAuthority
	stateRecoveryService *state.Service
	rbacService          *rbac.Service
	vcsRegistry          *vcs.ProviderRegistry
	db                   *gorm.DB
	// recorder writes the workspace's create, update and delete events; nil records nothing.
	recorder coreaudit.Recorder
	// tools replaces the built-in preparation definitions when set.
	tools *preparation.Table
	// nameChecked, set only by tests, runs after a request found its workspace name free.
	nameChecked        func()
	projectMoveKeyring *crypto.Keyring
	projectMoveStep    func(int) error // Tests can pause or interrupt the move after a numbered step.
}

func NewWorkspaceHandlerV2(
	workspaceRepo *repository.WorkspaceRepository,
	projectRepo *repository.ProjectRepository,
	orgRepo *repository.OrganizationRepository,
	vcsConnectionRepo *repository.VCSConnectionRepository,
	teamRepo *repository.TeamRepository,
	poolRepo *repository.AgentPoolRepository,
	runRepo *repository.RunRepository,
	authService *auth.Service,
	activityService *activity.Service,
	rbacService *rbac.Service,
	vcsRegistry *vcs.ProviderRegistry,
	db *gorm.DB,
) *WorkspaceHandlerV2 {
	h := &WorkspaceHandlerV2{
		workspaceRepo:     workspaceRepo,
		projectRepo:       projectRepo,
		orgRepo:           orgRepo,
		vcsConnectionRepo: vcsConnectionRepo,
		teamRepo:          teamRepo,
		poolRepo:          poolRepo,
		runRepo:           runRepo,
		authService:       authService,
		activityService:   activityService,
		rbacService:       rbacService,
		vcsRegistry:       vcsRegistry,
		db:                db,
	}
	if db != nil {
		h.recorder = audit.New(db)
	}
	return h
}

// errPoolRefused carries a workspace pool refusal out of the write transaction; detail is the
// answer the caller sends with 422 "Invalid Agent Pool".
type errPoolRefused struct{ detail string }

func (e *errPoolRefused) Error() string { return e.detail }

// checkPoolLocked checks, in tx, that a workspace of projectID may use poolID. The pool must belong to
// the project's organization and be a customer pool: a pool of another organization, the hosted pool
// and a missing pool all answer "Agent pool not found", so the answer does not confirm that the
// identifier is real. The pool row stays locked FOR SHARE until tx commits, so the write it
// authorizes is ordered before or after a concurrent revocation (#1261, D2).
func checkPoolLocked(tx *gorm.DB, poolID uuid.UUID, workspaceID string, projectID uuid.UUID, create bool) error {
	const notFound = "Agent pool not found"
	var orgIDs []uuid.UUID
	if err := tx.Model(&models.Project{}).Where("id = ?", projectID).Pluck("organization_id", &orgIDs).Error; err != nil {
		return fmt.Errorf("reading the workspace's organization: %w", err)
	}
	if len(orgIDs) == 0 {
		if create {
			return gorm.ErrRecordNotFound
		}
		return &errPoolRefused{detail: notFound}
	}
	pool, err := repository.NewAgentPoolRepository(tx).PolicyFor(orgIDs[0], poolID, true)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return &errPoolRefused{detail: notFound}
	}
	if err != nil {
		return fmt.Errorf("reading agent pool %s: %w", poolID, err)
	}
	if allowed, reason := CheckPoolAccess(pool, workspaceID, &projectID); !allowed {
		return &errPoolRefused{detail: reason}
	}
	return nil
}

// applyPoolAssignment applies a workspace update's execution mode and agent pool by one rule on both
// update routes (#1261, D2): a mode of remote clears the pool; clearing the pool of an agent workspace
// switches it to remote. It reports whether the request sent either field, so the assignment columns
// are written, and the pool that becomes active and must be checked, a stored one included.
//
// A request that sends a pool ID while the resulting mode is not agent is refused with a non-empty
// detail and changes nothing, so a pool that was never checked cannot be stored on a remote
// workspace and activated later (#1261, R-4 F-02).
func applyPoolAssignment(workspace *models.Workspace, mode string, poolID *string, changes map[string]any) (write bool, check *uuid.UUID, detail string) {
	if poolID != nil && *poolID != "" {
		resulting := workspace.ExecutionMode
		if mode != "" {
			resulting = mode
		}
		if resulting != "agent" {
			return false, nil, "agent-pool-id needs execution-mode agent"
		}
	}
	if mode != "" {
		write = true
		if workspace.ExecutionMode != mode {
			changes["execution_mode"] = mode
		}
		workspace.ExecutionMode = mode
		if mode == "remote" && workspace.AgentPoolID != nil {
			changes["agent_pool_id"] = nil
			workspace.AgentPoolID = nil
		}
	}
	if poolID != nil {
		write = true
		if *poolID == "" {
			if workspace.AgentPoolID != nil {
				changes["agent_pool_id"] = nil
			}
			workspace.AgentPoolID = nil
			if workspace.ExecutionMode == "agent" {
				changes["execution_mode"] = "remote"
				workspace.ExecutionMode = "remote"
			}
		} else {
			// A malformed ID names no pool, so the locked check answers it as a pool that does not
			// exist instead of the update dropping it (R-6 F-02).
			id, err := uuid.Parse(*poolID)
			if err != nil {
				id = uuid.Nil
			}
			if workspace.AgentPoolID == nil || *workspace.AgentPoolID != id {
				changes["agent_pool_id"] = id.String()
			}
			workspace.AgentPoolID = &id
		}
	}
	if write && workspace.ExecutionMode == "agent" && workspace.AgentPoolID != nil {
		check = workspace.AgentPoolID
	}
	return write, check, ""
}

// ProviderLockModeInput keeps a supplied non-string value distinct from omission
// so validation can return a 422 at the attribute instead of a binding error.
type ProviderLockModeInput struct {
	jsonapi.NotNull[string]
}

func (m *ProviderLockModeInput) UnmarshalJSON(raw []byte) error {
	if err := m.NotNull.UnmarshalJSON(raw); err != nil {
		m.Value = ""
	}
	return nil
}

// ApplyProviderLockMode leaves an omitted setting alone. Only an organization may
// choose update, and inherit clears the stored value at every level.
func ApplyProviderLockMode(c *gin.Context, target *string, mode ProviderLockModeInput, organization bool) bool {
	if !mode.Present {
		return true
	}
	switch mode.Value {
	case "inherit":
		*target = ""
		return true
	case settings.ProviderLockReadonly:
		*target = mode.Value
		return true
	case settings.ProviderLockUpdate:
		if organization {
			*target = mode.Value
			return true
		}
	}
	detail := "provider-lock-mode must be inherit or readonly"
	if organization {
		detail = "provider-lock-mode must be inherit, update or readonly"
	}
	jsonapi.WriteAttributeError(c, "Invalid Attribute", "provider-lock-mode", detail)
	return false
}

const (
	defaultPlanExpiryHours = 336
	maxPlanExpiryHours     = 8760
)

type autoApplyPolicyInput struct {
	jsonapi.NotNull[string]
}

func (p *autoApplyPolicyInput) UnmarshalJSON(raw []byte) error {
	if err := p.NotNull.UnmarshalJSON(raw); err != nil {
		p.Value = ""
	}
	return nil
}

type planExpiryHoursInput struct {
	jsonapi.NotNull[int]
}

func (h *planExpiryHoursInput) UnmarshalJSON(raw []byte) error {
	if err := h.NotNull.UnmarshalJSON(raw); err != nil {
		h.Value = -1
	}
	return nil
}

type workspaceAutoApplySettings struct {
	AutoApplyPolicy autoApplyPolicyInput `json:"auto-apply-policy,omitempty" doc:"Use all-changes, creates-and-updates or creates-only. Defaults to all-changes on create."`
	PlanExpiryHours planExpiryHoursInput `json:"plan-expiry-hours,omitempty" doc:"Confirmation window from 0 to 8760 hours. Zero disables expiry. Defaults to 336 on create."`
}

func (s workspaceAutoApplySettings) apply(c *gin.Context, workspace *models.Workspace, changes map[string]any) bool {
	if s.AutoApplyPolicy.Present {
		switch s.AutoApplyPolicy.Value {
		case autoapply.AllChanges, autoapply.CreatesAndUpdates, autoapply.CreatesOnly:
		default:
			jsonapi.WriteAttributeError(c, "Invalid Attribute", "auto-apply-policy", "auto-apply-policy must be all-changes, creates-and-updates or creates-only")
			return false
		}
		if changes != nil && workspace.AutoApplyPolicy != s.AutoApplyPolicy.Value {
			changes["auto_apply_policy"] = s.AutoApplyPolicy.Value
		}
		workspace.AutoApplyPolicy = s.AutoApplyPolicy.Value
	}
	if s.PlanExpiryHours.Present {
		hours := s.PlanExpiryHours.Value
		if s.PlanExpiryHours.Null || hours < 0 || hours > maxPlanExpiryHours {
			jsonapi.WriteAttributeError(c, "Invalid Attribute", "plan-expiry-hours", "plan-expiry-hours must be an integer from 0 to 8760")
			return false
		}
		if changes != nil && workspace.PlanExpiryHours != hours {
			changes["plan_expiry_hours"] = hours
		}
		workspace.PlanExpiryHours = hours
	}
	return true
}

// saveWorkspace writes a workspace in one transaction on the request context, after checking the pool
// that becomes active under the pool lock. loaded is the workspace as the request read it, of which
// only what the edit changed is written, or nil to create it. writeAssignment false leaves
// agent_pool_id and execution_mode as stored. vcsUpdate, when set, changes the repository settings in the
// same transaction, which then records the update with changes in the audit log. tags, when not nil,
// replaces the workspace's tag bindings in that transaction too, so a failure stores nothing. It answers
// a refusal or failure itself and reports whether it saved.
func (h *WorkspaceHandlerV2) saveWorkspace(c *gin.Context, loaded, workspace *models.Workspace, writeAssignment, decidesVCS bool, check *uuid.UUID, vcsUpdate *repository.WorkspaceVCSUpdate, changes map[string]any, tags []models.TagBinding) bool {
	if apierror.TagBindingsRefused(c, tags, "/data/relationships/tag-bindings") {
		return false
	}
	create := loaded == nil
	replaceTags := func(tx *gorm.DB) error {
		if tags == nil {
			return nil
		}
		if err := repository.NewTagBindingRepository(tx).ReplaceForWorkspace(workspace.ID, tags); err != nil {
			return fmt.Errorf("replacing the workspace's tag bindings: %w", err)
		}
		return nil
	}
	err := h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		repo := repository.NewWorkspaceRepository(tx)
		if !create {
			if err := repo.LockMutation(workspace.ID); err != nil {
				return err
			}
			var current models.Workspace
			if err := tx.Select("project_id").Take(&current, "id = ?", workspace.ID).Error; err != nil {
				return err
			}
			if current.ProjectID != workspace.ProjectID {
				return repository.ErrWorkspaceProjectChanged
			}
		}
		if check != nil {
			if err := checkPoolLocked(tx, *check, workspace.ID, workspace.ProjectID, create); err != nil {
				return err
			}
		}
		if create {
			if err := repository.CheckWorkspaceVCSLink(tx, workspace, true); err != nil {
				return err
			}
			if err := repo.Create(workspace); err != nil {
				return err
			}
			return replaceTags(tx)
		}
		if vcsUpdate == nil {
			if err := repo.Update(loaded, workspace, writeAssignment, decidesVCS); err != nil {
				return err
			}
			return replaceTags(tx)
		}
		vcsChanges, err := repo.UpdateWithVCSLink(c.Request.Context(), loaded, workspace, writeAssignment, decidesVCS, *vcsUpdate)
		if err != nil {
			return err
		}
		maps.Copy(changes, vcsChanges)
		if err := replaceTags(tx); err != nil {
			return err
		}
		current, err := repo.GetByID(workspace.ID)
		if err != nil {
			return fmt.Errorf("reading the updated workspace: %w", err)
		}
		*workspace = *current
		if len(changes) == 0 || h.recorder == nil {
			return nil
		}
		wsID := workspace.ID
		ev := audit.ResourceEvent("update", "workspace", wsID, workspace.Name, changes, audit.Scope{
			OrganizationID: workspace.OrganizationID, ProjectID: &workspace.ProjectID, WorkspaceID: &wsID,
		}, audit.RequestMeta(c))
		return h.recorder.WithTx(tx).Record(c.Request.Context(), ev)
	})
	var refused *errPoolRefused
	var gitSource *repository.WorkspaceGitSourceError
	switch {
	case err == nil:
		return true
	case apierror.StateMutationConflict(c, err):
		return false
	case errors.Is(err, repository.ErrVCSConnectionUnavailable):
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "VCS connection not found")
	case apierror.ProjectNotFound(c, err):
		return false
	case create && errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
	case errors.As(err, &refused):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Agent Pool", refused.detail)
	case errors.Is(err, repository.ErrWorkspaceProjectChanged):
		writeWorkspaceProjectChanged(c)
	case errors.Is(err, gorm.ErrRecordNotFound) && !create:
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
	case errors.As(err, &gitSource):
		writeInvalidGitSource(c, gitSource)
	case errors.Is(err, repository.ErrWorkspaceVCSRepositoryRequired):
		jsonapi.WriteAttributeError(c, "Invalid repository settings", "vcs-repository",
			"A VCS connection requires a repository. To disconnect, send vcs-repo or vcs-connection-id as null.")
	case repository.IsUniqueViolation(err): // another request took the name after workspaceNameFree
		writeWorkspaceNameTaken(c)
	case create:
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to create workspace")
	default:
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update workspace")
	}
	return false
}

// workspaceNameFree answers 409 and returns false when another workspace of the organization has the
// name (#1461). Callers authorize the request first, so the answer tells a caller who may not make it
// nothing. Two requests may both pass; the unique index then refuses the second.
func (h *WorkspaceHandlerV2) workspaceNameFree(c *gin.Context, orgID uuid.UUID, name, except string) bool {
	taken, err := h.workspaceRepo.NameTaken(orgID, name, except)
	switch {
	case err != nil:
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check the workspace name")
	case taken:
		writeWorkspaceNameTaken(c)
	default:
		if h.nameChecked != nil {
			h.nameChecked()
		}
		return true
	}
	return false
}

func writeWorkspaceNameTaken(c *gin.Context) {
	jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Workspace with this name already exists")
}

// CheckPoolAccess evaluates pool scoping rules against a workspace, by models.AgentPool.AllowsWorkspace,
// the rule the first job token of a run shares (#1276, D1). Org-scoped pools allow all workspaces
// except those in ExcludedWorkspaces. Non-org-scoped pools require the workspace to be in
// AllowedWorkspaces or its project in AllowedProjects.
func CheckPoolAccess(pool *models.AgentPool, workspaceID string, projectID *uuid.UUID) (bool, string) {
	allowed, excluded := pool.AllowsWorkspace(workspaceID, projectID)
	switch {
	case allowed:
		return true, ""
	case excluded:
		return false, "Workspace is excluded from this agent pool"
	default:
		return false, "Workspace is not allowed to use this agent pool"
	}
}

// A workspace names its VCS connection by identifier, and a run of the workspace clones with that
// connection's token: when the run is created here, when a push or a pull request starts one, and
// when a self-hosted runner is handed its clone URL. So the connection must belong to the
// workspace's own organization, which is that of its project. The three helpers below are the
// write half of that rule; the point-of-use half is the same lookup
// (repository.OrganizationScope.VCSConnectionForProject) wherever a stored identifier is resolved.
//
// A connection of another organization is answered exactly like one that does not exist, so the
// answer does not confirm that the identifier is real. Terraform Enterprise documents no status
// or body for a workspace that names an OAuth token or an installation it may not use, so the
// answer is this API's own: the 400 "VCS connection not found" an unknown identifier always got.

// applyLevelRefs sets the run image and identity binding a workspace selects (#933, D0, D6, D8),
// writing the 422 and returning false on an invalid one. An absent attribute leaves the selection,
// an empty one clears it.
func (h *WorkspaceHandlerV2) applyLevelRefs(c *gin.Context, workspace *models.Workspace, orgID uuid.UUID, runImage, binding *string) bool {
	refs := levelrefs.New(h.db)
	img, set, err := refs.RunImage(orgID, models.RunImageKindTofu, runImage)
	if err == nil && set {
		workspace.RunImageID = img
	}
	if err == nil {
		var b *uuid.UUID
		if b, set, err = refs.IdentityBinding(orgID, binding); err == nil && set {
			workspace.IdentityBindingID = b
		}
	}
	if err != nil {
		if errors.Is(err, levelrefs.ErrInvalid) {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", err.Error())
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return false
	}
	return true
}

// workspaceTarget is what a workspace's identity binding is checked against: its own binding, pool
// and execution mode, captured before a save so only a save that changes one of them is checked.
type workspaceTarget struct {
	binding, pool *uuid.UUID
	mode          string
	overwritten   bool
}

func targetOf(ws *models.Workspace) workspaceTarget {
	return workspaceTarget{binding: ws.IdentityBindingID, pool: ws.AgentPoolID, mode: ws.ExecutionMode, overwritten: ws.ExecutionSettingsOverwritten()}
}

func sameUUID(a, b *uuid.UUID) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

// executionOverwrite decides the workspace's setting-overwrites flag from one create or update
// request. A setting-overwrites object with either key decides it: either key true overwrites, and
// both false (or one false and the other absent) inherits. go-tfe sends the two keys together, apart
// from tfe_workspace's update of agent_pool_id alone. Without such an object an explicit
// execution-mode or agent-pool-id overwrites, as TFE treats an explicit value. decided is false when
// the request says nothing about execution, so an update leaves the flag as it was.
//
// One stored flag answers both TFE keys, so a lone false key (no known client sends one) makes the
// whole execution setting inherit.
func executionOverwrite(o *WorkspaceSettingOverwritesRequest, mode string, poolID *string) (value, decided bool) {
	if o != nil && (o.ExecutionMode != nil || o.AgentPool != nil) {
		return (o.ExecutionMode != nil && *o.ExecutionMode) || (o.AgentPool != nil && *o.AgentPool), true
	}
	if mode != "" || poolID != nil {
		return true, true
	}
	return false, false
}

// recordExecutionChanges makes the activity entry's execution mode and agent pool match what is
// stored, which an inherit write resets after the requested values were recorded.
func recordExecutionChanges(changes map[string]interface{}, before workspaceTarget, workspace *models.Workspace) {
	delete(changes, "execution_mode")
	delete(changes, "agent_pool_id")
	if before.mode != workspace.ExecutionMode {
		changes["execution_mode"] = workspace.ExecutionMode
	}
	if !sameUUID(before.pool, workspace.AgentPoolID) {
		if workspace.AgentPoolID == nil {
			changes["agent_pool_id"] = nil
		} else {
			changes["agent_pool_id"] = workspace.AgentPoolID.String()
		}
	}
}

// settleExecutionOverwrite applies a request's decided setting-overwrites after its mode and pool. An
// inherit resets the stored mode and pool, so a decided request writes the assignment columns, and
// the pool to check under the pool lock is the one left active, a stored one included (#1261, D2).
func settleExecutionOverwrite(workspace *models.Workspace, overwritten bool) (write bool, check *uuid.UUID) {
	applyExecutionOverwrite(workspace, overwritten)
	if workspace.ExecutionMode == "agent" && workspace.AgentPoolID != nil {
		check = workspace.AgentPoolID
	}
	return true, check
}

// applyExecutionOverwrite stores the flag. A workspace that does not overwrite drops its own mode
// and pool, as a project that stops overwriting does, so the stored row and the response agree with
// what its runs resolve.
func applyExecutionOverwrite(workspace *models.Workspace, overwritten bool) {
	workspace.ExecutionOverwritten = &overwritten
	if !overwritten {
		workspace.ExecutionMode = "remote"
		workspace.AgentPoolID = nil
	}
}

// checkIdentityBindingOffered refuses a save that leaves the workspace an identity binding its
// pool does not offer (#933, D8, AC44), with the 422 a run of it would get: a binding of another
// pool, or a move to a pool that does not offer the binding, set here or inherited. A save that
// changes none of the binding, the pool and the execution mode (before) is not checked, so an
// unrelated edit is never refused. It writes the response and returns false on a refusal.
func (h *WorkspaceHandlerV2) checkIdentityBindingOffered(c *gin.Context, workspace *models.Workspace, before *workspaceTarget) bool {
	after := targetOf(workspace)
	if before != nil && sameUUID(before.binding, after.binding) && sameUUID(before.pool, after.pool) && before.mode == after.mode && before.overwritten == after.overwritten {
		return true
	}
	resolved := *workspace
	if resolved.Project.ID == uuid.Nil {
		if err := h.db.Preload("Organization").First(&resolved.Project, "id = ?", workspace.ProjectID).Error; err != nil {
			if before == nil && errors.Is(err, gorm.ErrRecordNotFound) {
				jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
			} else {
				jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			}
			return false
		}
	}
	binding := settings.EffectiveWorkspaceIdentity(&resolved).Value
	pool := settings.EffectiveExecution(&resolved).Value.PoolID
	if err := levelrefs.New(h.db).Offered(resolved.Project.OrganizationID, binding, pool); err != nil {
		if errors.Is(err, repository.ErrBindingNotOffered) {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", err.Error())
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return false
	}
	return true
}

// vcsRepoConnectionID resolves the connection a TFE `vcs-repo` block names to an identifier:
// through `github-app-installation-id`, through `oauth-token-id` (a connection identifier here),
// or, when the block names neither, the organization's connection when it has exactly one
// (#938). It answers the request itself and reports false when the block cannot be resolved:
//
//   - an installation not connected in this organization is 400 "VCS connection not found",
//     the same answer for an installation only another organization connected as for one nobody
//     did, so the answer reveals nothing about other organizations (owner decision Q7);
//   - neither field, with several connections in the organization, is 422 naming both fields,
//     since any choice could be the wrong account.
//
// A nil identifier with true leaves the workspace's connection as it is: an `oauth-token-id`
// that is not an identifier, or an organization with no connection at all.
//
// The installation is looked up within the organization. Several organizations may be connected
// through one GitHub App installation, each with a connection row of its own, and an unscoped
// lookup would hand back whichever row came first.
func (h *WorkspaceHandlerV2) vcsRepoConnectionID(c *gin.Context, repo *VCSRepoRequest, organizationID, projectID uuid.UUID) (*uuid.UUID, bool) {
	switch {
	case repo.GHAInstallationID != "":
		conn, err := h.vcsConnectionRepo.GetByInstallationIDAndOrganization(repo.GHAInstallationID, organizationID)
		switch {
		case err == nil:
			return &conn.ID, true
		case errors.Is(err, gorm.ErrRecordNotFound):
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "VCS connection not found")
		default:
			apierror.Internal(c, "Failed to check the VCS connection", err)
		}
		return nil, false
	case repo.OAuthTokenID != "":
		if parsedID, err := uuid.Parse(repo.OAuthTokenID); err == nil {
			return &parsedID, true
		}
		return nil, true
	default:
		conns, err := h.vcsConnectionRepo.OrganizationScope().WithContext(c.Request.Context()).VCSConnectionsForProject(projectID)
		if err != nil {
			apierror.Internal(c, "Listing the VCS connections", err)
			return nil, false
		}
		switch len(conns) {
		case 0:
			return nil, true
		case 1:
			return &conns[0].ID, true
		}
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity",
			"The organization has several VCS connections: name one with vcs-repo.github-app-installation-id or vcs-repo.oauth-token-id")
		return nil, false
	}
}

// vcsConnectionAccepted loads the VCS connection a workspace of the project is about to name, and
// answers the request when the workspace may not name it. It reports whether the handler may go
// on to store the identifier.
func (h *WorkspaceHandlerV2) vcsConnectionAccepted(c *gin.Context, projectID, connectionID uuid.UUID) (*models.VCSConnection, bool) {
	scope := h.vcsConnectionRepo.OrganizationScope().WithContext(c.Request.Context())
	conn, err := scope.VCSConnectionForProject(connectionID, projectID)
	switch {
	case err == nil:
		return conn, true
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "VCS connection not found")
	default:
		apierror.Internal(c, "Failed to check the VCS connection", err)
	}
	return nil, false
}

// linksFirstRepository reports whether the update gives a workspace without a repository its first one,
// which then queues runs on pushes unless the request says otherwise.
func linksFirstRepository(workspace *models.Workspace, update *repository.WorkspaceVCSUpdate) bool {
	return update != nil && !update.Disconnect && workspace.VCSRepository == "" && update.Repository != nil && *update.Repository != ""
}

// workspaceVCSUpdate resolves the flat and nested attributes to one repository update.
func (h *WorkspaceHandlerV2) workspaceVCSUpdate(c *gin.Context, workspace *models.Workspace, orgID uuid.UUID, attrs WorkspaceVCSUpdateAttributes) (*repository.WorkspaceVCSUpdate, bool) {
	invalid := func(field, detail string) (*repository.WorkspaceVCSUpdate, bool) {
		jsonapi.WriteAttributeError(c, "Invalid repository settings", field, detail)
		return nil, false
	}
	if attrs.VCSRepositoryID.Null {
		jsonapi.WriteNullRefused(c, "data.attributes.vcs-repository-id", "omit the ID to keep the repository binding")
		return nil, false
	}
	nested := attrs.VCSRepo.Present && !attrs.VCSRepo.Null
	flatConnection := attrs.VCSConnectionID.Present && !attrs.VCSConnectionID.Null
	if attrs.VCSRepo.Null || attrs.VCSConnectionID.Null {
		if nested || flatConnection || attrs.VCSRepository != nil || attrs.VCSBranch != nil || attrs.VCSProvider != nil || attrs.VCSRepositoryID.Present {
			return invalid("vcs-repo", "A disconnect cannot also name repository settings")
		}
		return &repository.WorkspaceVCSUpdate{Disconnect: true}, true
	}

	update := repository.WorkspaceVCSUpdate{
		ConnectionID: attrs.VCSConnectionID.Pointer(), Repository: attrs.VCSRepository,
		Branch: attrs.VCSBranch, Provider: attrs.VCSProvider,
	}
	if nested {
		repo := &attrs.VCSRepo.Value
		if repo.Identifier == "" {
			return invalid("vcs-repo/identifier", "vcs-repo.identifier is required")
		}
		if update.Repository != nil && *update.Repository != repo.Identifier {
			return invalid("vcs-repository", "vcs-repository and vcs-repo.identifier must agree")
		}
		if update.Branch != nil && repo.Branch != nil && *update.Branch != *repo.Branch {
			return invalid("vcs-branch", "vcs-branch and vcs-repo.branch must agree")
		}
		if tagsRegexRefused(c, repo) {
			return nil, false
		}
		update.Repository = &repo.Identifier
		update.DefaultBranchOnRepositoryChange = true
		if repo.Branch != nil {
			update.Branch = repo.Branch
		}
		update.IngressSubmodules = repo.IngressSubmodules
		update.TagsRegex = repo.TagsRegex
		if repo.OAuthTokenID != "" || repo.GHAInstallationID != "" || (!flatConnection && workspace.VCSConnectionID == nil) {
			id, ok := h.vcsRepoConnectionID(c, repo, orgID, workspace.ProjectID)
			if !ok {
				return nil, false
			}
			if flatConnection && (id == nil || *id != *update.ConnectionID) {
				return invalid("vcs-connection-id", "vcs-connection-id and the connection in vcs-repo must agree")
			}
			update.ConnectionID = id
		}
	}
	var conn *models.VCSConnection
	connectionChanged := update.ConnectionID != nil && (workspace.VCSConnectionID == nil || *workspace.VCSConnectionID != *update.ConnectionID)
	if update.ConnectionID != nil {
		var ok bool
		conn, ok = h.vcsConnectionAccepted(c, workspace.ProjectID, *update.ConnectionID)
		if !ok {
			return nil, false
		}
	}
	name := workspace.VCSRepository
	if update.Repository != nil {
		name = *update.Repository
	}
	if attrs.VCSRepositoryID.Present || name != workspace.VCSRepository || connectionChanged {
		if conn == nil && workspace.VCSConnectionID != nil {
			var ok bool
			conn, ok = h.vcsConnectionAccepted(c, workspace.ProjectID, *workspace.VCSConnectionID)
			if !ok {
				return nil, false
			}
		}
		binding, ok := vcsbinding.Resolve(c, h.repositoryProviders(), conn, name, attrs.VCSRepositoryID.Pointer())
		if !ok {
			return nil, false
		}
		update.RepositoryIdentitySet = true
		update.RepositoryID, update.RepositoryCurrent = binding.ID, binding.CurrentName
	}
	if update == (repository.WorkspaceVCSUpdate{}) {
		return nil, true
	}
	return &update, true
}

func (h *WorkspaceHandlerV2) repositoryProviders() vcsbinding.ProviderSource {
	if h.vcsRegistry == nil {
		return nil
	}
	return h.vcsRegistry
}

func writeInvalidGitSource(c *gin.Context, err error) {
	jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Git Source", err.Error())
}

// validateWorkspaceGitSource checks the source of a new workspace. An update is checked where it is
// written, against the settings it leaves.
func validateWorkspaceGitSource(c *gin.Context, conn *models.VCSConnection, repository, branch string) bool {
	if conn != nil && conn.Provider == models.VCSProviderGit {
		if err := gitremote.CheckTrackedBranch(repository, branch); err != nil {
			writeInvalidGitSource(c, err)
			return false
		}
	}
	return true
}

// storedVCSConnection loads the connection a stored workspace names, within the workspace's
// organization. It is nil when the workspace names none or names one outside its organization,
// which a row stored before the write path checked may.
func storedVCSConnection(repo *repository.VCSConnectionRepository, workspace *models.Workspace) *models.VCSConnection {
	if repo == nil || workspace.VCSConnectionID == nil {
		return nil
	}
	conn, err := repo.OrganizationScope().VCSConnectionForProject(*workspace.VCSConnectionID, workspace.ProjectID)
	if err != nil {
		return nil
	}
	return conn
}

// maybeRegisterADOWebhook fires a background goroutine to register per-repository Service Hook
// subscriptions in Azure DevOps when a workspace is linked to an ADO repo.
// It is a no-op when the connection is not ADO or vcsRegistry is not configured; a registration
// it cannot make, such as one without STACKWEAVER_WEBHOOK_BASE_URL, is logged as a warning
// (vcs.RegisterRepoWebhooksInBackground).
//
// It takes the connection, not its identifier: the registration is made with the connection's
// token, so the caller hands over a connection held to the workspace's organization
// (storedVCSConnection).
func (h *WorkspaceHandlerV2) maybeRegisterADOWebhook(conn *models.VCSConnection, repoPath string) {
	vcs.RegisterRepoWebhooksInBackground(h.vcsRegistry, conn, repoPath, "workspace")
}

// CreateWorkspaceRequestV2 uses JSON:API format (TFE-compatible)
type CreateWorkspaceRequestV2 struct {
	Data struct {
		Type       string `json:"type"`
		Attributes struct {
			Name                string          `json:"name"`
			Description         string          `json:"description"`
			ProjectID           *uuid.UUID      `json:"project-id,omitempty"`
			VCSConnectionID     *uuid.UUID      `json:"vcs-connection-id,omitempty"`
			VCSRepositoryID     *string         `json:"vcs-repository-id,omitempty"`
			VCSRepository       string          `json:"vcs-repository,omitempty"`
			VCSBranch           string          `json:"vcs-branch,omitempty"`
			VCSRepo             *VCSRepoRequest `json:"vcs-repo,omitempty"`
			WorkingDirectory    string          `json:"working-directory,omitempty"`
			TerraformVersion    string          `json:"terraform-version,omitempty"`
			AutoQueueRuns       *bool           `json:"auto-queue-runs,omitempty"`
			AutoApply           *bool           `json:"auto-apply,omitempty"`
			AutoApplyRunTrigger *bool           `json:"auto-apply-run-trigger,omitempty"`
			UnsupportedAutoDestroyOptions
			workspaceAutoApplySettings
			AllowDestroyPlan           *bool                              `json:"allow-destroy-plan,omitempty"`
			ExecutionMode              string                             `json:"execution-mode,omitempty"`
			AgentPoolID                *string                            `json:"agent-pool-id,omitempty"`
			SettingOverwrites          *WorkspaceSettingOverwritesRequest `json:"setting-overwrites,omitempty"`
			QueueAllRuns               *bool                              `json:"queue-all-runs,omitempty"`
			SpeculativeEnabled         *bool                              `json:"speculative-enabled,omitempty"`
			FileTriggersEnabled        *bool                              `json:"file-triggers-enabled,omitempty"`
			TriggerPrefixes            *[]string                          `json:"trigger-prefixes,omitempty"`
			TriggerPatterns            *[]string                          `json:"trigger-patterns,omitempty"`
			GlobalRemoteState          *bool                              `json:"global-remote-state,omitempty"`
			StructuredRunOutputEnabled *bool                              `json:"structured-run-output-enabled,omitempty"`
			AssessmentsEnabled         *bool                              `json:"assessments-enabled,omitempty"`
			SourceName                 string                             `json:"source-name,omitempty"`
			SourceURL                  string                             `json:"source-url,omitempty"`
			TagNames                   []string                           `json:"tag-names,omitempty"`
			ProviderLockMode           ProviderLockModeInput              `json:"provider-lock-mode,omitempty" doc:"Use inherit or readonly."`
			RunTimeout                 *int                               `json:"run-timeout,omitempty"`
			RunImageID                 *string                            `json:"run-image-id,omitempty"`
			IdentityBindingID          *string                            `json:"identity-binding-id,omitempty"`
			ForceDelete                *bool                              `json:"force-delete,omitempty"`
		} `json:"attributes"`
		Relationships struct {
			Project *struct {
				Data struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"project,omitempty"`
			Tags        *WorkspaceTagsRequest `json:"tags,omitempty"`
			TagBindings *wsTagBindingsRel     `json:"tag-bindings,omitempty"`
		} `json:"relationships"`
	} `json:"data"`
}

// wsTagBindingsRel captures the workspace `tag-bindings` relationship. The tfe provider serialises the
// workspace `tags` map here with the key/value INLINE in each relationship-data member's attributes
// (not in the top-level `included` array).
type wsTagBindingsRel struct {
	Data []struct {
		Attributes struct {
			Key   string `json:"key"`
			Value string `json:"value"`
		} `json:"attributes"`
	} `json:"data"`
}

func (t *wsTagBindingsRel) bindings() []models.TagBinding {
	if t == nil || t.Data == nil {
		return nil
	}
	out := make([]models.TagBinding, 0, len(t.Data))
	for _, d := range t.Data {
		out = append(out, models.TagBinding{Key: d.Attributes.Key, Value: d.Attributes.Value})
	}
	return out
}

func (h *WorkspaceHandlerV2) validateTofuVersionSetting(c *gin.Context, input string) (string, bool) {
	if input == "" {
		return "", true
	}

	value, err := settings.ValidateTofuVersionSetting(c.Request.Context(), input, func(ctx context.Context) ([]models.TofuVersion, error) {
		var rows []models.TofuVersion
		err := h.db.WithContext(ctx).Select("version", "enabled", "beta", "deprecated").Where("enabled").Find(&rows).Error
		return rows, err
	})
	var invalid *settings.InvalidTofuVersionSetting
	switch {
	case err == nil:
		return value, true
	case errors.As(err, &invalid):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid terraform version", invalid.Error())
	default:
		logger.Errorf("Validating workspace OpenTofu version: %v", err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Cannot read the OpenTofu version catalogue")
	}
	return "", false
}

// wsEffectiveTagBindingsRequested reports whether the request asked to include effective tag bindings.
// go-tfe sends the include value with underscores (`effective_tag_bindings`); accept the hyphenated
// form too for robustness.
func wsEffectiveTagBindingsRequested(c *gin.Context) bool {
	inc := c.Query("include")
	return strings.Contains(inc, "effective_tag_bindings") || strings.Contains(inc, "effective-tag-bindings")
}

func wsTagBindingLinkage(bindings []models.TagBinding, resourceType string) *jsonapi.ManyRelationship {
	data := make([]jsonapi.ResourceID, 0, len(bindings))
	for i := range bindings {
		data = append(data, jsonapi.ResourceID{Type: resourceType, ID: tagBindingID(&bindings[i])})
	}
	return &jsonapi.ManyRelationship{Data: data}
}

// workspaceOutputsType is the resource type of the outputs a workspace read sideloads.
const workspaceOutputsType = "workspace-outputs"

// workspaceReadDocument is the answer to a workspace read: workspaceResponseWithTags, plus the
// outputs of the current state version when include names outputs, which is how the tfe provider's
// tfe_outputs reads them. A sensitive value is null there and its ID reads the value through
// GET /state-version-outputs/:id. A caller who may not read outputs is refused, because leaving them
// out would look like a workspace without any. One who may read the outputs and not the workspace
// gets the workspace's name and organization with them, and none of its settings. Projection
// errors that need to leave the transaction are returned, with the version when outputs were requested.
func (h *WorkspaceHandlerV2) workspaceReadDocument(c *gin.Context, workspace *models.Workspace, retryProjection bool) (jsonapi.Document, *models.StateVersion, error) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return jsonapi.Document{}, nil, nil
	}
	if !slices.Contains(strings.Split(c.Query("include"), ","), "outputs") {
		ctx := c.Request.Context()
		readable, err := h.workspaceReadAllowed(c, user.ID, workspace)
		var plan bool
		if err == nil && !readable {
			plan, err = h.rbacService.CheckRunPermission(ctx, user.ID, workspace.ID, workspace.ProjectID, "plan")
		}
		if err != nil || !readable && !plan {
			apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "You do not have permission to read this workspace", "Workspace not found")
			return jsonapi.Document{}, nil, nil
		}
		if !readable {
			data := h.workspaceResponse(c, workspace, workspace.CreatedAt)
			data.Attributes.TagNames = []string{}
			if !h.addReadableCurrentRun(c, user.ID, workspace, data.Relationships) {
				return jsonapi.Document{}, nil, nil
			}
			return jsonapi.Document{Data: data}, nil, nil
		}
		doc, ok, err := h.readWorkspaceResource(c, workspace, wsEffectiveTagBindingsRequested(c), assessmentIncludeRequested(c), retryProjection)
		if !ok || err != nil {
			return doc, nil, err
		}
		hold, err := h.runRepo.EndedApplyHold(ctx, workspace.ID)
		if err != nil {
			return jsonapi.Document{}, nil, err
		}
		if data, isWorkspace := doc.Data.(*WorkspaceResource); isWorkspace && hold != nil {
			data.Attributes.EndingApply = &WorkspaceEndingApply{RunID: hold.RunID, LauncherSilentSince: jsonapi.FormatTimePtr(hold.SilentSince), BlockedUntil: jsonapi.FormatTimePtr(hold.Until), RecoveryRequired: hold.RecoveryRequired}
		}
		return doc, nil, nil
	}
	allowed, err := h.rbacService.CheckStateVersionPermission(c.Request.Context(), user.ID, workspace.ID, workspace.ProjectID, "read-outputs")
	if err != nil {
		apierror.Internal(c, "Failed to check permissions", err)
		return jsonapi.Document{}, nil, nil
	}
	if !allowed {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Insufficient permissions to view outputs", "Workspace not found")
		return jsonapi.Document{}, nil, nil
	}
	var rows []models.StateVersionOutput
	version, err := currentWorkspaceStateVersion(h.db.WithContext(c.Request.Context()), workspace.ID)
	if err == nil && version != nil {
		if err := ensureProcessed(c, h.stateRecoveryService, version, h.db); err != nil {
			return jsonapi.Document{}, version, err
		}
		rows, err = repository.NewStateVersionOutputRepository(h.db).ListByStateVersion(version.ID)
		if err != nil {
			if retryableWorkspaceRead(err) {
				return jsonapi.Document{}, nil, err
			}
			apierror.Internal(c, "Reading workspace outputs", err)
			return jsonapi.Document{}, nil, nil
		}
	}
	if err != nil {
		if retryableWorkspaceRead(err) {
			return jsonapi.Document{}, nil, err
		}
		apierror.Internal(c, "Reading current state version", err)
		return jsonapi.Document{}, nil, nil
	}

	readable, err := h.rbacService.CheckWorkspacePermission(c.Request.Context(), user.ID, workspace.ID, rbac.PermissionWorkspaceRead, workspace.ProjectID)
	if err != nil {
		apierror.Internal(c, "Failed to check permissions", err)
		return jsonapi.Document{}, nil, nil
	}
	identity := &jsonapi.Resource[WorkspaceIdentityAttributes]{
		ID: workspace.ID, Type: "workspaces", Attributes: WorkspaceIdentityAttributes{Name: workspace.Name},
	}
	doc := jsonapi.Document{Data: identity}
	if readable {
		if ok, err := h.processWorkspaceState(c, workspace, version, true, retryProjection); !ok {
			return jsonapi.Document{}, nil, err
		}
		doc = h.workspaceResponseWithTags(c, workspace, workspaceLatestChangeAt(workspace, version))
	}
	included, _ := doc.Included.([]any)
	linkage := make([]jsonapi.ResourceID, 0, len(rows))
	// Masked, so the encryption key a sensitive value needs is not passed.
	for _, output := range buildMaterializedOutputs(rows, true, nil) {
		linkage = append(linkage, jsonapi.ResourceID{Type: workspaceOutputsType, ID: output.ID})
		included = append(included, jsonapi.Resource[WorkspaceOutputAttributes]{
			Type: workspaceOutputsType,
			ID:   output.ID,
			Attributes: WorkspaceOutputAttributes{
				Name: output.Attributes.Name, Sensitive: output.Attributes.Sensitive,
				OutputType: output.Attributes.Type, Value: output.Attributes.Value,
			},
		})
	}
	if len(included) > 0 {
		doc.Included = included
	}
	outputs := &jsonapi.ManyRelationship{Data: linkage}
	if resource, ok := doc.Data.(*WorkspaceResource); ok {
		resource.Relationships.Outputs = outputs
	} else {
		organization := jsonapi.ToOne(workspace.Project.Organization.Name, "organizations")
		relationships := &WorkspaceRelationships{Organization: &organization, Outputs: outputs}
		if !h.addReadableCurrentRun(c, user.ID, workspace, relationships) {
			return jsonapi.Document{}, nil, nil
		}
		identity.Relationships = relationships
	}
	return doc, nil, nil
}

func (h *WorkspaceHandlerV2) addReadableCurrentRun(c *gin.Context, userID uuid.UUID, workspace *models.Workspace, relationships *WorkspaceRelationships) bool {
	readable, err := h.rbacService.CheckRunPermission(c.Request.Context(), userID, workspace.ID, workspace.ProjectID, "read")
	if err != nil {
		apierror.Internal(c, "Checking workspace run permissions", err)
		return false
	}
	if readable {
		h.addCurrentRun(c, relationships, workspace.ID)
	}
	return true
}

func (h *WorkspaceHandlerV2) addCurrentRun(c *gin.Context, relationships *WorkspaceRelationships, workspaceID string) {
	if current, err := h.runRepo.WithContext(c.Request.Context()).GetCurrentByWorkspaceIDs([]string{workspaceID}); err == nil {
		if run := current[workspaceID]; run != nil {
			rel := jsonapi.ToOne(run.ID, "runs")
			relationships.CurrentRun = &rel
		}
	}
}

// workspaceResponseWithTags builds the workspace read response, adding the effective-tag-bindings
// relationship + included resources when ?include=effective-tag-bindings was requested (how the tfe
// provider resource + data.tfe_workspace read a workspace's effective tags).
func (h *WorkspaceHandlerV2) workspaceResponseWithTags(c *gin.Context, workspace *models.Workspace, latestChangeAt time.Time) jsonapi.Document {
	return h.workspaceResponseDocument(c, workspace, wsEffectiveTagBindingsRequested(c), assessmentIncludeRequested(c), latestChangeAt)
}

func (h *WorkspaceHandlerV2) workspaceReadAllowed(c *gin.Context, userID uuid.UUID, workspace *models.Workspace) (bool, error) {
	return h.rbacService.CheckWorkspacePermission(c.Request.Context(), userID, workspace.ID, rbac.PermissionWorkspaceRead, workspace.ProjectID)
}

// readWorkspaceResource reports false when it has no document: the error is returned for the caller to
// retry or answer, and is nil when the refusal is already written.
func (h *WorkspaceHandlerV2) readWorkspaceResource(c *gin.Context, workspace *models.Workspace, includeTags, includeAssessment, retryProjection bool) (jsonapi.Document, bool, error) {
	version, err := currentWorkspaceStateVersion(h.db.WithContext(c.Request.Context()), workspace.ID)
	if err != nil {
		if retryableWorkspaceRead(err) {
			return jsonapi.Document{}, false, err
		}
		apierror.Internal(c, "Reading current state version", err)
		return jsonapi.Document{}, false, nil
	}
	if ok, err := h.processWorkspaceState(c, workspace, version, false, retryProjection); !ok {
		return jsonapi.Document{}, false, err
	}
	return h.workspaceResponseDocument(c, workspace, includeTags, includeAssessment, workspaceLatestChangeAt(workspace, version)), true, nil
}

// includedWorkspace omits a workspace the run reader may not read. The run keeps its linkage.
func (h *WorkspaceHandlerV2) includedWorkspace(c *gin.Context, workspaceID string) (any, bool) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, false
	}
	workspace, err := h.workspaceRepo.GetByID(workspaceID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, true
	}
	if err != nil {
		apierror.Internal(c, "Reading the run's workspace", err)
		return nil, false
	}
	readable, err := h.workspaceReadAllowed(c, user.ID, workspace)
	if err != nil {
		apierror.Internal(c, "Checking workspace read permission", err)
		return nil, false
	}
	if !readable {
		return nil, true
	}
	doc, ok, err := h.readWorkspaceResource(c, workspace, false, false, false)
	if err != nil {
		apierror.Internal(c, "Reading the run's workspace", err)
		return nil, false
	}
	return doc.Data, ok
}

func (h *WorkspaceHandlerV2) workspaceResponseDocument(c *gin.Context, workspace *models.Workspace, includeTags, includeAssessment bool, latestChangeAt time.Time) jsonapi.Document {
	data := h.workspaceResponse(c, workspace, latestChangeAt)
	resp := jsonapi.Document{Data: data}
	h.addCurrentRun(c, data.Relationships, workspace.ID)
	var included []any
	// On a lookup error the relationship stays absent rather than claim no assessment exists.
	if assessments, err := h.runRepo.LatestAssessmentsByWorkspaceIDs([]string{workspace.ID}); err == nil {
		current := assessments[workspace.ID]
		decorateAssessment(data, current)
		if current != nil && includeAssessment {
			included = append(included, assessmentResource(current))
		}
	}
	if includeTags {
		tags := repository.NewTagBindingRepository(h.db).WithContext(c.Request.Context())
		project, projectErr := tags.ListByProject(workspace.ProjectID)
		own, ownErr := tags.ListByWorkspaceInProject(workspace)
		var eff []models.TagBinding
		if projectErr == nil && ownErr == nil {
			eff = repository.MergeTagBindings(project, own)
		}
		data.Relationships.EffectiveTagBindings = wsTagBindingLinkage(eff, "effective-tag-bindings")
		data.Relationships.TagBindings = wsTagBindingLinkage(eff, "tag-bindings")
		for _, b := range eff {
			included = append(included, EffectiveTagBindingResource(b, tagBindingID(&b)))
		}
	}
	if len(included) > 0 {
		resp.Included = included
	}
	return resp
}

type workspaceUpdate struct {
	writeAssignment bool
	decidesVCS      bool
	vcs             *repository.WorkspaceVCSUpdate
	checkPool       *uuid.UUID
	changes         map[string]any
}

// linksRepository reports that the update chose a repository, whose webhooks may need registering.
func (u *workspaceUpdate) linksRepository() bool {
	return u.vcs != nil && !u.vcs.Disconnect
}

// UpdateWorkspaceRequestV2 uses JSON:API format (TFE-compatible)
type UpdateWorkspaceRequestV2 struct {
	Data workspaceUpdateData `json:"data"`
}

type workspaceUpdateData struct {
	Type       string `json:"type"`
	Attributes struct {
		Name string `json:"name,omitempty"`
		// Description and WorkingDirectory are pointers so an omitted attribute keeps the stored
		// value and an explicit "" clears it, as TFE does (#1089); go-tfe sends both as optional
		// pointers.
		Description *string `json:"description,omitempty"`
		WorkspaceVCSUpdateAttributes
		// TerraformVersion: null clears the stored version back to inheriting; absent or "" keeps it
		// (#1069, Q4). go-tfe never sends null, so the provider cannot clear a pin by accident.
		TerraformVersion    jsonapi.Nullable[string] `json:"terraform-version,omitempty"`
		WorkingDirectory    *string                  `json:"working-directory,omitempty"`
		AutoQueueRuns       *bool                    `json:"auto-queue-runs,omitempty"`
		AutoApply           *bool                    `json:"auto-apply,omitempty"`
		AutoApplyRunTrigger *bool                    `json:"auto-apply-run-trigger,omitempty"`
		UnsupportedAutoDestroyOptions
		workspaceAutoApplySettings
		AllowDestroyPlan           *bool                              `json:"allow-destroy-plan,omitempty"`
		StatePublicationProfile    *string                            `json:"state-publication-profile,omitempty"`
		ExecutionMode              string                             `json:"execution-mode,omitempty"`
		AgentPoolID                jsonapi.Nullable[string]           `json:"agent-pool-id,omitempty"`
		SettingOverwrites          *WorkspaceSettingOverwritesRequest `json:"setting-overwrites,omitempty"`
		QueueAllRuns               *bool                              `json:"queue-all-runs,omitempty"`
		SpeculativeEnabled         *bool                              `json:"speculative-enabled,omitempty"`
		FileTriggersEnabled        *bool                              `json:"file-triggers-enabled,omitempty"`
		TriggerPrefixes            *[]string                          `json:"trigger-prefixes,omitempty"`
		TriggerPatterns            *[]string                          `json:"trigger-patterns,omitempty"`
		GlobalRemoteState          *bool                              `json:"global-remote-state,omitempty"`
		StructuredRunOutputEnabled *bool                              `json:"structured-run-output-enabled,omitempty"`
		AssessmentsEnabled         *bool                              `json:"assessments-enabled,omitempty"`
		TagNames                   []string                           `json:"tag-names,omitempty"`
		ProviderLockMode           ProviderLockModeInput              `json:"provider-lock-mode,omitempty" doc:"Use inherit or readonly."`
		RunTimeout                 *int                               `json:"run-timeout,omitempty"`
		RunImageID                 jsonapi.Nullable[string]           `json:"run-image-id,omitempty"`
		IdentityBindingID          jsonapi.Nullable[string]           `json:"identity-binding-id,omitempty"`
		ForceDelete                *bool                              `json:"force-delete,omitempty"`
	} `json:"attributes"`
	Relationships *struct {
		TagBindings *wsTagBindingsRel          `json:"tag-bindings,omitempty"`
		Project     jsonapi.RelationshipUpdate `json:"project,omitempty"`
	} `json:"relationships,omitempty"`
}

type updateWorkspaceByIDRequest struct {
	Data struct {
		workspaceUpdateData
		ID string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
	} `json:"data"`
}

// versionWrite is what a PATCH does to a stored OpenTofu version (#1069, Q4): a version stores it
// and null clears it ("", inherit), reported with ok; an absent attribute or "" leaves it, which
// is every value go-tfe can send apart from a version.
func versionWrite(v jsonapi.Nullable[string]) (string, bool) {
	switch {
	case !v.Present:
		return "", false
	case v.Null:
		return "", true
	case v.Value == "":
		return "", false
	default:
		return v.Value, true
	}
}

// wsTagsPresent reports whether an update request manages tag bindings.
func (r *UpdateWorkspaceRequestV2) wsTagsPresent() bool {
	return r.Data.Relationships != nil && r.Data.Relationships.TagBindings != nil && r.Data.Relationships.TagBindings.Data != nil
}

// tagBindings is nil when the update request does not manage tag bindings.
func (r *UpdateWorkspaceRequestV2) tagBindings() []models.TagBinding {
	if !r.wsTagsPresent() {
		return nil
	}
	return r.Data.Relationships.TagBindings.bindings()
}

// --- trigger-prefixes / trigger-patterns -----------------------------------------------------------
//
// Both columns drive VCS path filtering (see backend/internal/api/v2/handlers/vcs_path_filtering.go),
// so they are pointers: an omitted attribute leaves the stored list alone, while an explicit empty
// array clears it. Without that distinction a workspace could never stop monitoring a path list.

// triggerListsConflict reports whether a single request populates both trigger lists. TFE treats
// them as mutually exclusive and so does the provider schema, so this is rejected with a 422 rather
// than resolved by precedence.
func triggerListsConflict(prefixes, patterns *[]string) bool {
	return prefixes != nil && patterns != nil && len(*prefixes) > 0 && len(*patterns) > 0
}

// applyTriggerLists writes the trigger columns from a request. Populating one list clears the other,
// so the stored state can never hold both and leave the filtering precedence observable. changes may
// be nil for callers that do not record an activity diff.
func applyTriggerLists(workspace *models.Workspace, prefixes, patterns *[]string, changes map[string]interface{}) {
	record := func(key string, value interface{}) {
		if changes != nil {
			changes[key] = value
		}
	}

	if prefixes != nil {
		encoded := ""
		if len(*prefixes) > 0 {
			if data, err := json.Marshal(*prefixes); err == nil {
				encoded = string(data)
			}
		}
		if workspace.TriggerPrefixes != encoded {
			workspace.TriggerPrefixes = encoded
			record("trigger_prefixes", *prefixes)
		}
		if encoded != "" && workspace.TriggerPatterns != "" {
			workspace.TriggerPatterns = ""
			record("trigger_patterns", []string{})
		}
	}

	if patterns != nil {
		encoded := ""
		if len(*patterns) > 0 {
			if data, err := json.Marshal(*patterns); err == nil {
				encoded = string(data)
			}
		}
		if workspace.TriggerPatterns != encoded {
			workspace.TriggerPatterns = encoded
			record("trigger_patterns", *patterns)
		}
		if encoded != "" && workspace.TriggerPrefixes != "" {
			workspace.TriggerPrefixes = ""
			record("trigger_prefixes", []string{})
		}
	}
}

// autoQueueOnLink is the auto-queue-runs value a request asks for, or nil when it asks for none. A
// request that gives a workspace its repository without naming the attribute asks for true: the TFE
// API has no such attribute, and a workspace with a repository runs on its pushes there.
func autoQueueOnLink(storedRepository, repository string, requested *bool) *bool {
	if requested == nil && storedRepository == "" && repository != "" {
		return new(true)
	}
	return requested
}

func workingDirectoryTooLong(c *gin.Context, directory string) bool {
	if utf8.RuneCountInString(directory) <= 500 {
		return false
	}
	jsonapi.WriteAttributeError(c, "Invalid Attribute", "working-directory", "working-directory must be at most 500 characters")
	return true
}

// tagsRegexRefused answers 422 when repo names a tags-regex. Such a workspace runs on matching tags
// and not on branch pushes. No run starts from a tag yet, so storing the setting would leave the
// workspace planning every branch push it was configured to ignore.
func tagsRegexRefused(c *gin.Context, repo *VCSRepoRequest) bool {
	if repo == nil || repo.TagsRegex == nil || *repo.TagsRegex == "" {
		return false
	}
	jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Attribute",
		"vcs-repo.tags-regex is not supported: runs cannot be triggered by tags. Remove it to trigger runs from the branch.")
	return true
}

// triggerListConflictResponse writes the 422 both-lists-set error.
func triggerListConflictResponse(c *gin.Context) {
	jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "trigger-patterns and trigger-prefixes are mutually exclusive; set only one")
}

// --- Workspace list tag filtering (data.tfe_workspace_ids compatibility) ---------------------------
//
// The tfe provider's data.tfe_workspace_ids sends tag filters as query params on the list endpoint:
//   search[tags]          - comma-separated tag names to include (legacy `tag_names`)
//   search[exclude-tags]  - comma-separated tag names to exclude (`exclude_tags`)
//   filter[tagged][N][key], filter[tagged][N][value] - key/value binding include filters (`tag_filters.include`)
//   include=effective_tag_bindings - also embed each workspace's effective tags in the response
//
// Stackweaver models tags as key/value *bindings* (not legacy flat names), so the legacy name filters
// map onto binding *keys*: `search[tags]=env` matches workspaces whose effective tags contain key `env`
// (any value). The `filter[tagged]` path matches an exact key and, when nonempty, an exact value.
// Stackweaver's `filter[tagged][N][match-empty]=true` keeps that comparison exact when the value is
// omitted or empty. All filters use AND semantics (a workspace must satisfy every include term and
// no exclude term), matching TFE.

// wsParseCommaList splits a comma-separated query value into trimmed, non-empty items.
func wsParseCommaList(v string) []string {
	out := []string{}
	for _, p := range strings.Split(v, ",") {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// parseWorkspaceSearch validates search options before reading the fleet.
func parseWorkspaceSearch(c *gin.Context) (repository.WorkspaceSearchFilter, bool, bool, error) {
	filter := repository.WorkspaceSearchFilter{
		Name:           c.Query("search[name]"),
		WildcardName:   c.Query("search[wildcard-name]"),
		Text:           c.Query("q"),
		IncludeTagKeys: wsParseCommaList(c.Query("search[tags]")),
		ExcludeTagKeys: wsParseCommaList(c.Query("search[exclude-tags]")),
	}
	if strings.Contains(strings.TrimSuffix(strings.TrimPrefix(filter.WildcardName, "*"), "*"), "*") {
		return filter, false, false, errors.New("search[wildcard-name] allows '*' only at the start or end")
	}
	if project, present := c.GetQuery("filter[project][id]"); present {
		// Project IDs are opaque to the caller. An unrecognized ID matches nothing.
		id, _ := uuid.Parse(project)
		filter.ProjectID = &id
	}
	if statuses, present := c.GetQuery("filter[current-run][status]"); present {
		for _, raw := range strings.Split(statuses, ",") {
			status := models.RunStatus(strings.TrimSpace(raw))
			if !status.IsFinal() && !status.IsNonFinal() {
				return filter, false, false, fmt.Errorf("unknown current run status %q", status)
			}
			filter.RunStatuses = append(filter.RunStatuses, status)
		}
	}
	group, hasGroup := c.GetQuery("filter[status-group]")
	if hasGroup {
		filter.StatusGroup = repository.WorkspaceStatusGroup(group)
		switch filter.StatusGroup {
		case repository.WorkspaceNeedsAttention, repository.WorkspaceOnHold, repository.WorkspaceErrored,
			repository.WorkspaceRunning, repository.WorkspaceSuccess:
		default:
			return filter, false, false, fmt.Errorf("unknown workspace status group %q", group)
		}
	}
	if order, present := c.GetQuery("sort"); present {
		switch strings.TrimPrefix(order, "-") {
		case "name", "current-run.created-at", "latest-change-at":
			filter.Sort = order
		default:
			return filter, false, false, fmt.Errorf("unknown workspace sort %q", order)
		}
	}
	for i := 0; ; i++ {
		key := c.Query(fmt.Sprintf("filter[tagged][%d][key]", i))
		if key == "" {
			break
		}
		tag := repository.WorkspaceSearchTag{Key: key}
		value := c.Query(fmt.Sprintf("filter[tagged][%d][value]", i))
		if value != "" || c.Query(fmt.Sprintf("filter[tagged][%d][match-empty]", i)) == "true" {
			tag.Value = &value
		}
		filter.Tags = append(filter.Tags, tag)
	}

	counts, hasCounts := c.GetQuery("status-group-counts")
	if hasCounts && counts != "true" && counts != "false" {
		return filter, false, false, errors.New("status-group-counts must be true or false")
	}
	_, hasText := c.GetQuery("q")
	return filter, hasText || hasGroup || hasCounts, counts == "true", nil
}

// wsEffectiveTagsBatch computes each workspace's effective tags (project-inherited + own, own wins on a
// key conflict) for a set of loaded workspaces using two batch queries. Returns workspaceID → sorted
// bindings. Mirrors TagBindingRepository.EffectiveForWorkspace without the per-workspace N+1.
func wsEffectiveTagsBatch(db *gorm.DB, workspaces []models.Workspace, ownTags map[string][]models.TagBinding) (map[string][]models.TagBinding, error) {
	tagRepo := repository.NewTagBindingRepository(db)

	projectIDSet := map[uuid.UUID]struct{}{}
	for i := range workspaces {
		if workspaces[i].ProjectID != uuid.Nil {
			projectIDSet[workspaces[i].ProjectID] = struct{}{}
		}
	}
	projectIDs := make([]uuid.UUID, 0, len(projectIDSet))
	for id := range projectIDSet {
		projectIDs = append(projectIDs, id)
	}

	projTags, err := tagRepo.ListByProjects(projectIDs)
	if err != nil {
		return nil, fmt.Errorf("loading project tag bindings in a batch: %w", err)
	}
	result := make(map[string][]models.TagBinding, len(workspaces))
	for i := range workspaces {
		ws := &workspaces[i]
		result[ws.ID] = repository.MergeTagBindings(projTags[ws.ProjectID], ownTags[ws.ID])
	}
	return result, nil
}

// wsEffTagRelation builds the effective-tag-bindings relationship linkage + included resources for one
// workspace in a list response. IDs are workspace-scoped (`<wsID>.<key>`) so JSON:API `included` stays
// unique across workspaces that share a tag key with different values.
func wsEffTagRelation(wsID string, eff []models.TagBinding) (*jsonapi.ManyRelationship, []jsonapi.Resource[TagBindingAttributes]) {
	data := make([]jsonapi.ResourceID, 0, len(eff))
	included := make([]jsonapi.Resource[TagBindingAttributes], 0, len(eff))
	for _, b := range eff {
		id := wsID + "." + b.Key
		data = append(data, jsonapi.ResourceID{Type: "effective-tag-bindings", ID: id})
		included = append(included, EffectiveTagBindingResource(b, id))
	}
	return &jsonapi.ManyRelationship{Data: data}, included
}

// ListByOrganization lists workspaces by organization name (TFE-compatible)
// GET /api/v2/organizations/:name/workspaces
func (h *WorkspaceHandlerV2) ListByOrganization(c *gin.Context) {
	filter, native, countGroups, err := parseWorkspaceSearch(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Invalid workspace search", err.Error())
		return
	}

	scope, userID, ok := h.workspaceFleetScope(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	orgID := scope.OrganizationID
	includeProject := slices.Contains(wsParseCommaList(c.Query("include")), "project")
	var projectScope repository.ReadScope
	if includeProject || filter.ProjectID != nil {
		projectScope, err = h.rbacService.ProjectReadScope(ctx, userID, orgID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Checking project permissions")
			return
		}
		if filter.ProjectID != nil && !projectScope.HasProject(*filter.ProjectID) {
			scope = repository.ReadScope{}
		}
	}

	page, size := jsonapi.PageParams(c, 20, 100)
	includeEff := wsEffectiveTagBindingsRequested(c)
	var meta struct {
		jsonapi.PaginationMeta
		FleetSearch bool                              `json:"fleet-search,omitempty"`
		Counts      *repository.WorkspaceSearchCounts `json:"status-group-counts,omitempty"`
	}
	meta.FleetSearch = native
	var rows []repository.WorkspaceSearchRow
	var latestRuns, assessments map[string]*repository.LatestRunSummary
	var ownTags, effByWs map[string][]models.TagBinding
	var installationVersion string
	err = h.readWorkspaceFleet(ctx, func(tx *gorm.DB) error {
		repo := repository.NewWorkspaceRepository(tx)
		var total int64
		rows, total, err = repo.Search(scope, filter, size, jsonapi.Offset(page, size))
		if err != nil {
			return err
		}
		meta.PaginationMeta = jsonapi.NewPaginationMeta(page, size, total)
		if countGroups {
			counts, err := repo.SearchCounts(scope, filter)
			if err != nil {
				return err
			}
			meta.Counts = &counts
		}

		ids := make([]string, len(rows))
		for i := range rows {
			ids[i] = rows[i].ID
		}
		runRepo := repository.NewRunRepository(tx)
		latestRuns, err = runRepo.GetCurrentByWorkspaceIDs(ids)
		if err != nil {
			return fmt.Errorf("reading current workspace runs: %w", err)
		}
		assessments, err = runRepo.LatestAssessmentsByWorkspaceIDs(ids)
		if err != nil {
			return fmt.Errorf("reading latest workspace assessments: %w", err)
		}
		ownTags, err = repository.NewTagBindingRepository(tx).ListByWorkspaces(ids)
		if err != nil {
			return fmt.Errorf("reading workspace tag names: %w", err)
		}
		if includeEff {
			workspaces := make([]models.Workspace, len(rows))
			for i := range rows {
				workspaces[i] = rows[i].Workspace
			}
			effByWs, err = wsEffectiveTagsBatch(tx, workspaces, ownTags)
			if err != nil {
				return err
			}
		}
		// Search already preloaded each workspace's project and organization.
		installationVersion, err = repository.ReadInstallationTofuVersion(tx)
		if err != nil {
			return fmt.Errorf("reading the default OpenTofu version: %w", err)
		}
		return nil
	})
	if err != nil {
		writeWorkspaceSearchError(c, err)
		return
	}

	includeAssessments := assessmentIncludeRequested(c)
	permissions := h.permissionResolver(c)
	includedProjects := make(map[uuid.UUID]bool)
	var included []any
	data := make([]*WorkspaceResource, len(rows))
	for i := range rows {
		ws := &rows[i].Workspace
		conn := ws.VCSConnection
		if conn != nil && conn.OrganizationID != orgID {
			conn = nil
		}
		resource := formatWorkspaceWithConnection(ws, conn)
		resource.Attributes.TagNames = workspaceTagNames(ws, ownTags[ws.ID])
		resource.Attributes.LatestChangeAt = jsonapi.FormatTime(rows[i].LatestChangeAt)
		resource.Attributes.TerraformVersion = settings.EffectiveTofuVersion(ws, installationVersion).Value
		permissions.projectOrg[ws.ProjectID] = orgID
		permissions.apply(resource, ws)

		if run, ok := latestRuns[ws.ID]; ok {
			rel := jsonapi.ToOne(run.ID, "runs")
			resource.Relationships.CurrentRun = &rel
			included = append(included, formatRunForInclusion(run))
		}
		if includeEff {
			linkage, tags := wsEffTagRelation(ws.ID, effByWs[ws.ID])
			resource.Relationships.EffectiveTagBindings = linkage
			for _, tag := range tags {
				included = append(included, tag)
			}
		}
		if includeProject && !includedProjects[ws.ProjectID] && projectScope.HasProject(ws.ProjectID) {
			includedProjects[ws.ProjectID] = true
			included = append(included, jsonapi.Resource[workspaceProjectAttributes]{
				ID: ws.ProjectID.String(), Type: "projects",
				Attributes: workspaceProjectAttributes{Name: ws.Project.Name},
			})
		}
		current := assessments[ws.ID]
		decorateAssessment(resource, current)
		if current != nil && includeAssessments {
			included = append(included, assessmentResource(current))
		}
		data[i] = resource
	}

	response := jsonapi.Document{Data: data, Meta: meta}
	if len(included) > 0 {
		response.Included = included
	}
	jsonapi.WriteDoc(c, http.StatusOK, response)
}

// workspaceFleetScope checks membership and resolves the effective subject of both fleet routes.
func (h *WorkspaceHandlerV2) workspaceFleetScope(c *gin.Context) (repository.ReadScope, uuid.UUID, bool) {
	ctx := c.Request.Context()
	org, err := h.orgRepo.WithContext(ctx).GetByName(c.Param("name"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return repository.ReadScope{}, uuid.Nil, false
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return repository.ReadScope{}, uuid.Nil, false
	}
	member, err := h.rbacService.UserInOrg(ctx, user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Checking organization membership")
		return repository.ReadScope{}, uuid.Nil, false
	}
	if !member {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return repository.ReadScope{}, uuid.Nil, false
	}

	scope, err := h.rbacService.WorkspaceReadScope(ctx, user.ID, org.ID, rbac.PermissionWorkspaceRead)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Checking workspace permissions")
		return repository.ReadScope{}, uuid.Nil, false
	}
	return scope, user.ID, true
}

func (h *WorkspaceHandlerV2) readWorkspaceFleet(ctx context.Context, read func(*gorm.DB) error) error {
	return h.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SET LOCAL statement_timeout = '10s'").Error; err != nil {
			return fmt.Errorf("setting workspace search timeout: %w", err)
		}
		return read(tx)
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
}

func writeWorkspaceSearchError(c *gin.Context, err error) {
	var dbErr interface{ SQLState() string }
	if errors.As(err, &dbErr) && dbErr.SQLState() == "57014" && c.Request.Context().Err() == nil {
		jsonapi.WriteError(c, http.StatusServiceUnavailable, "Workspace search timed out", "Retry the workspace search")
		return
	}
	logger.Warnf("Searching workspaces: %v", err)
	jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Searching workspaces")
}

type workspaceProjectAttributes struct {
	Name string `json:"name"`
}

// formatWorkspaceResponse formats a workspace model into TFE-compatible JSON:API format
// Based on: https://developer.hashicorp.com/terraform/enterprise/api-docs/workspaces
func formatWorkspaceResponse(workspace *models.Workspace, vcsConnRepo ...*repository.VCSConnectionRepository) *WorkspaceResource {
	var conn *models.VCSConnection
	if len(vcsConnRepo) > 0 {
		conn = storedVCSConnection(vcsConnRepo[0], workspace)
	}
	return formatWorkspaceWithConnection(workspace, conn)
}

func formatWorkspaceWithConnection(workspace *models.Workspace, storedConn *models.VCSConnection) *WorkspaceResource {
	attrs := WorkspaceAttributes{
		Name:               workspace.Name,
		TerraformVersion:   workspace.TofuVersion,
		WorkingDirectory:   workspace.WorkingDirectory,
		AutoApply:          workspace.AutoApply,
		AutoApplyPolicy:    workspace.AutoApplyPolicy,
		PlanExpiryHours:    workspace.PlanExpiryHours,
		AutoQueueRuns:      workspace.AutoQueueRuns,
		QueueAllRuns:       workspace.QueueAllRuns,
		SpeculativeEnabled: workspace.SpeculativeEnabled,
		AllowDestroyPlan:   workspace.AllowDestroyPlan,
		ExecutionMode:      workspace.ExecutionMode,
		Locked:             workspace.Locked,
		CreatedAt:          jsonapi.FormatTime(workspace.CreatedAt),
		UpdatedAt:          jsonapi.FormatTime(workspace.UpdatedAt),
		Description:        workspace.Description, // go-tfe Description is plain string, always present
		VCSBranch:          workspace.VCSBranch,

		Actions:                    WorkspaceActions{IsDestroyable: true},
		AutoApplyRunTrigger:        workspace.AutoApplyRunTrigger,
		AssessmentsEnabled:         workspace.AssessmentsEnabled,
		ForceDelete:                workspace.ForceDelete,
		Environment:                "default", // TFE default
		FileTriggersEnabled:        workspace.FileTriggersEnabled,
		GlobalRemoteState:          workspace.GlobalRemoteState,
		ResourceCount:              workspace.ResourceCount,
		SourceName:                 workspace.SourceName,
		SourceURL:                  workspace.SourceURL,
		Source:                     "tfe-api",
		StructuredRunOutputEnabled: workspace.StructuredRunOutputEnabled,
		LatestChangeAt:             jsonapi.FormatTime(workspace.CreatedAt),
		Operations:                 true, // workspace is operational
		// Every flag but can-force-delete depends on the caller and is set by
		// workspacePermissionResolver.apply (h.workspaceResponse); they start false so a response
		// that skips the resolver promises nothing.
		//
		// can-force-delete is constant. terraform-provider-tfe reads whether the attribute is
		// present (go-tfe makes it a *bool for that reason) to learn that this server has
		// safe-delete, and without it `terraform destroy` refuses unless force_delete is set; its
		// value is not read. Whether a force delete succeeds depends on whether the workspace
		// still manages resources (HasActiveInfrastructure, a query per workspace) and, if it
		// does, on organization owner permission, which DeleteByID checks when it is asked.
		Permissions:      WorkspacePermissions{CanForceDelete: true},
		RunTimeout:       workspace.RunTimeout, // StackWeaver extension; omitted at 0
		ProviderLockMode: cmp.Or(workspace.ProviderLockMode, "inherit"),
		// Stackweaver extensions (#933, D6, D8): the level's own selections, null to defer.
		RunImageID:        levelrefs.UUIDString(workspace.RunImageID),
		IdentityBindingID: levelrefs.UUIDString(workspace.IdentityBindingID),
	}

	if workspace.AgentPoolID != nil {
		id := workspace.AgentPoolID.String()
		attrs.AgentPoolID = &id
	}

	attrs.Attributes = vcsbinding.Describe(workspace.VCSRepository, workspace.VCSConnectionID, workspace.VCSRepositoryID, workspace.VCSRepositoryCurrent, workspace.VCSRepositoryStatus)
	// TFE API: vcs-repo must match go-tfe's VCSRepo struct exactly; null when unwired.
	if workspace.VCSRepository != "" {
		vcsRepo := &WorkspaceVCSRepo{
			Identifier:        workspace.VCSRepository,
			DisplayIdentifier: attrs.CurrentName,
			Branch:            workspace.VCSBranch,
			IngressSubmodules: workspace.VCSIngressSubmodules,
			ServiceProvider:   "github",
			TagsRegex:         workspace.VCSTagsRegex,
		}
		// The VCS connection reference rides as github-app-installation-id or oauth-token-id,
		// and service-provider maps to the correct TFE value per provider type.
		if workspace.VCSConnectionID != nil {
			if vcsConn := storedConn; vcsConn != nil {
				vcsRepo.GithubAppInstallationID = vcsConn.InstallationID
				switch vcsConn.Provider {
				case models.VCSProviderGit:
					vcsRepo.ServiceProvider = "git"
				case models.VCSProviderAzureDevOps:
					vcsRepo.ServiceProvider = "ado_services"
				case models.VCSProviderGitLab:
					vcsRepo.ServiceProvider = "gitlab_hosted"
				case models.VCSProviderBitbucket:
					vcsRepo.ServiceProvider = "bitbucket_hosted"
				case models.VCSProviderGitHub:
					vcsRepo.ServiceProvider = "github"
				default:
					vcsRepo.ServiceProvider = "github"
				}
			}
			// No GitHub App: fall back to treating the connection id as an OAuth token.
			if vcsRepo.GithubAppInstallationID == "" {
				vcsRepo.OAuthTokenID = workspace.VCSConnectionID.String()
			}
		}
		if workspace.VCSConnectionID == nil && workspace.VCSDetachedProvider != nil {
			switch *workspace.VCSDetachedProvider {
			case models.VCSProviderAzureDevOps:
				vcsRepo.ServiceProvider = "ado_services"
			case models.VCSProviderGitLab:
				vcsRepo.ServiceProvider = "gitlab_hosted"
			case models.VCSProviderBitbucket:
				vcsRepo.ServiceProvider = "bitbucket_hosted"
			case models.VCSProviderGitHub, models.VCSProviderGit:
				vcsRepo.ServiceProvider = string(*workspace.VCSDetachedProvider)
			}
		}
		attrs.VCSRepo = vcsRepo
	}

	// Trigger prefixes/patterns and tag names: stored as JSON text, emitted as arrays, and an
	// empty or unparseable value must still emit [] rather than null.
	attrs.TriggerPrefixes = parseJSONStringList(workspace.TriggerPrefixes)
	attrs.TriggerPatterns = parseJSONStringList(workspace.TriggerPatterns)
	attrs.TagNames = parseJSONStringList(workspace.TagNames)

	if workspace.LockedReason != "" {
		reason := workspace.LockedReason
		attrs.LockedReason = &reason
	}

	// TFE API: setting-overwrites reports whether the workspace's own execution mode and agent pool
	// apply or it inherits them. One stored flag answers both keys (Workspace.ExecutionOverwritten).
	overwritten := workspace.ExecutionSettingsOverwritten()
	attrs.SettingOverwrites = WorkspaceSettingOverwrites{ExecutionMode: overwritten, AgentPool: overwritten}
	if workspace.StatePublicationProfile == "large" {
		attrs.StatePublicationProfile = workspace.StatePublicationProfile
	}
	attrs.ExecutionOverwritten = &overwritten

	// StackWeaver extensions the frontend reads; TFE clients ignore unknown attributes.
	if workspace.VCSConnectionID != nil {
		attrs.VCSConnectionID = workspace.VCSConnectionID.String()
		if storedConn != nil {
			attrs.VCSAccountName = storedConn.AccountName
		}
	} else if workspace.VCSDetachedAccountName != nil {
		attrs.VCSAccountName = *workspace.VCSDetachedAccountName
	}
	if workspace.AgentPoolID != nil && workspace.AgentPool.ID == *workspace.AgentPoolID && workspace.AgentPool.Name != "" {
		attrs.AgentPoolName = workspace.AgentPool.Name
	}
	if workspace.LockedAt != nil {
		attrs.LockedAt = jsonapi.FormatTime(*workspace.LockedAt)
	}

	rels := &WorkspaceRelationships{}

	// TFE API: organization relationship (required by the tfe provider's workspace read).
	if workspace.Project.OrganizationID != uuid.Nil {
		orgName := workspace.Project.Organization.Name
		if orgName == "" {
			orgName = workspace.Project.OrganizationID.String()
		}
		r := jsonapi.ToOne(orgName, "organizations")
		rels.Organization = &r
	}
	if workspace.ProjectID != uuid.Nil {
		r := jsonapi.ToOne(workspace.ProjectID.String(), "projects")
		rels.Project = &r
	}
	// TFE API: agent-pool is always present - {"data": null} when unpooled (go-tfe /
	// tfe_workspace_settings read it either way).
	if workspace.AgentPoolID != nil {
		r := jsonapi.ToOne(workspace.AgentPoolID.String(), "agent-pools")
		rels.AgentPool = &r
	} else {
		rels.AgentPool = &jsonapi.Relationship{}
	}
	if workspace.SSHKeyID != nil {
		r := jsonapi.ToOne(*workspace.SSHKeyID, "ssh-keys")
		r.Links = jsonapi.RelatedLink{Related: "/api/v2/ssh-keys/" + *workspace.SSHKeyID}
		rels.SSHKey = &r
	}
	if workspace.Locked && workspace.LockedBy != nil {
		r := jsonapi.ToOne(workspace.LockedBy.String(), "users")
		r.Links = jsonapi.RelatedLink{Related: "/api/v2/users/" + workspace.LockedBy.String()}
		rels.LockedBy = &r
	}

	return &WorkspaceResource{
		ID:            workspace.ID,
		Type:          "workspaces",
		Attributes:    attrs,
		Relationships: rels,
	}
}

// parseJSONStringList decodes a JSON-encoded string list, returning [] for empty or invalid
// input - the members must serialise as arrays, never null.
func parseJSONStringList(raw string) []string {
	var out []string
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	if out == nil {
		out = []string{}
	}
	return out
}

// formatRunForInclusion formats a run as a lightweight JSON:API resource for sideloading
// in the workspace list response. Includes only the attributes the frontend needs for
// workspace cards: status, operation, plan-only, has-changes, timestamps.
//
// It takes a LatestRunSummary rather than a models.Run because the list deliberately never
// loads plan_output (#808): has-changes is the only thing that needed the document, and
// PostgreSQL evaluates that half now. The operation/status half stays here, in the same
// runReportsChanges the full hasChanges uses.
func formatRunForInclusion(run *repository.LatestRunSummary) jsonapi.Resource[IncludedRunAttributes] {
	// A run on a speculative configuration version is plan-only whatever its stored operation.
	planOnly := run.Operation == models.RunOperationPlanOnly || run.Speculative

	attrs := IncludedRunAttributes{
		Status:     string(run.Status),
		Operation:  string(run.Operation),
		IsDestroy:  run.Operation == models.RunOperationDestroy,
		PlanOnly:   planOnly,
		CreatedAt:  jsonapi.FormatTime(run.CreatedAt),
		UpdatedAt:  jsonapi.FormatTime(run.UpdatedAt),
		HasChanges: run.PlanIndicatesChanges && runReportsChanges(run.Operation, run.Status),
		Actions:    IncludedRunActions{IsConfirmable: !planOnly && runIsConfirmable(&models.Run{Operation: run.Operation, Status: run.Status})},
	}
	if run.CompletedAt != nil {
		attrs.CompletedAt = jsonapi.FormatTime(*run.CompletedAt)
	}

	return jsonapi.Resource[IncludedRunAttributes]{
		ID:            run.ID,
		Type:          "runs",
		Attributes:    attrs,
		Relationships: IncludedRunRelationships{Workspace: jsonapi.ToOne(run.WorkspaceID, "workspaces")},
	}
}

// GetByOrganizationAndName gets a workspace by organization name and workspace name (TFE-compatible)
// GET /api/v2/organizations/:name/workspaces/:name
func (h *WorkspaceHandlerV2) GetByOrganizationAndName(c *gin.Context) {
	orgName := c.Param("name")
	workspaceName := c.Param("workspace_name")

	h.showWorkspace(c, func(repo *repository.WorkspaceRepository) (*models.Workspace, error) {
		return repo.GetByOrganizationAndName(orgName, workspaceName)
	}, true)
}

// showWorkspace reads the workspace, its authorization and its tags from one snapshot.
// The transaction can materialize state so the same read sees the outputs it creates.
func (h *WorkspaceHandlerV2) showWorkspace(c *gin.Context, lookup func(*repository.WorkspaceRepository) (*models.Workspace, error), byName bool) {
	if _, _, recovery := stateRecoveryIdentity(c); recovery {
		workspace, err := lookup(h.workspaceRepo)
		if err != nil {
			writeWorkspaceLookupError(c, err, byName)
			return
		}
		h.serveRecoveryWorkspace(c, workspace, "show")
		return
	}

	const attempts = 3
	for attempt := 1; attempt <= attempts; attempt++ {
		canRetry := attempt < attempts
		doc, version, err := h.readWorkspaceSnapshot(c, lookup, byName, canRetry)
		if c.Writer.Written() {
			return
		}
		if canRetry && retryableWorkspaceRead(err) {
			continue
		}
		if err != nil {
			if version != nil {
				answeredProcessing(c, version, err)
			} else {
				apierror.Internal(c, "Could not read the workspace", err)
			}
			return
		}
		if doc.Data != nil {
			jsonapi.WriteDoc(c, http.StatusOK, doc)
		}
		return
	}
}

func writeWorkspaceLookupError(c *gin.Context, err error, byName bool) {
	if byName {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}
	jsonapi.WriteLookupError(c, err, "Workspace not found")
}

func retryableWorkspaceRead(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && (pg.Code == "40001" || pg.Code == "40P01")
}

func (h *WorkspaceHandlerV2) readWorkspaceSnapshot(c *gin.Context, lookup func(*repository.WorkspaceRepository) (*models.Workspace, error), byName, retryProjection bool) (jsonapi.Document, *models.StateVersion, error) {
	request := c.Request
	ctx, release := rbac.WithLookupMemo(request.Context())
	defer release()
	c.Request = request.WithContext(ctx)
	defer func() { c.Request = request }()

	var doc jsonapi.Document
	var version *models.StateVersion
	err := h.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		handler := *h
		handler.db = tx
		handler.authService = auth.NewService(repository.NewUserRepository(tx))
		handler.projectRepo = repository.NewProjectRepository(tx)
		handler.vcsConnectionRepo = repository.NewVCSConnectionRepository(tx)
		handler.runRepo = repository.NewRunRepository(tx)
		handler.rbacService = h.rbacService.On(tx)
		workspace, err := lookup(repository.NewWorkspaceRepository(tx))
		if err != nil {
			if (byName || retryProjection) && retryableWorkspaceRead(err) {
				return err
			}
			writeWorkspaceLookupError(c, err, byName)
			return nil
		}
		if byName && !handler.knownToCaller(c, workspace) {
			return nil
		}
		doc, version, err = handler.workspaceReadDocument(c, workspace, retryProjection)
		return err
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	return doc, version, err
}

// Create creates a workspace in an organization (TFE-compatible)
// POST /api/v2/organizations/:name/workspaces
func (h *WorkspaceHandlerV2) Create(c *gin.Context) {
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

	// Check if user has permission to create workspaces
	// Admins have PermissionOrgManageWorkspaces, members have PermissionWorkspaceWrite
	// We allow both to create workspaces (members can do day-to-day tasks)
	hasManageWorkspaces, err := h.rbacService.CheckOrgManageWorkspaces(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}

	// Note: Team-based permission model - CheckOrgManageWorkspaces already checks team memberships
	// If user doesn't have org-level manage permission, they cannot create workspaces
	// Workspace creation requires org-level manage permission (users get workspace access via project/workspace team access)
	if !hasManageWorkspaces {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to create workspaces. Workspace creation requires organization-level manage-workspaces permission via team membership.")
		return
	}

	var req CreateWorkspaceRequestV2
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if req.Data.Type != "workspaces" {
		jsonapi.WriteWrongType(c, "workspaces", req.Data.Type)
		return
	}

	// Extract from JSON:API format (TFE-compatible)
	if req.Data.Attributes.Name == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Workspace name is required (provide 'data.attributes.name')")
		return
	}

	if tagsRegexRefused(c, req.Data.Attributes.VCSRepo) {
		return
	}
	if req.Data.Attributes.RefuseAutoDestroy(c) {
		return
	}

	workspaceName := req.Data.Attributes.Name
	description := req.Data.Attributes.Description
	projectID := req.Data.Attributes.ProjectID
	vcsConnectionID := req.Data.Attributes.VCSConnectionID
	vcsRepository := req.Data.Attributes.VCSRepository
	vcsBranch := req.Data.Attributes.VCSBranch
	workingDirectory := req.Data.Attributes.WorkingDirectory
	if workingDirectoryTooLong(c, workingDirectory) {
		return
	}
	terraformVersion := req.Data.Attributes.TerraformVersion
	autoQueueRuns := req.Data.Attributes.AutoQueueRuns
	autoApply := req.Data.Attributes.AutoApply
	executionMode := req.Data.Attributes.ExecutionMode

	// TFE-compatible: Handle project from JSON:API relationship
	if projectID == nil && req.Data.Relationships.Project != nil && req.Data.Relationships.Project.Data.ID != "" {
		parsedID, err := uuid.Parse(req.Data.Relationships.Project.Data.ID)
		if err == nil {
			projectID = &parsedID
		}
	}

	// TFE-compatible: Handle vcs-repo nested attribute (go-tfe sends this)
	if req.Data.Attributes.VCSRepo != nil && req.Data.Attributes.VCSRepo.Identifier != "" {
		vcsRepository = req.Data.Attributes.VCSRepo.Identifier
		if req.Data.Attributes.VCSRepo.Branch != nil {
			vcsBranch = *req.Data.Attributes.VCSRepo.Branch
		}

	}

	// Validate workspace name is not empty
	if workspaceName == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Workspace name cannot be empty")
		return
	}

	// Determine which project to use
	var finalProjectID uuid.UUID
	if projectID != nil {
		// Validate project exists and belongs to organization.
		//
		// Both cases get one answer, which names the organization that was searched: a stale ID reads
		// as absent from it, and another organization's project is not confirmed to exist.
		project, err := h.projectRepo.GetByID(*projectID)
		if err != nil || project.OrganizationID != org.ID {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", fmt.Sprintf("Organization %s has no project %s", org.Name, projectID.String()))
			return
		}
		finalProjectID = *projectID
	} else {
		if org.DefaultProjectID == nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Organization must have at least one project to create workspaces")
			return
		}
		finalProjectID = *org.DefaultProjectID
	}

	if vcsConnectionID == nil && req.Data.Attributes.VCSRepo != nil && req.Data.Attributes.VCSRepo.Identifier != "" {
		resolved, ok := h.vcsRepoConnectionID(c, req.Data.Attributes.VCSRepo, org.ID, finalProjectID)
		if !ok {
			return
		}
		vcsConnectionID = resolved
	}

	// Validate VCS connection if provided: it must be a connection of the workspace's own
	// organization (see vcsConnectionAccepted).
	var vcsConn *models.VCSConnection
	if vcsConnectionID != nil {
		conn, ok := h.vcsConnectionAccepted(c, finalProjectID, *vcsConnectionID)
		if !ok {
			return
		}
		vcsConn = conn
		if !validateWorkspaceGitSource(c, vcsConn, vcsRepository, vcsBranch) {
			return
		}

		// If VCS connection is provided, repository should also be provided
		if vcsRepository == "" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "vcs_repository is required when vcs_connection_id is provided")
			return
		}
	}

	repositoryBinding, bindingOK := vcsbinding.Resolve(c, h.repositoryProviders(), vcsConn, vcsRepository, req.Data.Attributes.VCSRepositoryID)
	if !bindingOK {
		return
	}

	// Set defaults
	if executionMode == "" {
		executionMode = "remote"
	}

	finalAutoQueueRuns := false
	if autoQueueRuns = autoQueueOnLink("", vcsRepository, autoQueueRuns); autoQueueRuns != nil {
		finalAutoQueueRuns = *autoQueueRuns
	}

	finalAutoApply := false
	if autoApply != nil {
		finalAutoApply = *autoApply
	}

	if !h.workspaceNameFree(c, org.ID, workspaceName, "") {
		return
	}

	// A workspace created without terraform-version stores none and inherits: its project's, its
	// organization's, else the installation default, rendered on every read (#1069, D2).

	terraformVersion, ok := h.validateTofuVersionSetting(c, terraformVersion)
	if !ok {
		return
	}

	// The five booleans that default to true get that default here and nowhere else: the model
	// carries no default for them, so the value in this struct is the value stored.
	workspace := &models.Workspace{
		ProjectID:                  finalProjectID,
		Name:                       workspaceName,
		Description:                description,
		VCSConnectionID:            vcsConnectionID,
		VCSRepository:              vcsRepository,
		VCSRepositoryID:            repositoryBinding.ID,
		VCSRepositoryCurrent:       repositoryBinding.CurrentName,
		VCSBranch:                  vcsBranch,
		WorkingDirectory:           workingDirectory,
		TofuVersion:                terraformVersion,
		AutoQueueRuns:              finalAutoQueueRuns,
		AutoApply:                  finalAutoApply,
		ExecutionMode:              executionMode,
		QueueAllRuns:               true,  // Default (TFE provider default)
		SpeculativeEnabled:         true,  // Default
		AllowDestroyPlan:           true,  // Default (TFE default)
		FileTriggersEnabled:        true,  // Default
		GlobalRemoteState:          false, // Default
		StructuredRunOutputEnabled: true,  // Default
		AssessmentsEnabled:         false, // Default
		AutoApplyPolicy:            autoapply.AllChanges,
		PlanExpiryHours:            defaultPlanExpiryHours,
		RunTimeout:                 0, // Defer: project, organization, then the deployment default
	}

	// Apply optional boolean fields from request (overriding defaults)
	attrs := req.Data.Attributes
	if attrs.AllowDestroyPlan != nil {
		workspace.AllowDestroyPlan = *attrs.AllowDestroyPlan
	}
	if attrs.AutoApplyRunTrigger != nil {
		workspace.AutoApplyRunTrigger = *attrs.AutoApplyRunTrigger
	}
	if attrs.QueueAllRuns != nil {
		workspace.QueueAllRuns = *attrs.QueueAllRuns
	}
	if attrs.SpeculativeEnabled != nil {
		workspace.SpeculativeEnabled = *attrs.SpeculativeEnabled
	}
	if attrs.FileTriggersEnabled != nil {
		workspace.FileTriggersEnabled = *attrs.FileTriggersEnabled
	}
	if attrs.GlobalRemoteState != nil {
		workspace.GlobalRemoteState = *attrs.GlobalRemoteState
	}
	if attrs.StructuredRunOutputEnabled != nil {
		workspace.StructuredRunOutputEnabled = *attrs.StructuredRunOutputEnabled
	}
	if attrs.AssessmentsEnabled != nil {
		workspace.AssessmentsEnabled = *attrs.AssessmentsEnabled
	}
	if attrs.ForceDelete != nil {
		workspace.ForceDelete = *attrs.ForceDelete
	}
	if attrs.SourceName != "" {
		workspace.SourceName = attrs.SourceName
	}
	if attrs.SourceURL != "" {
		workspace.SourceURL = attrs.SourceURL
	}

	// Handle trigger-prefixes / trigger-patterns (stored as JSON arrays)
	if triggerListsConflict(attrs.TriggerPrefixes, attrs.TriggerPatterns) {
		triggerListConflictResponse(c)
		return
	}
	applyTriggerLists(workspace, attrs.TriggerPrefixes, attrs.TriggerPatterns, nil)

	// Set VCS-specific fields from vcs-repo
	if attrs.VCSRepo != nil && attrs.VCSRepo.IngressSubmodules != nil {
		workspace.VCSIngressSubmodules = *attrs.VCSRepo.IngressSubmodules
	}

	// Set run timeout if provided (custom extension, not in TFE spec). Zero defers to the project,
	// the organization and the deployment default (core/settings.EffectiveRunTimeout); a negative
	// value or one above the operator's maximum is refused.
	if !attrs.apply(c, workspace, nil) {
		return
	}
	if !ApplyProviderLockMode(c, &workspace.ProviderLockMode, attrs.ProviderLockMode, false) {
		return
	}
	if attrs.RunTimeout != nil {
		if detail := settings.CheckRunTimeout("run-timeout", *attrs.RunTimeout, settings.RunTimeoutLimits(os.Getenv).Max); detail != "" {
			jsonapi.WriteAttributeError(c, "Unprocessable Entity", "run-timeout", detail)
			return
		}
		workspace.RunTimeout = *attrs.RunTimeout
	}
	if !h.applyLevelRefs(c, workspace, org.ID, attrs.RunImageID, attrs.IdentityBindingID) {
		return
	}

	// Set agent pool ID if execution mode is "agent" and pool ID is provided; it is checked under the
	// pool lock in the transaction that creates the workspace (#1261, D2).
	var checkPool *uuid.UUID
	if executionMode == "agent" && attrs.AgentPoolID != nil && *attrs.AgentPoolID != "" {
		// A malformed ID names no pool, so the locked check answers it as a pool that does not exist
		// instead of the create dropping it (R-6 F-02).
		poolID, err := uuid.Parse(*attrs.AgentPoolID)
		if err != nil {
			poolID = uuid.Nil
		}
		workspace.AgentPoolID = &poolID
		checkPool = &poolID
	}

	// TFE setting-overwrites: a workspace created without execution settings inherits them from its
	// project and organization.
	overwritten, _ := executionOverwrite(attrs.SettingOverwrites, attrs.ExecutionMode, attrs.AgentPoolID)
	applyExecutionOverwrite(workspace, overwritten)
	if workspace.AgentPoolID == nil {
		checkPool = nil
	}

	if !h.checkIdentityBindingOffered(c, workspace, nil) {
		return
	}
	flatTags, ok := req.Data.Relationships.Tags.Names(c, "/data/relationships/tags/data")
	if !ok {
		return
	}
	if flatTagNamesRefused(c, attrs.TagNames, "/data/attributes/tag-names") {
		return
	}
	if len(flatTags) > 0 || len(attrs.TagNames) > 0 {
		names := append(slices.Clone(attrs.TagNames), flatTags...)
		if len(flatTags) > 0 {
			slices.Sort(names)
			names = slices.Compact(names)
		}
		encoded, err := json.Marshal(names)
		if err != nil {
			apierror.Internal(c, "Encoding workspace tag names", err)
			return
		}
		workspace.TagNames = string(encoded)
	}
	if !h.saveWorkspace(c, nil, workspace, true, false, checkPool, nil, nil, req.Data.Relationships.TagBindings.bindings()) {
		return
	}

	// Record the create once its insert committed, with the allocated ID and the inserted name, so a
	// response reload that fails below still answers 500 with the event stored.
	if h.recorder != nil {
		wsID := workspace.ID
		ev := audit.ResourceEvent("create", "workspace", wsID, workspace.Name, nil, audit.Scope{OrganizationID: &org.ID, ProjectID: &workspace.ProjectID, WorkspaceID: &wsID}, audit.RequestMeta(c))
		if err := h.recorder.Record(c.Request.Context(), ev); err != nil {
			audit.ReportWriteFailure(c.Request.Context(), "create workspace", err)
		}
	}

	// Register repository-scoped webhooks when the workspace is linked to an ADO repo.
	h.maybeRegisterADOWebhook(vcsConn, workspace.VCSRepository)

	// Reload workspace from database to ensure all fields (CreatedAt, UpdatedAt, etc.) are populated
	createdWorkspace, err := h.workspaceRepo.GetByID(workspace.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve created workspace")
		return
	}

	h.writeWorkspaceMutationResponse(c, http.StatusCreated, createdWorkspace, false)
}

// Update updates a workspace by organization name and workspace name (TFE-compatible)
// PATCH /api/v2/organizations/:name/workspaces/:name
func (h *WorkspaceHandlerV2) Update(c *gin.Context) {
	orgName := c.Param("name")
	workspaceName := c.Param("workspace_name")

	workspace, err := h.workspaceRepo.GetByOrganizationAndName(orgName, workspaceName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}
	if !h.knownToCaller(c, workspace) {
		return
	}
	var req UpdateWorkspaceRequestV2
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if req.Data.Type != "workspaces" {
		jsonapi.WriteWrongType(c, "workspaces", req.Data.Type)
		return
	}

	if h.maybeMoveWorkspace(c, workspace, &req, true) {
		return
	}
	if !h.authorizeWorkspaceAdmin(c, workspace) {
		return
	}

	loaded := *workspace
	if !h.applyWorkspacePublicationProfile(c, workspace, req.Data.Attributes.StatePublicationProfile) {
		return
	}

	// Get organization for validation
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	before := targetOf(workspace)
	update := h.applyNamedWorkspaceUpdate(c, workspace, &req, org, &before)
	if update == nil {
		return
	}
	if !h.checkIdentityBindingOffered(c, workspace, &before) {
		return
	}
	if !h.saveWorkspace(c, &loaded, workspace, update.writeAssignment, update.decidesVCS, update.checkPool, update.vcs, update.changes, req.tagBindings()) {
		return
	}

	// Register repository-scoped webhooks if VCS repo was set or changed.
	if update.linksRepository() {
		h.maybeRegisterADOWebhook(storedVCSConnection(h.vcsConnectionRepo, workspace), workspace.VCSRepository)
	}

	// Record the committed update on the organization resolved before it, as today only when
	// something changed.
	if update.vcs == nil && len(update.changes) > 0 {
		if h.recorder != nil {
			wsID := workspace.ID
			ev := audit.ResourceEvent("update", "workspace", wsID, workspace.Name, update.changes, audit.Scope{OrganizationID: &org.ID, ProjectID: &workspace.ProjectID, WorkspaceID: &wsID}, audit.RequestMeta(c))
			if err := h.recorder.Record(c.Request.Context(), ev); err != nil {
				audit.ReportWriteFailure(c.Request.Context(), "update workspace", err)
			}
		}
	}

	h.writeWorkspaceMutationResponse(c, http.StatusOK, workspace, false)
}

func (h *WorkspaceHandlerV2) applyNamedWorkspaceUpdate(c *gin.Context, workspace *models.Workspace, req *UpdateWorkspaceRequestV2, org *models.Organization, before *workspaceTarget) *workspaceUpdate {
	// Update from JSON:API format (TFE-compatible)
	attrs := req.Data.Attributes
	if flatTagNamesRefused(c, attrs.TagNames, "/data/attributes/tag-names") {
		return nil
	}
	if attrs.RefuseAutoDestroy(c) {
		return nil
	}
	vcsUpdate, ok := h.workspaceVCSUpdate(c, workspace, org.ID, attrs.WorkspaceVCSUpdateAttributes)
	if !ok {
		return nil
	}

	// Track changes for activity logging
	changes := map[string]interface{}{}

	// Update name
	if attrs.Name != "" {
		if attrs.Name != workspace.Name {
			if !h.workspaceNameFree(c, org.ID, attrs.Name, workspace.ID) {
				return nil
			}
			changes["name"] = attrs.Name
		}
		workspace.Name = attrs.Name
	}

	// Update description: omitted keeps it, "" clears it.
	if attrs.Description != nil && workspace.Description != *attrs.Description {
		changes["description"] = *attrs.Description
		workspace.Description = *attrs.Description
	}

	// Update the engine version (TFE wire attribute name is retained): a version stores it, null
	// clears it back to inheriting, absent or "" keeps it.
	if version, ok := versionWrite(attrs.TerraformVersion); ok && strings.TrimSpace(version) != workspace.TofuVersion {
		version, valid := h.validateTofuVersionSetting(c, version)
		if !valid {
			return nil
		}
		changes["terraform_version"] = version
		workspace.TofuVersion = version
	}

	// Update working directory: omitted keeps it, "" clears it.
	if attrs.WorkingDirectory != nil && workspace.WorkingDirectory != *attrs.WorkingDirectory {
		if workingDirectoryTooLong(c, *attrs.WorkingDirectory) {
			return nil
		}
		changes["working_directory"] = *attrs.WorkingDirectory
		workspace.WorkingDirectory = *attrs.WorkingDirectory
	}

	// Update auto-queue-runs
	if attrs.AutoQueueRuns != nil {
		if workspace.AutoQueueRuns != *attrs.AutoQueueRuns {
			changes["auto_queue_runs"] = *attrs.AutoQueueRuns
		}
		workspace.AutoQueueRuns = *attrs.AutoQueueRuns
	}

	// Update auto-apply
	if attrs.AutoApply != nil {
		if workspace.AutoApply != *attrs.AutoApply {
			changes["auto_apply"] = *attrs.AutoApply
		}
		workspace.AutoApply = *attrs.AutoApply
	}

	// Execution mode and agent pool, one rule on both update routes (#1261, D2).
	writeAssignment, checkPool, poolDetail := applyPoolAssignment(workspace, attrs.ExecutionMode, attrs.AgentPoolID.Pointer(), changes)
	if poolDetail != "" {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Agent Pool", poolDetail)
		return nil
	}

	// Update run timeout if provided (custom extension, not in TFE spec). Zero resets it to inherit.
	if !attrs.apply(c, workspace, changes) {
		return nil
	}
	beforeLockMode := workspace.ProviderLockMode
	if !ApplyProviderLockMode(c, &workspace.ProviderLockMode, attrs.ProviderLockMode, false) {
		return nil
	}
	if workspace.ProviderLockMode != beforeLockMode {
		changes["provider_lock_mode"] = workspace.ProviderLockMode
	}
	if attrs.RunTimeout != nil {
		if detail := settings.CheckRunTimeout("run-timeout", *attrs.RunTimeout, settings.RunTimeoutLimits(os.Getenv).Max); detail != "" {
			jsonapi.WriteAttributeError(c, "Unprocessable Entity", "run-timeout", detail)
			return nil
		}
		if workspace.RunTimeout != *attrs.RunTimeout {
			changes["run_timeout"] = *attrs.RunTimeout
		}
		workspace.RunTimeout = *attrs.RunTimeout
	}
	if !h.applyLevelRefs(c, workspace, org.ID, attrs.RunImageID.Pointer(), attrs.IdentityBindingID.Pointer()) {
		return nil
	}

	// Update auto-apply-run-trigger
	if attrs.AutoApplyRunTrigger != nil {
		if workspace.AutoApplyRunTrigger != *attrs.AutoApplyRunTrigger {
			changes["auto_apply_run_trigger"] = *attrs.AutoApplyRunTrigger
		}
		workspace.AutoApplyRunTrigger = *attrs.AutoApplyRunTrigger
	}

	// Update allow-destroy-plan
	if attrs.AllowDestroyPlan != nil {
		if workspace.AllowDestroyPlan != *attrs.AllowDestroyPlan {
			changes["allow_destroy_plan"] = *attrs.AllowDestroyPlan
		}
		workspace.AllowDestroyPlan = *attrs.AllowDestroyPlan
	}

	// Update queue-all-runs
	if attrs.QueueAllRuns != nil {
		if workspace.QueueAllRuns != *attrs.QueueAllRuns {
			changes["queue_all_runs"] = *attrs.QueueAllRuns
		}
		workspace.QueueAllRuns = *attrs.QueueAllRuns
	}

	// Update speculative-enabled
	if attrs.SpeculativeEnabled != nil {
		if workspace.SpeculativeEnabled != *attrs.SpeculativeEnabled {
			changes["speculative_enabled"] = *attrs.SpeculativeEnabled
		}
		workspace.SpeculativeEnabled = *attrs.SpeculativeEnabled
	}

	// Update file-triggers-enabled
	if attrs.FileTriggersEnabled != nil {
		if workspace.FileTriggersEnabled != *attrs.FileTriggersEnabled {
			changes["file_triggers_enabled"] = *attrs.FileTriggersEnabled
		}
		workspace.FileTriggersEnabled = *attrs.FileTriggersEnabled
	}

	// Update global-remote-state
	if attrs.GlobalRemoteState != nil {
		if workspace.GlobalRemoteState != *attrs.GlobalRemoteState {
			changes["global_remote_state"] = *attrs.GlobalRemoteState
		}
		workspace.GlobalRemoteState = *attrs.GlobalRemoteState
	}

	// Update structured-run-output-enabled
	if attrs.StructuredRunOutputEnabled != nil {
		if workspace.StructuredRunOutputEnabled != *attrs.StructuredRunOutputEnabled {
			changes["structured_run_output_enabled"] = *attrs.StructuredRunOutputEnabled
		}
		workspace.StructuredRunOutputEnabled = *attrs.StructuredRunOutputEnabled
	}

	// Update assessments-enabled
	if attrs.AssessmentsEnabled != nil {
		if workspace.AssessmentsEnabled != *attrs.AssessmentsEnabled {
			changes["assessments_enabled"] = *attrs.AssessmentsEnabled
		}
		workspace.AssessmentsEnabled = *attrs.AssessmentsEnabled
	}

	// Update force-delete
	if attrs.ForceDelete != nil {
		if workspace.ForceDelete != *attrs.ForceDelete {
			changes["force_delete"] = *attrs.ForceDelete
		}
		workspace.ForceDelete = *attrs.ForceDelete
	}

	// Update trigger-prefixes / trigger-patterns
	if triggerListsConflict(attrs.TriggerPrefixes, attrs.TriggerPatterns) {
		triggerListConflictResponse(c)
		return nil
	}
	applyTriggerLists(workspace, attrs.TriggerPrefixes, attrs.TriggerPatterns, changes)

	// Update tag-names
	if len(attrs.TagNames) > 0 {
		if data, err := json.Marshal(attrs.TagNames); err == nil {
			workspace.TagNames = string(data)
			changes["tag_names"] = attrs.TagNames
		}
	}

	// TFE setting-overwrites, applied after the mode and pool so an explicit false wins over them.
	if overwritten, decided := executionOverwrite(attrs.SettingOverwrites, attrs.ExecutionMode, attrs.AgentPoolID.Pointer()); decided {
		if overwritten != workspace.ExecutionSettingsOverwritten() {
			changes["execution_overwritten"] = overwritten
		}
		writeAssignment, checkPool = settleExecutionOverwrite(workspace, overwritten)
		recordExecutionChanges(changes, *before, workspace)
	}

	decidesVCS := attrs.AutoQueueRuns != nil || attrs.AutoApply != nil
	if attrs.AutoQueueRuns == nil && linksFirstRepository(workspace, vcsUpdate) {
		workspace.AutoQueueRuns, changes["auto_queue_runs"] = true, true
	}
	return &workspaceUpdate{writeAssignment: writeAssignment, decidesVCS: decidesVCS, vcs: vcsUpdate, checkPool: checkPool, changes: changes}
}

// Delete deletes a workspace by organization name and workspace name (TFE-compatible)
// DELETE /api/v2/organizations/:name/workspaces/:name
func (h *WorkspaceHandlerV2) Delete(c *gin.Context) {
	h.deleteByName(c, false)
}

// deleteByName serves the two delete routes that name a workspace; safe is the safe-delete route's.
func (h *WorkspaceHandlerV2) deleteByName(c *gin.Context, safe bool) {
	orgName := c.Param("name")
	workspaceName := c.Param("workspace_name")

	workspace, err := h.workspaceRepo.GetByOrganizationAndName(orgName, workspaceName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	// Get organization for validation and activity logging
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	// Check if user has permission to delete workspace
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	if !h.knownToCaller(c, workspace) || !h.authorizeWorkspaceAdmin(c, workspace) {
		return
	}

	// A workspace with an applied run that no destroy followed, or whose stored state still holds
	// managed resources or cannot say, is kept (WorkspaceRepository.HasActiveInfrastructure).
	// Skip this check if ?force=true query param OR workspace.ForceDelete attribute is set (TFE force_delete)
	if !h.deleteWorkspace(c, user.ID, org, workspace, workspaceDelete{
		force: c.Query("force") == "true" || workspace.ForceDelete, refuseLocked: safe,
		activeDetail: "Cannot delete workspace with active infrastructure. Please run a destroy operation first, or use force delete.",
	}) {
		return
	}

	c.Status(http.StatusNoContent)
}

// authorizeWorkspaceAdmin gates changing a workspace's settings and deleting it on admin access to
// it, as Terraform Enterprise does: the owners team, "Manage all workspaces", admin or maintain
// access on its project, or admin access on the workspace. Write access is not enough: it runs,
// applies, and edits variables and state. It writes the JSON:API error and returns false when
// unauthorized - 401 (no auth), 403 (a member without the permission), 404 (outside the
// organization), 500 (lookup failure).
func (h *WorkspaceHandlerV2) authorizeWorkspaceAdmin(c *gin.Context, workspace *models.Workspace) bool {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false
	}
	isAdmin, err := h.rbacService.CheckWorkspaceAdminPermission(c.Request.Context(), user.ID, workspace.ID, workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !isAdmin {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Changing the settings of a workspace or deleting it requires admin access to the workspace", "Workspace not found")
		return false
	}
	return true
}

// knownToCaller answers a caller outside the workspace's organization as if the workspace did not
// exist. The by-name routes check it before anything else, because names are easy to guess; a
// member who lacks access is told so by the check that follows.
func (h *WorkspaceHandlerV2) knownToCaller(c *gin.Context, workspace *models.Workspace) bool {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false
	}
	project, err := h.projectRepo.GetByID(workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to resolve workspace organization")
		return false
	}
	inside, err := apierror.InsideOrganization(c, h.rbacService, user.ID, project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !inside {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return false
	}
	return true
}

// authorizeWorkspaceReadAs checks full workspace read access on routes for workspace objects.
// missing is what the route answers for an ID that names nothing.
func (h *WorkspaceHandlerV2) authorizeWorkspaceReadAs(c *gin.Context, workspace *models.Workspace, missing string) bool {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false
	}
	allowed, err := h.rbacService.CheckWorkspacePermission(c.Request.Context(), user.ID, workspace.ID, rbac.PermissionWorkspaceRead, workspace.ProjectID)
	if err != nil || !allowed {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "You do not have permission to read this workspace", missing)
		return false
	}
	return true
}

// DeleteByID deletes a workspace by its ID (TFE-compatible force delete)
// DELETE /api/v2/workspaces/:id
func (h *WorkspaceHandlerV2) DeleteByID(c *gin.Context) {
	id := c.Param("id")
	workspace, err := h.workspaceRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	if !h.authorizeWorkspaceAdmin(c, workspace) {
		return
	}

	// tfe_organization allow_force_delete_workspaces: DELETE /workspaces/:id IS TFE's force
	// delete. With the org on the TFE default (false), force-deleting a workspace with resources
	// under management is owner-tier only.
	org := workspace.Project.Organization
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// Force delete by ID (TFE behavior: DELETE /workspaces/:id is force delete)
	if !h.deleteWorkspace(c, user.ID, &org, workspace, workspaceDelete{force: true}) {
		return
	}

	c.Status(http.StatusNoContent)
}

// workspaceDelete is how a route deletes a workspace: whether it asks for force, whether it refuses a
// locked one as a safe delete does, and the refusal of one that manages infrastructure without force.
type workspaceDelete struct {
	force, refuseLocked bool
	activeDetail        string
}

// deleteWorkspace is the delete every workspace delete route ends in, by name or by id, forced or
// safe: it removes the workspace (removeWorkspace) and records the delete, once, when this request
// is the one that removed it. It reports false when it has answered the request with a refusal.
func (h *WorkspaceHandlerV2) deleteWorkspace(c *gin.Context, userID uuid.UUID, org *models.Organization, workspace *models.Workspace, how workspaceDelete) bool {
	removed, ok := h.removeWorkspace(c, userID, org, workspace, how)
	if !ok {
		return false
	}
	if removed && h.recorder != nil {
		wsID := workspace.ID
		ev := audit.ResourceEvent("delete", "workspace", wsID, workspace.Name, nil, audit.Scope{OrganizationID: &org.ID, ProjectID: &workspace.ProjectID, WorkspaceID: &wsID}, audit.RequestMeta(c))
		if err := h.recorder.Record(c.Request.Context(), ev); err != nil {
			audit.ReportWriteFailure(c.Request.Context(), "delete workspace", err)
		}
	}
	return true
}

// removeWorkspace deletes a workspace and reports whether this request removed it. A workspace that
// still manages infrastructure is deleted only by a force delete whose caller may force: anyone who
// may delete the workspace when the organization allows it (tfe_organization
// allow_force_delete_workspaces), otherwise an organization owner, with an admin key if with a key.
// That is asked only once the delete has found resources, which it decides in the delete's own
// transaction, so an ordinary delete is never logged as refused for its key. ok is false when it has answered the request.
func (h *WorkspaceHandlerV2) removeWorkspace(c *gin.Context, userID uuid.UUID, org *models.Organization, workspace *models.Workspace, how workspaceDelete) (removed, ok bool) {
	workspaceID := workspace.ID
	repo := h.workspaceRepo.WithContext(c.Request.Context())
	var err error
	var permissionErr error
	approve := func() (bool, error) { return false, nil }
	if how.force {
		approve = func() (bool, error) {
			if org.AllowForceDeleteWorkspaces {
				return true, nil
			}
			var owner bool
			owner, permissionErr = h.rbacService.IsOrgOwner(c.Request.Context(), userID, org.ID)
			return owner, permissionErr
		}
	}
	tombstone := repo.TombstoneWithInfrastructureApproval
	if how.refuseLocked {
		tombstone = repo.TombstoneUnlocked
	}
	removed, err = tombstone(workspaceID, userID, approve, workspace.ProjectID)
	if permissionErr != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not check permissions")
		return false, false
	}
	var kept *repository.KeptStateLeftError
	var unknown *repository.UnknownApplyError
	switch {
	case err == nil && removed:
		return true, true
	case err == nil:
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
	case errors.Is(err, repository.ErrActiveInfrastructure) && how.force:
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Force-deleting a workspace with resources under management requires organization owner permissions, or enable allow-force-delete-workspaces on the organization")
	case errors.As(err, &kept):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "The apply of run "+kept.RunID+" left a state that did not become the workspace's current state. Recover it or delete it under Kept states on the workspace's States tab before deleting the workspace.")
	case errors.As(err, &unknown) && !unknown.Stopped:
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "The apply of run "+unknown.RunID+" has not confirmed that it stopped, so it may still be changing infrastructure. Wait until it has, then delete the workspace again. "+
			"If it does not, for example because its launcher is gone, make sure that nothing of the apply still runs, then force delete the workspace.")
	case errors.As(err, &unknown):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Workspace is not safe to delete because the apply of run "+unknown.RunID+" ended without reporting what it changed. No later run settles that, not even a destroy. Check that nothing it created is left, then force delete the workspace. "+
			"That takes an organization owner, or a workspace admin when the organization allows force delete.")
	case errors.Is(err, repository.ErrActiveInfrastructure):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", how.activeDetail)
	case errors.Is(err, repository.ErrWorkspaceLockedForDelete):
		// go-tfe reads "locked" as ErrWorkspaceLockedCannotDelete.
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Workspace is currently locked. Workspace must be unlocked before it can be safely deleted")
	case errors.Is(err, repository.ErrWorkspaceProjectChanged):
		writeWorkspaceProjectChanged(c)
	case apierror.TombstoneConflict(c, err):
	default:
		apierror.Internal(c, "There was a problem deleting the workspace.", err)
	}
	return false, false
}

// SafeDelete safely deletes a workspace by org+name (checks for a lock and active infrastructure)
// POST /api/v2/organizations/:name/workspaces/:workspace_name/actions/safe-delete
func (h *WorkspaceHandlerV2) SafeDelete(c *gin.Context) {
	h.deleteByName(c, true)
}

// SafeDeleteByID safely deletes a workspace by ID (checks for a lock and active infrastructure)
// POST /api/v2/workspaces/:id/actions/safe-delete
func (h *WorkspaceHandlerV2) SafeDeleteByID(c *gin.Context) {
	id := c.Param("id")
	workspace, err := h.workspaceRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	if !h.authorizeWorkspaceAdmin(c, workspace) {
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	if !h.deleteWorkspace(c, user.ID, &workspace.Project.Organization, workspace, workspaceDelete{
		refuseLocked: true,
		activeDetail: "Cannot delete workspace with active infrastructure. Please run a destroy operation first.",
	}) {
		return
	}

	c.Status(http.StatusNoContent)
}

// LockRequest represents the request body for locking a workspace (TFE-compatible)
type LockRequest struct {
	Reason string `json:"reason"`
}

// Lock locks a workspace manually
// POST /api/v2/workspaces/:id/actions/lock
func (h *WorkspaceHandlerV2) Lock(c *gin.Context) {
	workspaceID := c.Param("id")
	if workspaceID == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workspace ID")
		return
	}

	// Parse optional request body for reason (TFE-compatible)
	var lockReq LockRequest
	// Ignore errors - body is optional
	_ = c.ShouldBindJSON(&lockReq)

	workspace, err := h.workspaceRepo.GetByID(workspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	if h.serveRecoveryWorkspace(c, workspace, "lock") {
		return
	}

	// Get current user for permission check and locking
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// Check workspace locking permission using RBAC service
	hasPermission, err := h.rbacService.CheckWorkspaceLockingPermission(c.Request.Context(), user.ID, workspaceID, workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Insufficient permissions to lock workspace", "Workspace not found")
		return
	}

	lockedBy := &user.ID

	now := time.Now()
	locked, err := h.workspaceRepo.WithContext(c.Request.Context()).Lock(workspace.ID, lockHolder(c, user), lockReq.Reason, now)
	if err != nil {
		if errors.Is(err, repository.ErrWorkspaceLockedByRun) {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Workspace is already locked by a run in progress. Lock it once the run's current phase has finished.")
			return
		}
		if apierror.StateMutationConflict(c, err) {
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to lock workspace")
		return
	}
	if !locked {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Workspace is already locked")
		return
	}
	workspace.Locked = true
	workspace.LockedBy = lockedBy
	workspace.LockedAt = &now
	workspace.LockedReason = lockReq.Reason

	// Reload to get updated workspace
	workspace, _ = h.workspaceRepo.GetByID(workspaceID)

	h.writeWorkspaceMutationResponse(c, http.StatusOK, workspace, false)
}

// lockHolder is the caller as the holder of a workspace's lock.
func lockHolder(c *gin.Context, user *models.User) repository.LockHolder {
	return repository.LockHolder{UserID: user.ID, Scope: rbac.LockScope(c.Request.Context())}
}

// Unlock removes the caller's own lock on a workspace.
// POST /api/v2/workspaces/:id/actions/unlock
//
// As in TFE it needs the lock permission, and it removes only a lock the caller holds: a lock
// held by anyone else is refused with 409 whatever the caller's access, because removing it is
// force-unlock, which needs admin access on the workspace. The caller is authorized before the
// lock state is read.
func (h *WorkspaceHandlerV2) Unlock(c *gin.Context) {
	workspaceID := c.Param("id")
	if workspaceID == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workspace ID")
		return
	}

	workspace, err := h.workspaceRepo.GetByID(workspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	if h.serveRecoveryWorkspace(c, workspace, "unlock") {
		return
	}

	// Get current user for permission check
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// Check workspace locking permission using RBAC service
	hasPermission, err := h.rbacService.CheckWorkspaceLockingPermission(c.Request.Context(), user.ID, workspaceID, workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Insufficient permissions to unlock workspace", "Workspace not found")
		return
	}

	// Only the holder unlocks. go-tfe recognises "is locked by User" in this answer
	// (ErrWorkspaceLockedByUser), and the web app offers force-unlock on "different user".
	holder := lockHolder(c, user)
	if workspace.Locked && !holder.Holds(workspace) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict",
			"Workspace is locked by a different user or token. The workspace is locked by User and only the user or token that locked it can unlock it; removing the lock is force-unlock, which needs admin access on the workspace.")
		return
	}

	unlocked, err := h.workspaceRepo.WithContext(c.Request.Context()).Unlock(workspace.ID, &holder)
	if err == nil && !unlocked {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Workspace is not locked by you; it was unlocked or locked again meanwhile")
		return
	}
	workspace.Locked = false
	workspace.LockedBy = nil
	workspace.LockedAt = nil
	workspace.LockedReason = ""

	if err != nil {
		if apierror.StateMutationConflict(c, err) {
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to unlock workspace")
		return
	}

	// Reload to get updated workspace
	workspace, _ = h.workspaceRepo.GetByID(workspaceID)

	h.writeWorkspaceMutationResponse(c, http.StatusOK, workspace, false)
}

// ForceUnlock removes a workspace's lock whoever holds it.
// POST /api/v2/workspaces/:id/actions/force-unlock
//
// It requires admin access on the workspace, as TFE does. The caller is authorized before the
// lock state is read, so a caller without access learns nothing about the lock. The org wall
// holds API tokens to the workspace's organization; a signed-in session meets only this check.
func (h *WorkspaceHandlerV2) ForceUnlock(c *gin.Context) {
	workspaceID := c.Param("id")
	if workspaceID == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workspace ID")
		return
	}

	workspace, err := h.workspaceRepo.GetByID(workspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	isAdmin, err := h.rbacService.CheckWorkspaceAdminPermission(c.Request.Context(), user.ID, workspace.ID, workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !isAdmin {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Force-unlocking a workspace requires admin access to the workspace", "Workspace not found")
		return
	}

	unlocked, err := h.workspaceRepo.WithContext(c.Request.Context()).Unlock(workspace.ID, nil)
	if err == nil && !unlocked {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Workspace is already unlocked")
		return
	}
	workspace.Locked = false
	workspace.LockedBy = nil
	workspace.LockedAt = nil
	workspace.LockedReason = ""

	if err != nil {
		if apierror.StateMutationConflict(c, err) {
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to force unlock workspace")
		return
	}

	// Reload to get updated workspace
	workspace, _ = h.workspaceRepo.GetByID(workspaceID)

	h.writeWorkspaceMutationResponse(c, http.StatusOK, workspace, false)
}

// GetByID gets a workspace by ID (internal API)
// GET /api/v2/terraform/workspaces/:id
func (h *WorkspaceHandlerV2) GetByID(c *gin.Context) {
	id := c.Param("id")
	if id == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workspace ID")
		return
	}

	h.showWorkspace(c, func(repo *repository.WorkspaceRepository) (*models.Workspace, error) {
		return repo.GetByID(id)
	}, false)
}

// UpdateByID updates a workspace by its ID (TFE-compatible)
// PATCH /api/v2/workspaces/:id
// Used by go-tfe UpdateByID and tfe_workspace_settings resource
func (h *WorkspaceHandlerV2) UpdateByID(c *gin.Context) {
	id := c.Param("id")
	if id == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workspace ID")
		return
	}

	workspace, err := h.workspaceRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}
	if !h.knownToCaller(c, workspace) {
		return
	}
	var patch updateWorkspaceByIDRequest
	if err := c.ShouldBindJSON(&patch); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if patch.Data.Type != "workspaces" {
		jsonapi.WriteWrongType(c, "workspaces", patch.Data.Type)
		return
	}
	if !jsonapi.ValidatePatchID(c, patch.Data.ID, id, "resource") {
		return
	}
	req := UpdateWorkspaceRequestV2{Data: patch.Data.workspaceUpdateData}

	if h.maybeMoveWorkspace(c, workspace, &req, false) {
		return
	}

	if !h.authorizeWorkspaceAdmin(c, workspace) {
		return
	}

	loaded := *workspace
	if !h.applyWorkspacePublicationProfile(c, workspace, req.Data.Attributes.StatePublicationProfile) {
		return
	}

	before := targetOf(workspace)
	update := h.applyWorkspaceUpdateByID(c, workspace, &req)
	if update == nil {
		return
	}
	if !h.checkIdentityBindingOffered(c, workspace, &before) {
		return
	}
	changes := map[string]any{}
	if req.Data.Attributes.AutoQueueRuns == nil && linksFirstRepository(workspace, update.vcs) {
		changes["auto_queue_runs"] = true
	}
	if !h.saveWorkspace(c, &loaded, workspace, update.writeAssignment, update.decidesVCS, update.checkPool, update.vcs, changes, req.tagBindings()) {
		return
	}

	if update.linksRepository() {
		h.maybeRegisterADOWebhook(storedVCSConnection(h.vcsConnectionRepo, workspace), workspace.VCSRepository)
	}

	h.writeWorkspaceMutationResponse(c, http.StatusOK, workspace, true)
}

func (h *WorkspaceHandlerV2) applyWorkspaceUpdateByID(c *gin.Context, workspace *models.Workspace, req *UpdateWorkspaceRequestV2) *workspaceUpdate {
	changes := map[string]any{}
	before := targetOf(workspace)
	attrs := req.Data.Attributes
	if flatTagNamesRefused(c, attrs.TagNames, "/data/attributes/tag-names") {
		return nil
	}
	if attrs.RefuseAutoDestroy(c) {
		return nil
	}
	project, _ := h.projectRepo.GetByID(workspace.ProjectID)
	vcsUpdate, ok := h.workspaceVCSUpdate(c, workspace, workspace.Project.OrganizationID, attrs.WorkspaceVCSUpdateAttributes)
	if !ok {
		return nil
	}

	// Execution mode and agent pool, one rule on both update routes (#1261, D2).
	writeAssignment, checkPool, poolDetail := applyPoolAssignment(workspace, attrs.ExecutionMode, attrs.AgentPoolID.Pointer(), changes)
	if poolDetail != "" {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Agent Pool", poolDetail)
		return nil
	}

	// Update auto-queue-runs. This handler is the path the stock provider uses for
	// tfe_workspace updates (go-tfe Workspaces.UpdateByID), so an attribute missing here is
	// silently dropped on a 200 and the config drifts forever - keep it in sync with the
	// by-name Update above. Covered by TestWorkspaceUpdateHandlersApplySameAttributes.
	if attrs.AutoQueueRuns != nil {
		if workspace.AutoQueueRuns != *attrs.AutoQueueRuns {
			changes["auto_queue_runs"] = *attrs.AutoQueueRuns
		}
		workspace.AutoQueueRuns = *attrs.AutoQueueRuns
	}

	// Update auto-apply
	if attrs.AutoApply != nil {
		if workspace.AutoApply != *attrs.AutoApply {
			changes["auto_apply"] = *attrs.AutoApply
		}
		workspace.AutoApply = *attrs.AutoApply
	}

	// Update description: omitted keeps it, "" clears it.
	if attrs.Description != nil {
		if workspace.Description != *attrs.Description {
			changes["description"] = *attrs.Description
		}
		workspace.Description = *attrs.Description
	}

	// Update name
	if attrs.Name != "" && attrs.Name != workspace.Name {
		if project != nil && !h.workspaceNameFree(c, project.OrganizationID, attrs.Name, workspace.ID) {
			return nil
		}
		changes["name"] = attrs.Name
		workspace.Name = attrs.Name
	}

	// Update the engine version (TFE wire attribute name is retained): a version stores it, null
	// clears it back to inheriting, absent or "" keeps it.
	if version, ok := versionWrite(attrs.TerraformVersion); ok && strings.TrimSpace(version) != workspace.TofuVersion {
		version, valid := h.validateTofuVersionSetting(c, version)
		if !valid {
			return nil
		}
		changes["terraform_version"] = version
		workspace.TofuVersion = version
	}

	// Update working directory: omitted keeps it, "" clears it.
	if attrs.WorkingDirectory != nil {
		if workspace.WorkingDirectory != *attrs.WorkingDirectory {
			if workingDirectoryTooLong(c, *attrs.WorkingDirectory) {
				return nil
			}
			changes["working_directory"] = *attrs.WorkingDirectory
		}
		workspace.WorkingDirectory = *attrs.WorkingDirectory
	}

	// Update run timeout; zero resets it to inherit.
	if !attrs.apply(c, workspace, changes) {
		return nil
	}
	beforeLockMode := workspace.ProviderLockMode
	if !ApplyProviderLockMode(c, &workspace.ProviderLockMode, attrs.ProviderLockMode, false) {
		return nil
	}
	if workspace.ProviderLockMode != beforeLockMode {
		changes["provider_lock_mode"] = workspace.ProviderLockMode
	}
	if attrs.RunTimeout != nil {
		if detail := settings.CheckRunTimeout("run-timeout", *attrs.RunTimeout, settings.RunTimeoutLimits(os.Getenv).Max); detail != "" {
			jsonapi.WriteAttributeError(c, "Unprocessable Entity", "run-timeout", detail)
			return nil
		}
		if workspace.RunTimeout != *attrs.RunTimeout {
			changes["run_timeout"] = *attrs.RunTimeout
		}
		workspace.RunTimeout = *attrs.RunTimeout
	}
	if project != nil && !h.applyLevelRefs(c, workspace, project.OrganizationID, attrs.RunImageID.Pointer(), attrs.IdentityBindingID.Pointer()) {
		return nil
	}

	// Update auto-apply-run-trigger
	if attrs.AutoApplyRunTrigger != nil {
		if workspace.AutoApplyRunTrigger != *attrs.AutoApplyRunTrigger {
			changes["auto_apply_run_trigger"] = *attrs.AutoApplyRunTrigger
		}
		workspace.AutoApplyRunTrigger = *attrs.AutoApplyRunTrigger
	}

	// Update allow-destroy-plan
	if attrs.AllowDestroyPlan != nil {
		if workspace.AllowDestroyPlan != *attrs.AllowDestroyPlan {
			changes["allow_destroy_plan"] = *attrs.AllowDestroyPlan
		}
		workspace.AllowDestroyPlan = *attrs.AllowDestroyPlan
	}

	// Update queue-all-runs
	if attrs.QueueAllRuns != nil {
		if workspace.QueueAllRuns != *attrs.QueueAllRuns {
			changes["queue_all_runs"] = *attrs.QueueAllRuns
		}
		workspace.QueueAllRuns = *attrs.QueueAllRuns
	}

	// Update speculative-enabled
	if attrs.SpeculativeEnabled != nil {
		if workspace.SpeculativeEnabled != *attrs.SpeculativeEnabled {
			changes["speculative_enabled"] = *attrs.SpeculativeEnabled
		}
		workspace.SpeculativeEnabled = *attrs.SpeculativeEnabled
	}

	// Update file-triggers-enabled
	if attrs.FileTriggersEnabled != nil {
		if workspace.FileTriggersEnabled != *attrs.FileTriggersEnabled {
			changes["file_triggers_enabled"] = *attrs.FileTriggersEnabled
		}
		workspace.FileTriggersEnabled = *attrs.FileTriggersEnabled
	}

	// Update global-remote-state
	if attrs.GlobalRemoteState != nil {
		if workspace.GlobalRemoteState != *attrs.GlobalRemoteState {
			changes["global_remote_state"] = *attrs.GlobalRemoteState
		}
		workspace.GlobalRemoteState = *attrs.GlobalRemoteState
	}

	// Update structured-run-output-enabled
	if attrs.StructuredRunOutputEnabled != nil {
		if workspace.StructuredRunOutputEnabled != *attrs.StructuredRunOutputEnabled {
			changes["structured_run_output_enabled"] = *attrs.StructuredRunOutputEnabled
		}
		workspace.StructuredRunOutputEnabled = *attrs.StructuredRunOutputEnabled
	}

	// Update force-delete
	if attrs.ForceDelete != nil {
		if workspace.ForceDelete != *attrs.ForceDelete {
			changes["force_delete"] = *attrs.ForceDelete
		}
		workspace.ForceDelete = *attrs.ForceDelete
	}

	// Update assessments-enabled
	if attrs.AssessmentsEnabled != nil {
		if workspace.AssessmentsEnabled != *attrs.AssessmentsEnabled {
			changes["assessments_enabled"] = *attrs.AssessmentsEnabled
		}
		workspace.AssessmentsEnabled = *attrs.AssessmentsEnabled
	}

	// Update trigger-prefixes / trigger-patterns
	if triggerListsConflict(attrs.TriggerPrefixes, attrs.TriggerPatterns) {
		triggerListConflictResponse(c)
		return nil
	}
	applyTriggerLists(workspace, attrs.TriggerPrefixes, attrs.TriggerPatterns, changes)

	// Update tag-names
	if len(attrs.TagNames) > 0 {
		if data, err := json.Marshal(attrs.TagNames); err == nil {
			workspace.TagNames = string(data)
			changes["tag_names"] = attrs.TagNames
		}
	}

	// TFE setting-overwrites, applied after the mode and pool so an explicit false wins over them.
	if overwritten, decided := executionOverwrite(attrs.SettingOverwrites, attrs.ExecutionMode, attrs.AgentPoolID.Pointer()); decided {
		if overwritten != workspace.ExecutionSettingsOverwritten() {
			changes["execution_overwritten"] = overwritten
		}
		writeAssignment, checkPool = settleExecutionOverwrite(workspace, overwritten)
		recordExecutionChanges(changes, before, workspace)
	}

	decidesVCS := attrs.AutoQueueRuns != nil || attrs.AutoApply != nil
	if attrs.AutoQueueRuns == nil && linksFirstRepository(workspace, vcsUpdate) {
		workspace.AutoQueueRuns, changes["auto_queue_runs"] = true, true
	}
	return &workspaceUpdate{writeAssignment: writeAssignment, decidesVCS: decidesVCS, vcs: vcsUpdate, checkPool: checkPool, changes: changes}
}

func currentWorkspaceStateVersion(db *gorm.DB, workspaceID string) (*models.StateVersion, error) {
	version, err := repository.NewStateVersionRepository(db).GetLatest(workspaceID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil //nolint:nilnil // A workspace can exist before its first state version.
	}
	return version, err
}

func workspaceLatestChangeAt(workspace *models.Workspace, version *models.StateVersion) time.Time {
	if version != nil {
		return version.CreatedAt
	}
	return workspace.CreatedAt
}

func (h *WorkspaceHandlerV2) writeWorkspaceMutationResponse(c *gin.Context, status int, workspace *models.Workspace, withTags bool) {
	version, err := currentWorkspaceStateVersion(h.db.WithContext(c.Request.Context()), workspace.ID)
	if err != nil {
		apierror.Internal(c, "Reading current state version", err)
		return
	}
	latestChangeAt := workspaceLatestChangeAt(workspace, version)
	if withTags {
		jsonapi.WriteDoc(c, status, h.workspaceResponseWithTags(c, workspace, latestChangeAt))
		return
	}
	jsonapi.WriteDocument(c, status, h.workspaceResponse(c, workspace, latestChangeAt))
}

func (h *WorkspaceHandlerV2) processWorkspaceState(c *gin.Context, workspace *models.Workspace, version *models.StateVersion, processed, retryProjection bool) (bool, error) {
	if h.stateRecoveryService == nil || (!processed && version == nil) {
		return true, nil
	}
	if !processed {
		if err := ensureProcessed(c, h.stateRecoveryService, version, h.db); err != nil {
			if retryProjection && retryableWorkspaceRead(err) {
				return false, err
			}
			// A plain read can still use the stored count after a projection failure.
			logger.Warnf("Processing state version %s: %v", version.ID, err)
		}
	}
	if err := h.db.Model(&models.Workspace{}).Select("resource_count").Where("id = ?", workspace.ID).Scan(&workspace.ResourceCount).Error; err != nil {
		if retryableWorkspaceRead(err) {
			return false, err
		}
		apierror.Internal(c, "Reading workspace resource count", err)
		return false, nil
	}
	return true, nil
}
