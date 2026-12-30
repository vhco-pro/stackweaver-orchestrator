// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/backend/internal/services/terraform"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	errWorkspaceMoveForbidden    = errors.New("you must administer both projects to move the workspace")
	errWorkspaceMovePreviewStale = errors.New("the workspace changed after the move was previewed")
)

// SetProjectMoveKeyring supplies the keyring used to compare effective inputs in previews.
func (h *WorkspaceHandlerV2) SetProjectMoveKeyring(keyring *crypto.Keyring) {
	h.projectMoveKeyring = keyring
}

// PreviewProjectMove describes what a workspace would inherit in another project of its organization.
func (h *WorkspaceHandlerV2) PreviewProjectMove(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	ctx := c.Request.Context()
	destinationID := c.Query("filter[project]")
	db := h.db.WithContext(ctx)
	source, err := h.workspaceRepo.WithContext(ctx).GetByID(c.Param("id"))
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	case err != nil:
		apierror.Internal(c, "Could not read the workspace", err)
		return
	}
	if !h.knownToCaller(c, source) {
		return
	}
	destination, err := h.authorizeProjectMove(c, db, source, destinationID)
	if err != nil {
		writeProjectMoveAuthorizationError(c, err)
		return
	}
	proposed := *source
	proposed.Project, proposed.ProjectID = *destination, destination.ID
	preview, err := terraform.ProjectMoveConsequences(db, source, &proposed, h.projectMoveKeyring, settings.AllowedRegistries(os.Getenv))
	if err != nil {
		apierror.Internal(c, "Could not preview the project move", err)
		return
	}
	preview.WorkspaceVersion = workspaceMoveVersion(source)
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[terraform.ProjectMovePreview]{
		Type: "workspace-project-moves", ID: source.ID, Attributes: preview,
	})
}

func (h *WorkspaceHandlerV2) authorizeProjectMove(c *gin.Context, db *gorm.DB, source *models.Workspace, rawDestination string) (*models.Project, error) {
	ctx := c.Request.Context()
	orgID := source.Project.OrganizationID
	user, err := h.authService.GetUserFromContext(c)
	if err != nil || !middleware.TokenMayWriteOrg(c, orgID) {
		return nil, errWorkspaceMoveForbidden
	}
	permissions := projectMovePermissions(db)
	allowed, err := permissions.CheckProjectAdminPermission(ctx, user.ID, source.ProjectID)
	if err != nil {
		return nil, fmt.Errorf("checking source project administration: %w", err)
	}
	if !allowed {
		return nil, errWorkspaceMoveForbidden
	}
	id, err := uuid.Parse(rawDestination)
	if err != nil {
		return nil, errWorkspaceMoveForbidden
	}
	var destination models.Project
	err = db.Preload("Organization").Take(&destination, "id = ? AND organization_id = ?", id, orgID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, errWorkspaceMoveForbidden
	}
	if err != nil {
		return nil, fmt.Errorf("reading the destination project: %w", err)
	}
	allowed, err = permissions.CheckProjectAdminPermission(ctx, user.ID, destination.ID)
	if err != nil {
		return nil, fmt.Errorf("checking destination project administration: %w", err)
	}
	if !allowed {
		return nil, errWorkspaceMoveForbidden
	}
	return &destination, nil
}

func projectMovePermissions(db *gorm.DB) *rbac.Service {
	return rbac.NewServiceWithTeams(repository.NewOrganizationRepository(db), repository.NewTeamRepository(db), repository.NewProjectRepository(db))
}

func writeProjectMoveAuthorizationError(c *gin.Context, err error) {
	if errors.Is(err, errWorkspaceMoveForbidden) {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", errWorkspaceMoveForbidden.Error())
	} else {
		apierror.Internal(c, "Could not check the project move", err)
	}
}

func (h *WorkspaceHandlerV2) maybeMoveWorkspace(c *gin.Context, routed *models.Workspace, req *UpdateWorkspaceRequestV2, byName bool) bool {
	if req.Data.Relationships == nil {
		return false
	}
	rawDestination := req.Data.Relationships.Project.Data.Value.ID
	if rawDestination == "" {
		return false
	}
	destinationID, _ := uuid.Parse(rawDestination)
	expectedVersion := c.Query("expected-workspace-version")
	if destinationID == routed.ProjectID && expectedVersion == "" {
		return false
	}
	db := h.db.WithContext(c.Request.Context())
	if _, err := h.authorizeProjectMove(c, db, routed, rawDestination); err != nil {
		writeProjectMoveAuthorizationError(c, err)
		return true
	}
	if expectedVersion != "" && expectedVersion != workspaceMoveVersion(routed) {
		writeWorkspaceMovePreviewStale(c)
		return true
	}
	if destinationID == routed.ProjectID {
		return false
	}
	if relType := req.Data.Relationships.Project.Data.Value.Type; relType != "" && relType != "projects" {
		jsonapi.WriteWrongType(c, "projects", relType)
		return true
	}

	var (
		moved  *models.Workspace
		linked bool
	)
	err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		moved, linked, err = h.moveWorkspace(c, tx, routed, rawDestination, expectedVersion, req, byName)
		return err
	})
	var gitSource *repository.WorkspaceGitSourceError
	switch {
	case err == nil:
		if linked {
			h.maybeRegisterADOWebhook(storedVCSConnection(h.vcsConnectionRepo, moved), moved.VCSRepository)
		}
		if byName {
			jsonapi.WriteDocument(c, http.StatusOK, h.workspaceResponse(c, moved))
		} else {
			jsonapi.WriteDoc(c, http.StatusOK, h.workspaceResponseWithTags(c, moved))
		}
	case errors.Is(err, errWorkspaceMoveAnswered):
	case errors.As(err, &gitSource):
		writeInvalidGitSource(c, gitSource)
	case errors.Is(err, repository.ErrWorkspaceVCSRepositoryRequired):
		jsonapi.WriteAttributeError(c, "Invalid repository settings", "vcs-repository",
			"A VCS connection requires a repository. To disconnect, send vcs-repo or vcs-connection-id as null.")
	case errors.Is(err, errWorkspaceMoveForbidden):
		writeProjectMoveAuthorizationError(c, err)
	case errors.Is(err, errWorkspaceMovePreviewStale):
		writeWorkspaceMovePreviewStale(c)
	case errors.Is(err, repository.ErrWorkspaceProjectChanged):
		writeWorkspaceProjectChanged(c)
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
	case repository.IsUniqueViolation(err):
		writeWorkspaceNameTaken(c)
	default:
		if !apierror.StateMutationConflict(c, err) {
			apierror.Internal(c, "Could not move the workspace", err)
		}
	}
	return true
}

var errWorkspaceMoveAnswered = errors.New("the move response was already written")

func writeWorkspaceProjectChanged(c *gin.Context) {
	jsonapi.WriteCodedError(c, http.StatusConflict, "workspace-project-changed", "Conflict", "The workspace's project changed. Reload the workspace and try again.")
}

func writeWorkspaceMovePreviewStale(c *gin.Context) {
	jsonapi.WriteCodedError(c, http.StatusConflict, "workspace-move-preview-stale", "Conflict", "The workspace changed after you previewed the move. Review the updated preview and try again.")
}

func workspaceMoveVersion(workspace *models.Workspace) string {
	// The version is an opaque token that distinguishes edits within the same second.
	return workspace.ProjectID.String() + "/" + strconv.FormatInt(workspace.UpdatedAt.UnixNano(), 10)
}

// moveWorkspace moves the workspace and saves the other edits of the request in tx. linked reports that
// the request also chose the repository.
func (h *WorkspaceHandlerV2) moveWorkspace(c *gin.Context, tx *gorm.DB, routed *models.Workspace, rawDestination, expectedVersion string, req *UpdateWorkspaceRequestV2, byName bool) (moved *models.Workspace, linked bool, err error) {
	repo := repository.NewWorkspaceRepository(tx)
	step := func(n int) error {
		if h.projectMoveStep != nil {
			return h.projectMoveStep(n)
		}
		return nil
	}
	if err := repo.LockForProjectMove(routed.ID); err != nil {
		return nil, false, err
	}
	if err := step(1); err != nil {
		return nil, false, err
	}

	source, err := repo.GetByID(routed.ID)
	if err != nil {
		return nil, false, err
	}
	destination, err := h.authorizeProjectMove(c, tx, source, rawDestination)
	if err != nil {
		return nil, false, err
	}
	if expectedVersion != "" && expectedVersion != workspaceMoveVersion(source) {
		return nil, false, errWorkspaceMovePreviewStale
	}
	if source.ProjectID != routed.ProjectID || (byName && source.Name != routed.Name) {
		return nil, false, repository.ErrWorkspaceProjectChanged
	}
	if err := tx.Clauses(clause.Locking{Strength: "KEY SHARE"}).Preload("Organization").
		Take(destination, "id = ? AND organization_id = ?", destination.ID, source.Project.OrganizationID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, false, errWorkspaceMoveForbidden
		}
		return nil, false, fmt.Errorf("locking the destination project: %w", err)
	}
	if err := step(2); err != nil {
		return nil, false, err
	}

	handler := *h
	handler.db = tx
	handler.workspaceRepo = repo
	handler.projectRepo = repository.NewProjectRepository(tx)
	handler.orgRepo = repository.NewOrganizationRepository(tx)
	handler.vcsConnectionRepo = repository.NewVCSConnectionRepository(tx)
	handler.rbacService = projectMovePermissions(tx)
	if (!reflect.ValueOf(req.Data.Attributes).IsZero() || req.wsTagsPresent()) && !handler.authorizeWorkspaceAdmin(c, source) {
		return nil, false, errWorkspaceMoveAnswered
	}
	proposed := *source
	if !handler.applyWorkspacePublicationProfile(c, &proposed, req.Data.Attributes.StatePublicationProfile) {
		return nil, false, errWorkspaceMoveAnswered
	}
	proposed.Project, proposed.ProjectID = *destination, destination.ID
	var update *workspaceUpdate
	if byName {
		before := targetOf(source)
		update = handler.applyNamedWorkspaceUpdate(c, &proposed, req, &destination.Organization, &before)
	} else {
		update = handler.applyWorkspaceUpdateByID(c, &proposed, req)
	}
	if update == nil {
		return nil, false, errWorkspaceMoveAnswered
	}
	if proposed.StatePublicationProfile != source.StatePublicationProfile {
		update.changes["state_publication_profile"] = proposed.StatePublicationProfile
	}
	candidate := proposed
	if update.vcs != nil {
		switch {
		case update.vcs.Disconnect:
			candidate.VCSConnectionID = nil
		case update.vcs.ConnectionID != nil:
			candidate.VCSConnectionID = update.vcs.ConnectionID
		}
	}
	blockers, err := terraform.LockedProjectMoveBlockers(tx, &candidate, settings.AllowedRegistries(os.Getenv))
	if err != nil {
		return nil, false, err
	}
	if len(blockers) != 0 {
		details := make([]jsonapi.PointedDetail, 0, len(blockers))
		for _, blocker := range blockers {
			details = append(details, jsonapi.PointedDetail{
				Code: blocker.Code, Detail: blocker.Detail, Pointer: "/data/relationships/project",
			})
		}
		jsonapi.WritePointedErrors(c, http.StatusUnprocessableEntity, "Workspace move blocked", details...)
		return nil, false, errWorkspaceMoveAnswered
	}
	consequences, err := terraform.DescribeProjectMove(tx, source, &proposed, h.projectMoveKeyring)
	if err != nil {
		return nil, false, err
	}
	if err := step(3); err != nil {
		return nil, false, err
	}
	if err := repo.MoveProject(source.ID, source.ProjectID, destination.ID); err != nil {
		return nil, false, err
	}
	if err := step(4); err != nil {
		return nil, false, err
	}
	owned := tx.Model(&models.VariableSet{}).Select("id").Where("project_id = ?", source.ProjectID)
	if err := tx.Where("workspace_id = ? AND variable_set_id IN (?)", source.ID, owned).Delete(&models.VariableSetWorkspace{}).Error; err != nil {
		return nil, false, fmt.Errorf("detaching the source project's variable sets: %w", err)
	}
	if err := step(5); err != nil {
		return nil, false, err
	}
	if update.vcs == nil {
		err = repo.Update(source, &proposed, update.writeAssignment, update.decidesVCS)
	} else {
		var changes map[string]any
		changes, err = repo.UpdateWithVCSLink(c.Request.Context(), source, &proposed, update.writeAssignment, update.decidesVCS, *update.vcs)
		maps.Copy(update.changes, changes)
	}
	if err != nil {
		return nil, false, err
	}
	if req.wsTagsPresent() {
		bindings := req.tagBindings()
		if apierror.TagBindingsRefused(c, bindings, "/data/relationships/tag-bindings") {
			return nil, false, errWorkspaceMoveAnswered
		}
		if err := repository.NewTagBindingRepository(tx).ReplaceForWorkspace(proposed.ID, bindings); err != nil {
			return nil, false, fmt.Errorf("replacing the workspace's tag bindings: %w", err)
		}
		keys := make([]string, 0, len(bindings))
		for _, binding := range bindings {
			keys = append(keys, binding.Key)
		}
		slices.Sort(keys)
		update.changes["tag_binding_keys"] = slices.Compact(keys)
	}
	if err := step(7); err != nil {
		return nil, false, err
	}
	if h.recorder != nil {
		event := audit.WorkspaceMoveEvent(proposed.ID, proposed.Name, destination.OrganizationID, source.ProjectID, destination.ID, update.changes, consequences, audit.RequestMeta(c))
		if err := h.recorder.WithTx(tx).Record(c.Request.Context(), event); err != nil {
			return nil, false, fmt.Errorf("recording the workspace move: %w", err)
		}
	}
	if err := step(8); err != nil {
		return nil, false, err
	}
	moved, err = repo.GetByID(proposed.ID)
	return moved, update.linksRepository(), err
}
