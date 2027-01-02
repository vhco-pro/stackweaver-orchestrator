// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/levelrefs"
	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/preparation"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const workspacePreparationType = "workspace-preparation"

// workspacePreparationAttributes are the tool settings of a workspace, and what its last preparation ran.
type workspacePreparationAttributes struct {
	Tool       string `json:"tool"`
	Directory  string `json:"directory"`
	Command    string `json:"command"`
	RunImageID string `json:"run-image-id"`
	// The resolved values are empty until a preparation has run.
	ResolvedCommand string `json:"resolved-command"`
	ResolvedImage   string `json:"resolved-image"`
	Language        string `json:"language"`
}

type updateWorkspacePreparationRequest struct {
	Data struct {
		ID         string `json:"id,omitempty"`
		Type       string `json:"type"`
		Attributes struct {
			Tool       *string                  `json:"tool,omitempty"`
			Directory  *string                  `json:"directory,omitempty"`
			Command    *string                  `json:"command,omitempty"`
			RunImageID jsonapi.Nullable[string] `json:"run-image-id,omitempty"`
		} `json:"attributes"`
	} `json:"data" binding:"required"`
}

// PrimaryType reports data.type and whether data was sent (jsonapi.TypedDocument).
func (r *updateWorkspacePreparationRequest) PrimaryType() (string, bool) {
	return r.Data.Type, r.Data.Type != ""
}

func (h *WorkspaceHandlerV2) preparationTools() preparation.Table {
	if h.tools != nil {
		return *h.tools
	}
	return preparation.DefaultTable()
}

// SetPreparationTools replaces the built-in tool definitions.
func (h *WorkspaceHandlerV2) SetPreparationTools(tools preparation.Table) { h.tools = &tools }

// GetPreparation returns the tool settings of a workspace.
// GET /api/v2/workspaces/:id/preparation
func (h *WorkspaceHandlerV2) GetPreparation(c *gin.Context) {
	workspace, err := h.workspaceRepo.GetByID(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Workspace not found")
		return
	}
	if !h.knownToCaller(c, workspace) || !h.authorizeWorkspaceReadAs(c, workspace, "Workspace not found") {
		return
	}
	h.writePreparation(c, workspace)
}

// UpdatePreparation changes the tool settings of a workspace. An absent attribute stays as it is, and
// an empty tool removes all of them.
// PATCH /api/v2/workspaces/:id/preparation
func (h *WorkspaceHandlerV2) UpdatePreparation(c *gin.Context) {
	workspace, err := h.workspaceRepo.GetByID(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Workspace not found")
		return
	}
	if !h.knownToCaller(c, workspace) || !h.authorizeWorkspaceAdmin(c, workspace) {
		return
	}
	var req updateWorkspacePreparationRequest
	if !jsonapi.BindDocument(c, &req, workspacePreparationType) {
		return
	}
	if !jsonapi.ValidatePatchID(c, req.Data.ID, workspace.ID, "resource") {
		return
	}
	project, err := h.projectRepo.GetByID(workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to resolve workspace organization")
		return
	}

	var refused *preparationRefused
	err = h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		// A run image deletion checks preparation selections while holding an exclusive organization lock.
		var org models.Organization
		if err := tx.Clauses(clause.Locking{Strength: "KEY SHARE"}).Select("id").Take(&org, "id = ?", project.OrganizationID).Error; err != nil {
			return fmt.Errorf("locking the preparation organization: %w", err)
		}
		repo := repository.NewWorkspaceRepository(tx)
		if err := repo.LockMutation(workspace.ID); err != nil {
			return err
		}
		current, err := repo.GetByID(workspace.ID)
		if err != nil {
			return fmt.Errorf("reading the workspace: %w", err)
		}
		if current.ProjectID != workspace.ProjectID {
			return repository.ErrWorkspaceProjectChanged
		}
		changes, err := h.applyPreparation(tx, current, project.OrganizationID, &req)
		if err != nil {
			return err
		}
		workspace = current
		if len(changes) == 0 {
			return nil
		}
		err = tx.Model(&models.Workspace{}).Where("id = ?", current.ID).
			Select("preparation_tool", "preparation_command", "preparation_directory", "preparation_run_image_id", "updated_at").
			Updates(current).Error
		if err != nil {
			return fmt.Errorf("saving the preparation settings: %w", err)
		}
		if h.recorder == nil {
			return nil
		}
		ev := audit.ResourceEvent("update", "workspace", current.ID, current.Name, changes, audit.Scope{
			OrganizationID: &project.OrganizationID, ProjectID: &current.ProjectID, WorkspaceID: &current.ID,
		}, audit.RequestMeta(c))
		return h.recorder.WithTx(tx).Record(c.Request.Context(), ev)
	})
	switch {
	case err == nil:
		h.writePreparation(c, workspace)
	case errors.As(err, &refused):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", refused.Error())
	case apierror.StateMutationConflict(c, err):
	case errors.Is(err, repository.ErrWorkspaceProjectChanged):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "The workspace moved to another project. Send the change again.")
	default:
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to save the preparation settings")
	}
}

// preparationRefused is a change the settings do not allow, with the reason the caller reads.
type preparationRefused struct{ reason string }

func (e *preparationRefused) Error() string { return e.reason }

func refusePreparation(format string, args ...any) error {
	return &preparationRefused{reason: fmt.Sprintf(format, args...)}
}

// applyPreparation puts the request's attributes on the workspace and returns what changed, or why
// the result cannot be prepared.
func (h *WorkspaceHandlerV2) applyPreparation(tx *gorm.DB, ws *models.Workspace, orgID uuid.UUID, req *updateWorkspacePreparationRequest) (map[string]any, error) {
	before := *ws
	attrs := req.Data.Attributes
	if attrs.Tool != nil {
		ws.PreparationTool = *attrs.Tool
	}
	if attrs.Command != nil {
		ws.PreparationCommand = strings.TrimSpace(*attrs.Command)
	}
	if attrs.Directory != nil {
		// An empty directory is the repository root; a leading slash counts from there.
		ws.PreparationDirectory = strings.TrimPrefix(path.Clean("/"+strings.TrimSpace(*attrs.Directory)), "/")
		if cleaned := path.Clean(strings.TrimLeft(strings.TrimSpace(*attrs.Directory), "/")); cleaned == ".." || strings.HasPrefix(cleaned, "../") {
			return nil, refusePreparation("the prepare directory %q lies outside the repository", *attrs.Directory)
		}
	}
	if value := attrs.RunImageID.Pointer(); value != nil {
		image, _, err := levelrefs.New(tx).RunImage(orgID, models.RunImageKindTofu, value)
		if errors.Is(err, levelrefs.ErrInvalid) {
			return nil, refusePreparation("%s", err.Error())
		}
		if err != nil {
			return nil, fmt.Errorf("checking the run image: %w", err)
		}
		ws.PreparationRunImageID = image
	}

	if ws.PreparationTool == "" {
		ws.PreparationCommand, ws.PreparationDirectory, ws.PreparationRunImageID = "", "", nil
	} else {
		definition, ok := h.preparationTools().Lookup(ws.PreparationTool)
		if !ok {
			return nil, refusePreparation("unknown tool %q", ws.PreparationTool)
		}
		if definition.NeedsOwnSettings() && (ws.PreparationCommand == "" || ws.PreparationRunImageID == nil) {
			return nil, refusePreparation("%q needs a command and an image of your own", definition.Name)
		}
		if err := preparation.CheckDirectories(ws.PreparationDirectory, ws.WorkingDirectory); err != nil {
			return nil, refusePreparation("%s", err.Error())
		}
	}

	changes := map[string]any{}
	if ws.PreparationTool != before.PreparationTool {
		changes["preparation_tool"] = ws.PreparationTool
	}
	if ws.PreparationCommand != before.PreparationCommand {
		changes["preparation_command"] = ws.PreparationCommand
	}
	if ws.PreparationDirectory != before.PreparationDirectory {
		changes["preparation_directory"] = ws.PreparationDirectory
	}
	if !sameUUID(ws.PreparationRunImageID, before.PreparationRunImageID) {
		changes["preparation_run_image_id"] = runImageID(ws.PreparationRunImageID)
	}
	return changes, nil
}

func runImageID(id *uuid.UUID) string {
	if id == nil {
		return ""
	}
	return id.String()
}

func (h *WorkspaceHandlerV2) writePreparation(c *gin.Context, ws *models.Workspace) {
	attributes := workspacePreparationAttributes{
		Tool: ws.PreparationTool, Directory: ws.PreparationDirectory, Command: ws.PreparationCommand,
		RunImageID: runImageID(ws.PreparationRunImageID),
	}
	if ws.PreparationTool != "" {
		last, found, err := repository.NewPreparationRepository(h.db.WithContext(c.Request.Context())).LastOfWorkspace(ws.ID, ws.PreparationTool)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to read the last preparation")
			return
		}
		if found {
			attributes.ResolvedCommand, attributes.ResolvedImage, attributes.Language = last.Command, last.Image, last.Language
		}
	}
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[workspacePreparationAttributes]{
		ID: ws.ID, Type: workspacePreparationType, Attributes: attributes,
	})
}
