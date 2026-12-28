// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type DeletedResourcesHandler struct {
	db          *gorm.DB
	orgs        *repository.OrganizationRepository
	projects    *repository.ProjectRepository
	workspaces  *repository.WorkspaceRepository
	auth        *auth.Service
	permissions *rbac.Service
	resolver    middleware.OrgResolver
	admins      *platformadmin.Service
	recorder    *audit.Recorder
}

func NewDeletedResourcesHandler(db *gorm.DB, orgs *repository.OrganizationRepository, projects *repository.ProjectRepository, workspaces *repository.WorkspaceRepository, auth *auth.Service, permissions *rbac.Service, resolver middleware.OrgResolver, admins *platformadmin.Service) *DeletedResourcesHandler {
	return &DeletedResourcesHandler{
		db: db, orgs: orgs, projects: projects, workspaces: workspaces,
		auth: auth, permissions: permissions, resolver: resolver, admins: admins, recorder: audit.New(db),
	}
}

const (
	deletedWorkspaces    = "deleted-workspaces"
	deletedProjects      = "deleted-projects"
	deletedOrganizations = "deleted-organizations"
)

func (h *DeletedResourcesHandler) Register(v2 *gin.RouterGroup) {
	v2.GET("/organizations/:name/deleted-workspaces", h.list(deletedWorkspaces))
	v2.GET("/organizations/:name/deleted-projects", h.list(deletedProjects))
	v2.GET("/deleted-organizations", h.list(deletedOrganizations))
	v2.POST("/deleted-workspaces/:id/actions/restore", h.action(deletedWorkspaces, false))
	v2.POST("/deleted-workspaces/:id/actions/purge", h.action(deletedWorkspaces, true))
	v2.POST("/deleted-projects/:id/actions/restore", h.action(deletedProjects, false))
	v2.POST("/deleted-projects/:id/actions/purge", h.action(deletedProjects, true))
	v2.POST("/deleted-organizations/:id/actions/restore", h.action(deletedOrganizations, false))
	v2.POST("/deleted-organizations/:id/actions/purge", h.action(deletedOrganizations, true))
}

type deletedResourceRow struct {
	ID                        string
	Name                      string
	Project                   *string
	ProjectID                 *uuid.UUID
	OrganizationID            uuid.UUID
	DeletedAt                 time.Time
	DeletedByName             *string
	PurgeAfter                *time.Time
	WorkspaceCount            *int64
	StateVersionCount         int64
	CurrentStateSerial        *int
	StateBytes                int64
	RunCount                  int64
	ConfigurationVersionCount int64
}

type deletedResourceAttributes struct {
	Name                      string     `json:"name"`
	Project                   *string    `json:"project"`
	ProjectID                 *uuid.UUID `json:"project-id,omitempty"`
	DeletedAt                 string     `json:"deleted-at"`
	DeletedBy                 *string    `json:"deleted-by"`
	PurgeAfter                *string    `json:"purge-after"`
	StateVersionCount         int64      `json:"state-version-count"`
	CurrentStateSerial        *int       `json:"current-state-serial"`
	StateBytes                int64      `json:"state-bytes"`
	RunCount                  int64      `json:"run-count"`
	ConfigurationVersionCount int64      `json:"configuration-version-count"`
	WorkspaceCount            *int64     `json:"workspace-count,omitempty"`
}

func (row deletedResourceRow) resource(kind string) jsonapi.Resource[deletedResourceAttributes] {
	return jsonapi.Resource[deletedResourceAttributes]{ID: row.ID, Type: kind, Attributes: deletedResourceAttributes{
		Name: row.Name, Project: row.Project, ProjectID: row.ProjectID, DeletedAt: jsonapi.FormatTime(row.DeletedAt),
		DeletedBy: row.DeletedByName, PurgeAfter: jsonapi.FormatTimePtr(row.PurgeAfter), StateVersionCount: row.StateVersionCount,
		CurrentStateSerial: row.CurrentStateSerial, StateBytes: row.StateBytes, RunCount: row.RunCount,
		ConfigurationVersionCount: row.ConfigurationVersionCount, WorkspaceCount: row.WorkspaceCount,
	}}
}

func deletedRows(db *gorm.DB, kind string, includeChildren bool) *gorm.DB {
	query := db.Unscoped()
	if !includeChildren {
		query = query.Where("deleted_with IS NULL")
	}
	switch kind {
	case deletedWorkspaces:
		project := db.Unscoped().Model(&models.Project{}).Select("COALESCE(deleted_name, name)").Where("id = workspaces.project_id")
		query = query.Model(&models.Workspace{}).
			Select("id, COALESCE(deleted_name, name) AS name, (?) AS project, project_id, organization_id, deleted_at, deleted_by, purge_after", project).
			Where("deleted_at IS NOT NULL AND purge_after IS NOT NULL")
		// The scalar reference here is already the workspace ID in the outer query.
	case deletedProjects:
		query = query.Model(&models.Project{}).
			Select("id, COALESCE(deleted_name, name) AS name, organization_id, deleted_at, deleted_by, purge_after").
			Where("deleted_at IS NOT NULL AND purge_after IS NOT NULL")
	case deletedOrganizations:
		query = query.Model(&models.Organization{}).
			Select("id, name, id AS organization_id, deleted_at, deleted_by, purge_after").
			Where("deleted_at IS NOT NULL AND purge_after IS NOT NULL")
	}
	return query
}

func deletedInventory(db, rows *gorm.DB, kind string) *gorm.DB {
	var workspaceIDs *gorm.DB
	// Parent inventory subqueries correlate on the selected tombstone ID.
	switch kind {
	case deletedProjects:
		workspaceIDs = db.Unscoped().Model(&models.Workspace{}).Where("project_id = tombstones.id")
	case deletedOrganizations:
		workspaceIDs = db.Unscoped().Model(&models.Workspace{}).Where("organization_id = tombstones.id")
	}
	stats := func(model any, fields string) *gorm.DB {
		if workspaceIDs == nil {
			return db.Model(model).Select(fields).Where("workspace_id = tombstones.id")
		}
		return db.Model(model).Select(fields).Where("workspace_id IN (?)", workspaceIDs.Session(&gorm.Session{}).Select("id"))
	}
	fields := "tombstones.*, COALESCE(NULLIF(deleter.username, ''), NULLIF(deleter.name, '')) AS deleted_by_name, " +
		"(?) AS state_version_count, (?) AS state_bytes, (?) AS run_count, (?) AS configuration_version_count"
	args := []any{
		stats(&models.StateVersion{}, "COUNT(*)"), stats(&models.StateVersion{}, "COALESCE(SUM(size), 0)"),
		stats(&models.Run{}, "COUNT(*)"), stats(&models.ConfigurationVersion{}, "COUNT(*)"),
	}
	if workspaceIDs == nil {
		fields += ", (?) AS current_state_serial"
		args = append(args, stats(&models.StateVersion{}, "serial").Order("version DESC").Limit(1))
	} else {
		fields += ", (?) AS workspace_count"
		args = append(args, workspaceIDs.Session(&gorm.Session{}).Select("COUNT(*)"))
	}
	return db.Table("(?) AS tombstones", rows).
		Joins("LEFT JOIN users deleter ON deleter.id = tombstones.deleted_by").
		Select(fields, args...).Order("tombstones.deleted_at DESC, tombstones.id")
}

func (h *DeletedResourcesHandler) list(kind string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, ok := h.caller(c, kind)
		if !ok {
			return
		}
		ctx := c.Request.Context()
		db := h.db.WithContext(ctx)
		rows := deletedRows(db, kind, false)
		switch kind {
		case deletedOrganizations:
			if admin, _ := h.admins.Check(c); admin == nil {
				rows = rows.Where("id IN (?)", ownedDeletedOrganizations(db, user.ID))
			}
		case deletedProjects, deletedWorkspaces:
			org, err := h.orgs.WithContext(ctx).GetByName(c.Param("name"))
			if err != nil {
				writeDeletedLookupError(c, err)
				return
			}
			if !h.authorizeInside(c, kind, user.ID, org.ID, false) {
				return
			}
			rows = rows.Where("organization_id = ?", org.ID)
		}
		var inventory []deletedResourceRow
		if err := deletedInventory(db, rows, kind).Scan(&inventory).Error; err != nil {
			apierror.Internal(c, "There was a problem listing deleted resources.", err)
			return
		}
		items := make([]jsonapi.Resource[deletedResourceAttributes], 0, len(inventory))
		for _, row := range inventory {
			items = append(items, row.resource(kind))
		}
		jsonapi.WriteDocumentMeta(c, http.StatusOK, items, jsonapi.NewFullPageMeta(len(items)))
	}
}

func ownedDeletedOrganizations(db *gorm.DB, userID uuid.UUID) *gorm.DB {
	memberships := db.Model(&models.TeamMember{}).Select("team_id").Where("user_id = ?", userID)
	return db.Unscoped().Model(&models.Team{}).Select("organization_id").
		Where("name = ? AND id IN (?)", models.TeamNameOwners, memberships)
}

func personalRecoveryCaller(c *gin.Context) bool {
	return c.GetString("auth_method") == "session" ||
		c.GetString("auth_method") == "api_key" && c.GetString("token_kind") == models.APIKeyKindUser
}

func (h *DeletedResourcesHandler) caller(c *gin.Context, kind string) (*models.User, bool) {
	if kind == deletedOrganizations && !personalRecoveryCaller(c) ||
		c.GetString("token_kind") == models.APIKeyKindStateRecovery {
		jsonapi.WriteError(c, http.StatusForbidden, jsonapi.TitleForbidden, "Use a browser session or a personal user token for this operation.")
		return nil, false
	}
	user, err := h.auth.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, false
	}
	return user, true
}

func (h *DeletedResourcesHandler) authorizeInside(c *gin.Context, kind string, userID, orgID uuid.UUID, purge bool) bool {
	// Resolve the token against the tombstone's organization before using its RBAC subject.
	if status, detail := middleware.TokenOrgDenial(c, h.resolver, orgID); detail != "" {
		if status == http.StatusNotFound {
			writeDeletedLookupError(c, gorm.ErrRecordNotFound)
		} else {
			jsonapi.WriteError(c, status, http.StatusText(status), detail)
		}
		return false
	}
	ctx := c.Request.Context()
	var allowed bool
	var err error
	switch {
	case purge:
		allowed, err = h.permissions.IsOrgOwner(ctx, userID, orgID)
	case kind == deletedWorkspaces:
		allowed, err = h.permissions.CheckOrgManageWorkspaces(ctx, userID, orgID)
	default:
		allowed, err = h.permissions.CheckOrgManageProjects(ctx, userID, orgID)
	}
	if err != nil {
		apierror.Internal(c, "There was a problem checking recovery permissions.", err)
		return false
	}
	if !allowed {
		apierror.RefuseInOrganization(c, h.permissions, userID, orgID, "You do not have permission for this recovery operation.", "Deleted resource not found")
	}
	return allowed
}

type RestoreDeletedResourceRequest struct {
	Data *struct {
		Type       string `json:"type" binding:"required"`
		Attributes struct {
			Name           *string           `json:"name"`
			ProjectID      *string           `json:"project-id"`
			WorkspaceNames map[string]string `json:"workspace-names"`
		} `json:"attributes"`
	} `json:"data" binding:"required"`
}

func (r *RestoreDeletedResourceRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

func (h *DeletedResourcesHandler) action(kind string, purge bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, ok := h.caller(c, kind)
		if !ok {
			return
		}
		id := c.Param("id")
		var uuidID uuid.UUID
		if kind != deletedWorkspaces {
			var err error
			uuidID, err = uuid.Parse(id)
			if err != nil {
				writeDeletedLookupError(c, gorm.ErrRecordNotFound)
				return
			}
		}

		ctx := c.Request.Context()
		db := h.db.WithContext(ctx)
		rows := deletedRows(db, kind, !purge)
		if kind == deletedOrganizations {
			if admin, _ := h.admins.Check(c); admin == nil {
				rows = rows.Where("id IN (?)", ownedDeletedOrganizations(db, user.ID))
			}
		} else {
			// A live organization is required before any of its child actions can be taken.
			rows = rows.Where("organization_id IN (?)", db.Model(&models.Organization{}).Select("id"))
		}
		var row deletedResourceRow
		if err := rows.Where("id = ?", id).Take(&row).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) && !purge && kind != deletedOrganizations && personalRecoveryCaller(c) {
				err = deletedParentConflict(db, kind, id, user.ID)
				if errors.Is(err, repository.ErrRestoreParentDeleted) {
					writeRestoreError(c, kind, err)
					return
				}
			}
			writeDeletedLookupError(c, err)
			return
		}
		if kind != deletedOrganizations && !h.authorizeInside(c, kind, user.ID, row.OrganizationID, purge) {
			return
		}
		scope := audit.Scope{OrganizationID: &row.OrganizationID}
		var resourceType string
		switch kind {
		case deletedWorkspaces:
			resourceType, scope.WorkspaceID, scope.ProjectID = "workspace", &row.ID, row.ProjectID
		case deletedProjects:
			resourceType, scope.ProjectID = "project", &uuidID
		case deletedOrganizations:
			resourceType = "organization"
		}

		if purge {
			var removed bool
			var err error
			switch kind {
			case deletedWorkspaces:
				removed, err = h.workspaces.WithContext(ctx).Purge(id, true)
			case deletedProjects:
				removed, err = h.projects.WithContext(ctx).Purge(uuidID, true)
			case deletedOrganizations:
				removed, err = h.orgs.WithContext(ctx).Purge(uuidID, true)
			}
			if err == nil && !removed {
				err = gorm.ErrRecordNotFound
			}
			if err != nil {
				writeDeletedLookupError(c, err)
				return
			}
			h.record(c, "purge", resourceType, row, scope, map[string]any{"early": true})
			c.Status(http.StatusNoContent)
			return
		}

		var options repository.RestoreOptions
		if kind != deletedOrganizations {
			var ok bool
			options, ok = bindRestoreOptions(c, kind)
			if !ok {
				return
			}
		}
		var err error
		switch kind {
		case deletedWorkspaces:
			err = h.workspaces.WithContext(ctx).Restore(id, user.ID, options)
		case deletedProjects:
			err = h.projects.WithContext(ctx).Restore(uuidID, user.ID, options)
		case deletedOrganizations:
			err = h.orgs.WithContext(ctx).Restore(uuidID, user.ID)
		}
		if err != nil {
			writeRestoreError(c, kind, err)
			return
		}
		if options.Name != nil {
			row.Name = *options.Name
		}
		h.record(c, "restore", resourceType, row, scope, nil)
		jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[RestoredResourceAttributes]{
			ID: id, Type: resourceType + "s", Attributes: RestoredResourceAttributes{Name: row.Name},
			Relationships: restoredResourceRelationships(row.ProjectID),
		})
	}
}

// A caller who can restore the deleted organization can also be told to restore it first.
func deletedParentConflict(db *gorm.DB, kind, id string, userID uuid.UUID) error {
	parents := db.Unscoped().Model(&models.Organization{}).Select("id").
		Where("deleted_at IS NOT NULL AND id IN (?)", ownedDeletedOrganizations(db, userID))
	var row deletedResourceRow
	if err := deletedRows(db, kind, true).Select("id").Where("id = ? AND organization_id IN (?)", id, parents).Take(&row).Error; err != nil {
		return err
	}
	return fmt.Errorf("%w: restore the organization first", repository.ErrRestoreParentDeleted)
}

func bindRestoreOptions(c *gin.Context, kind string) (repository.RestoreOptions, bool) {
	var request RestoreDeletedResourceRequest
	present, ok := jsonapi.BindOptionalDocument(c, &request, kind)
	if !present || !ok {
		return repository.RestoreOptions{}, ok
	}
	attrs := request.Data.Attributes
	options := repository.RestoreOptions{Name: attrs.Name, WorkspaceNames: attrs.WorkspaceNames}
	if attrs.ProjectID != nil {
		projectID, err := uuid.Parse(*attrs.ProjectID)
		if kind != deletedWorkspaces || err != nil || projectID == uuid.Nil {
			jsonapi.WriteAttributeError(c, "Invalid project", "project-id", "Supply the workspace's original project ID.")
			return repository.RestoreOptions{}, false
		}
		options.ProjectID = &projectID
	}
	if attrs.WorkspaceNames != nil && kind != deletedProjects {
		jsonapi.WriteAttributeError(c, "Invalid workspace names", "workspace-names", "Supply workspace names when restoring a project.")
		return repository.RestoreOptions{}, false
	}
	return options, true
}

type RestoredResourceAttributes struct {
	Name string `json:"name"`
}

func restoredResourceRelationships(projectID *uuid.UUID) any {
	if projectID == nil {
		return nil
	}
	return map[string]jsonapi.Relationship{"project": jsonapi.ToOne(projectID.String(), "projects")}
}

func (h *DeletedResourcesHandler) record(c *gin.Context, action, resourceType string, row deletedResourceRow, scope audit.Scope, changes map[string]any) {
	event := audit.ResourceEvent(action, resourceType, row.ID, row.Name, changes, scope, audit.RequestMeta(c))
	if err := h.recorder.Record(c.Request.Context(), event); err != nil {
		audit.ReportWriteFailure(c.Request.Context(), action+" "+resourceType, err)
	}
}

func writeDeletedLookupError(c *gin.Context, err error) {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Deleted resource not found")
		return
	}
	apierror.Internal(c, "There was a problem accessing the deleted resource.", err)
}

func writeRestoreError(c *gin.Context, kind string, err error) {
	if apierror.TombstoneConflict(c, err) {
		return
	}
	var conflict *repository.RestoreConflict
	switch {
	case errors.Is(err, repository.ErrInvalidRestore):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid restore request", err.Error())
	case errors.As(err, &conflict) && len(conflict.WorkspaceNames) > 0:
		ids := make([]string, 0, len(conflict.WorkspaceNames))
		for id := range conflict.WorkspaceNames {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		details := make([]jsonapi.PointedDetail, 0, len(ids))
		for _, id := range ids {
			// Only a project restore takes workspace-names; a workspace restore renames through name.
			pointer := "/data/attributes/workspace-names/" + id
			if kind == deletedWorkspaces {
				pointer = "/data/attributes/name"
			}
			details = append(details, jsonapi.PointedDetail{
				Pointer: pointer,
				Detail:  fmt.Sprintf("Workspace %q (%s) needs a new name.", conflict.WorkspaceNames[id], id),
			})
		}
		jsonapi.WritePointedErrors(c, http.StatusConflict, "Workspace name in use", details...)
	case conflict != nil, errors.Is(err, repository.ErrRestoreParentDeleted), errors.Is(err, repository.ErrRestoreExpired):
		jsonapi.WriteError(c, http.StatusConflict, "Restore conflict", err.Error())
	default:
		writeDeletedLookupError(c, err)
	}
}
