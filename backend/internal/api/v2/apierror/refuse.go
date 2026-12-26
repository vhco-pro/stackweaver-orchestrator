// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package apierror

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
)

// Members tells who belongs to an organization, and which organization a project is in. *rbac.Service is one.
type Members interface {
	UserInOrg(ctx context.Context, userID, orgID uuid.UUID) (bool, error)
	OrgOfProject(ctx context.Context, projectID uuid.UUID) (uuid.UUID, error)
}

// InsideOrganization reports whether the caller is inside the organization, so that a refusal may say so: a
// member, or a token that the org wall let into it, also when its key acts as a team its user has left. It
// grants nothing.
func InsideOrganization(c *gin.Context, members Members, userID, orgID uuid.UUID) (bool, error) {
	if resolved, _ := c.Get("resolved_org_id"); resolved == orgID {
		return true, nil
	}
	return members.UserInOrg(c.Request.Context(), userID, orgID)
}

// InsideProjectOrganization is InsideOrganization for the organization of a project.
func InsideProjectOrganization(c *gin.Context, members Members, userID, projectID uuid.UUID) (bool, error) {
	orgID, err := members.OrgOfProject(c.Request.Context(), projectID)
	if err != nil {
		return false, err
	}
	return InsideOrganization(c, members, userID, orgID)
}

// RefuseInOrganization answers a caller who lacks the permission for an object of the organization. A
// caller inside it is told so: 403 with detail. To anyone else the object does not exist: 404 with missing,
// which is what the endpoint answers for an ID that names nothing.
func RefuseInOrganization(c *gin.Context, members Members, userID, orgID uuid.UUID, detail, missing string) {
	inside, err := InsideOrganization(c, members, userID, orgID)
	refuse(c, inside, err, detail, missing)
}

// RefuseInProject is RefuseInOrganization for an object that names its project alone.
func RefuseInProject(c *gin.Context, members Members, userID, projectID uuid.UUID, detail, missing string) {
	inside, err := InsideProjectOrganization(c, members, userID, projectID)
	refuse(c, inside, err, detail, missing)
}

func refuse(c *gin.Context, inside bool, err error, detail, missing string) {
	switch {
	case err != nil:
		Internal(c, "Failed to check permissions", err)
	case !inside:
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, missing)
	default:
		jsonapi.WriteError(c, http.StatusForbidden, jsonapi.TitleForbidden, detail)
	}
}
