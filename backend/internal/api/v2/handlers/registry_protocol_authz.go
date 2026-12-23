// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// AUD-123: the Terraform registry-protocol endpoints (`/v1/providers`, `/v1/modules`) are
// registered on the root engine with NO auth middleware, because genuinely-public providers
// must stay anonymously reachable for `terraform init`. That left every PRIVATE provider and
// (all) module readable and downloadable - binaries included - by any unauthenticated caller.
// These helpers gate the private artifacts per-resource: parse the optional Bearer token the
// Terraform CLI sends for a private registry, and require org membership.

// registryBearerToken returns the Bearer token from the Authorization header, or "" if absent
// or malformed. The `/v1` groups have no AuthMiddleware, so tokens are resolved here.
func registryBearerToken(c *gin.Context) string {
	parts := strings.SplitN(c.GetHeader("Authorization"), " ", 2)
	if len(parts) == 2 && parts[0] == "Bearer" {
		return strings.TrimSpace(parts[1])
	}
	return ""
}

// registryCaller resolves the (optional) authenticated user, or nil for an anonymous request.
// It prefers a user already established on the context (if some upstream middleware ran), then
// falls back to the Bearer token - the `/v1` groups have no AuthMiddleware, so the token path
// is the norm. It never writes a response.
func registryCaller(c *gin.Context, authService *auth.Service) *models.User {
	if user, err := authService.GetUserFromContext(c); err == nil && user != nil {
		return user
	}
	token := registryBearerToken(c)
	if token == "" {
		return nil
	}
	// The same authentication every other route uses, so an API token here carries its kind, its
	// organization and the subject it is judged as, and is held to them below.
	if err := authService.Authenticate(c, token); err != nil {
		return nil
	}
	user, err := authService.GetUserFromContext(c)
	if err != nil {
		return nil
	}
	return user
}

// authorizeRegistryRead gates a registry-protocol read/download of an org-owned artifact.
// A public artifact is always allowed. A private one requires a valid Bearer token whose user
// belongs to the owning org. On denial it answers as for an artifact that does not exist
// (writeRegistryMissing), or with 403 and the reason to a member whose token the organization
// refuses, and returns false; otherwise it returns true.
func authorizeRegistryRead(c *gin.Context, authService *auth.Service, orgRepo *repository.OrganizationRepository, orgResolver middleware.OrgResolver, orgID uuid.UUID, public bool) bool {
	if public {
		return true
	}
	user := registryCaller(c, authService)
	if user == nil {
		// A job's registry token (#933, D2) has no user: it reads its own organization's private
		// artifacts and nothing else.
		if registryJobTokenFor(c, orgID) {
			return true
		}
		writeRegistryMissing(c, authService)
		return false
	}
	inOrg, err := rbac.UserInOrg(c.Request.Context(), orgRepo, user.ID, orgID)
	if err != nil || !inOrg {
		writeRegistryMissing(c, authService)
		return false
	}
	switch status, detail := middleware.TokenOrgDenial(c, orgResolver, orgID); {
	case detail == "":
		return true
	case status == http.StatusNotFound:
		writeRegistryMissing(c, authService)
	default:
		jsonapi.WriteRegistryError(c, status, detail)
	}
	return false
}

// writeRegistryMissing is the one answer for an artifact that does not exist and for a private one
// the caller may not read, so neither its status nor its body confirms that a private artifact
// exists: 401 to a caller without a valid token, which is what makes a CLI ask for credentials,
// and 404 to any other.
func writeRegistryMissing(c *gin.Context, authService *auth.Service) {
	if registryCaller(c, authService) == nil {
		// A job's registry token authenticates without a user.
		if _, authenticated := c.Get("api_key"); !authenticated {
			jsonapi.WriteRegistryError(c, http.StatusUnauthorized, "authentication required for private registry")
			return
		}
	}
	jsonapi.WriteRegistryError(c, http.StatusNotFound, "Not found")
}

// registryAccessibleOrgs returns the organizations whose private artifacts the (optional) caller may
// list: the ones they belong to that their token may reach. It starts from the caller's own
// organizations, so a list costs the same however many others hold matching artifacts. An anonymous
// caller gets none.
func registryAccessibleOrgs(c *gin.Context, authService *auth.Service, orgRepo *repository.OrganizationRepository, orgResolver middleware.OrgResolver) ([]uuid.UUID, error) {
	user := registryCaller(c, authService)
	if user == nil {
		raw, _ := c.Get("api_key")
		if key, ok := raw.(*models.APIKey); ok && key.OrganizationID != nil && registryJobTokenFor(c, *key.OrganizationID) {
			return []uuid.UUID{*key.OrganizationID}, nil
		}
		return nil, nil
	}
	var candidates []uuid.UUID
	if bound, ok := c.Get("token_org_id"); ok {
		// A token bound to an organization reaches no other, and a team token acts as its team,
		// whether or not the user who created it still belongs to the organization.
		if id, ok := bound.(uuid.UUID); ok {
			candidates = append(candidates, id)
		}
	} else {
		orgs, err := orgRepo.ListByUser(user.ID)
		if err != nil {
			return nil, fmt.Errorf("listing the caller's organizations: %w", err)
		}
		for i := range orgs {
			candidates = append(candidates, orgs[i].ID)
		}
	}
	var accessible []uuid.UUID
	for _, id := range candidates {
		inOrg, err := rbac.UserInOrg(c.Request.Context(), orgRepo, user.ID, id)
		if err != nil {
			return nil, fmt.Errorf("checking the caller's membership of organization %s: %w", id, err)
		}
		if inOrg && middleware.TokenMayReachOrg(c, orgResolver, id) {
			accessible = append(accessible, id)
		}
	}
	return accessible, nil
}

// registryJobTokenFor reports whether the request authenticated with a job's registry token for
// orgID. registryCaller has already authenticated the Bearer token, so the key is on the context.
func registryJobTokenFor(c *gin.Context, orgID uuid.UUID) bool {
	raw, ok := c.Get("api_key")
	if !ok {
		return false
	}
	key, ok := raw.(*models.APIKey)
	return ok && apikey.IsJobRegistryTokenFor(key, orgID)
}
