// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/failure"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

// OrgResolver resolves the target organization of a request from its URL
// parameters. Each method takes the raw path-parameter string (the wall
// does not know whether a given id is a uuid or a prefixed string id) and
// returns the owning organization's uuid. It returns an error that wraps
// gorm.ErrRecordNotFound when the resource does not exist or the id is
// malformed, and any other error when the lookup itself failed. UserInOrg
// answers the membership question for user-bound tokens and JWT identities.
//
// The interface is intentionally one-method-per-resource so it can be faked
// in unit tests without a database - see org_wall_test.go.
type OrgResolver interface {
	ByOrgName(name string) (uuid.UUID, error)
	ByOrgMembershipID(id string) (uuid.UUID, error)
	ByProjectID(id string) (uuid.UUID, error)
	ByWorkspaceID(id string) (uuid.UUID, error)
	ByRunID(id string) (uuid.UUID, error)
	ByPreparationID(id string) (uuid.UUID, error)
	ByWorkItemID(id string) (uuid.UUID, error)
	ByIdentityBindingID(id string) (uuid.UUID, error)
	ByPullSecretID(id string) (uuid.UUID, error)
	ByRunImageID(id string) (uuid.UUID, error)
	ByRunTriggerID(id string) (uuid.UUID, error)
	ByNotificationConfigID(id string) (uuid.UUID, error)
	ByChangeRequestID(id string) (uuid.UUID, error)
	ByRunTaskID(id string) (uuid.UUID, error)
	ByTaskStageID(id string) (uuid.UUID, error)
	ByTaskResultID(id string) (uuid.UUID, error)
	ByTaskResultOutcomeID(id string) (uuid.UUID, error)
	ByConfigVersionID(id string) (uuid.UUID, error)
	ByStateVersionID(id string) (uuid.UUID, error)
	ByStateVersionOutputID(id string) (uuid.UUID, error)
	ByVariableID(id string) (uuid.UUID, error)
	ByVariableSetID(id string) (uuid.UUID, error)
	ByGitCredentialID(id string) (uuid.UUID, error)
	ByTeamID(id string) (uuid.UUID, error)
	ByTeamWorkspaceAccessID(id string) (uuid.UUID, error)
	ByTeamProjectAccessID(id string) (uuid.UUID, error)
	ByAgentPoolID(id string) (uuid.UUID, error)
	ByAuthTokenID(id string) (uuid.UUID, error)
	ByRunnerID(id string) (uuid.UUID, error)
	ByVCSConnectionID(id string) (uuid.UUID, error)
	ByOIDCConfigID(id string) (uuid.UUID, error)
	ByRegistryProviderID(id string) (uuid.UUID, error)
	ByAnsibleInventoryID(id string) (uuid.UUID, error)
	ByAnsibleHostID(id string) (uuid.UUID, error)
	ByAnsibleGroupID(id string) (uuid.UUID, error)
	ByAnsibleInventorySourceID(id string) (uuid.UUID, error)
	ByAnsibleCredentialID(id string) (uuid.UUID, error)
	ByAnsibleCredentialTypeID(id string) (uuid.UUID, error)
	ByAnsiblePlaybookID(id string) (uuid.UUID, error)
	ByAnsibleJobTemplateID(id string) (uuid.UUID, error)
	ByAnsibleJobTemplateVariableID(id string) (uuid.UUID, error)
	ByAnsibleJobID(id string) (uuid.UUID, error)
	ByAnsibleScheduleID(id string) (uuid.UUID, error)
	ByAnsibleWorkflowID(id string) (uuid.UUID, error)
	ByAnsibleWorkflowNodeID(id string) (uuid.UUID, error)
	ByAnsibleWorkflowEdgeID(id string) (uuid.UUID, error)
	ByAnsibleInventorySyncID(id string) (uuid.UUID, error)
	ByAnsibleNotificationTemplateID(id string) (uuid.UUID, error)
	ByAnsibleWorkflowJobID(id string) (uuid.UUID, error)
	ByAnsibleWorkflowNodeJobID(id string) (uuid.UUID, error)

	// UserInOrg reports whether the user is a member of the org (directly
	// or via a team). It is the membership boundary user-bound tokens and
	// JWT identities are held to.
	UserInOrg(userID, orgID uuid.UUID) (bool, error)

	// OrgDisallowsUserTokens reports whether the org has user_tokens_enabled
	// set to false (tfe_organization): user-bound api-keys are then denied
	// against the org's routes.
	OrgDisallowsUserTokens(orgID uuid.UUID) (bool, error)
	// UserIsOrgOwner reports whether the user is in the org's owners team - the anti-lockout
	// exemption from the user_tokens_enabled restriction.
	UserIsOrgOwner(userID, orgID uuid.UUID) (bool, error)

	// UserSeesTeamRecord reports whether the user may see the record with this id: whether they may know
	// the team that it is or belongs to, or, for a notification configuration of a workspace or a project,
	// whether they may read that. An error means that this could not be decided.
	UserSeesTeamRecord(ctx context.Context, userID uuid.UUID, record teamRecord, id string) (bool, error)
	// CheckTeamRecordReads makes the reads that decide UserSeesTeamRecord without a record, in an
	// organization of the user's own, and returns the error of one that failed.
	CheckTeamRecordReads(ctx context.Context, userID uuid.UUID, record teamRecord) error
}

// teamRecord is what the id of a concealed route names.
type teamRecord int

const noTeamRecord teamRecord = -1

const (
	recordTeam teamRecord = iota
	recordTeamWorkspaceAccess
	recordTeamProjectAccess
	recordNotificationConfig
)

// resolverFunc resolves the target org from a single path parameter value.
type resolverFunc func(r OrgResolver, paramValue string) (uuid.UUID, error)

// routeEntry classifies one gin route (keyed by its c.FullPath() pattern)
// for the org-resolution wall.
type routeEntry struct {
	// agnostic routes carry no single target org (own-token routes, global
	// reads, runner-agent control plane). They are explicitly whitelisted
	// to pass the wall; they are NOT a fail-closed default.
	agnostic bool
	// userBoundMutations further restricts an agnostic route: mutating
	// methods are denied to ORG-BOUND tokens. Used for POST /organizations -
	// org creation is a user-token capability (matching TFE), whatever the
	// level of the org token's scope.
	userBoundMutations bool
	// handlerScoped marks an agnostic route whose handler performs the token's authorization itself
	// (a launcher registration key on the runner-adjacent routes, or the platform-admin check on the
	// install-wide routes). The wall then does not impose a coarse scope level, so the handler's own
	// answer stands, including the 404 the platform routes give a non-administrator. The wall holds an
	// org-bound token to its scope's level on every other agnostic route outside the runner plane.
	handlerScoped bool
	// orgNameParam, when set, resolves the org by name from this path param.
	orgNameParam string
	// param + resolve resolve a RESOURCE_ID route: load the resource named
	// by `param` and chain to its org.
	param   string
	resolve resolverFunc
	// missing, when set, is the handler's detail for a resource that does not exist. The wall then
	// answers a missing resource, and one in an organization the token does not belong to, as the
	// handler answers one the caller may not read, so the three cannot be told apart.
	missing string
	// concealed marks a resource whose absence and policy denials share the same response.
	// Every refusal for one that exists is then answered as missing, so that an organization's
	// policy, such as turning user tokens off, does not tell an existing id from one that is not.
	concealed bool
	// record names the team record to check, or noTeamRecord when the handler checks the parent.
	record teamRecord
}

// OrgResolutionWall enforces tenant isolation for programmatic (api-key)
// tokens. It runs after AuthMiddleware on the /api/v2 group.
//
// For every api-key request it resolves the request's target organization
// (org-by-name for org-in-URL routes, or a resource load for resource-id
// routes) and authorizes it against the token's kind:
//
//   - org-bound token  → the target org MUST equal the token's bound org.
//   - user-bound token → the user MUST be a member of the target org.
//
// Routes are matched against a fail-closed registry: any api-key request to
// a route that is not classified is denied, so a newly added route cannot
// silently bypass the wall. JWT / session identities (no token_kind in
// context) pass straight through - the wall never widens or narrows their
// access; existing per-handler authorization continues to apply to them.
func OrgResolutionWall(resolver OrgResolver) gin.HandlerFunc {
	return func(c *gin.Context) {
		kindVal, isToken := c.Get("token_kind")
		if !isToken {
			// Not an api-key request (JWT, session, query-token, or
			// unauthenticated log-read). Out of scope for the token wall.
			c.Next()
			return
		}
		kind, _ := kindVal.(string)

		fullPath := c.FullPath()
		entry, classified := wallRegistry[fullPath]
		if !classified {
			// Fail-closed: an api-key token may not reach a route that has
			// not been explicitly classified.
			logger.Warnf("org-wall: denying api-key access to unclassified route %s %s", c.Request.Method, fullPath)
			denyWall(c, http.StatusForbidden, "this token may not access this endpoint")
			return
		}

		// A launcher token is a machine credential for the runner control plane. It carries the user
		// who registered the launcher for attribution only, so no other route judges it.
		if isLauncherToken(c) && !strings.HasPrefix(fullPath, runnerRoutePrefix) {
			logger.Warnf("org-wall: launcher token denied on %s %s", c.Request.Method, fullPath)
			denyWall(c, http.StatusForbidden, launcherTokenRefusal)
			return
		}

		// A job token is its job's, and a preparation hands it to the repository's own code. It is
		// refused before anything is looked up, so the answer says nothing about what exists.
		if kind == models.APIKeyKindJob && !strings.HasPrefix(fullPath, runnerRoutePrefix) {
			logger.Warnf("org-wall: job token denied on %s %s", c.Request.Method, fullPath)
			denyWall(c, http.StatusForbidden, "a job token may only reach the runner routes")
			return
		}

		if entry.agnostic {
			if entry.userBoundMutations && kind == models.APIKeyKindOrg &&
				c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
				logger.Warnf("org-wall: org-bound token denied mutation on user-bound-only route %s %s", c.Request.Method, fullPath)
				denyWall(c, http.StatusForbidden, "organization-scoped tokens cannot create organizations; use a user token")
				return
			}
			// The wall resolves no organization here, so the handler answers for the caller's
			// memberships and judges an organization key as the person who created it. The key's
			// scope still caps it, on the organization it is bound to: a key that grants no read
			// (launcher registration only) reads nothing, and a read key makes no mutating request.
			// The runner control plane and the routes that judge a registration key themselves are
			// left to their handlers.
			if kind == models.APIKeyKindOrg && !entry.handlerScoped && !strings.HasPrefix(fullPath, runnerRoutePrefix) {
				boundVal, _ := c.Get("token_org_id")
				if boundOrg, ok := boundVal.(uuid.UUID); ok && !scopeAllowsMethod(c, boundOrg) {
					logger.Warnf("org-wall: org-bound token scope denies %s on %s (org %s)", c.Request.Method, fullPath, boundOrg)
					denyWall(c, http.StatusForbidden, scopeDenied)
					return
				}
			}
			c.Next()
			return
		}

		var targetOrg uuid.UUID
		var err error
		if entry.orgNameParam != "" {
			targetOrg, err = resolver.ByOrgName(c.Param(entry.orgNameParam))
		} else {
			targetOrg, err = entry.resolve(resolver, c.Param(entry.param))
		}
		if entry.missing != "" {
			if !passesMissing(c, resolver, entry, kind, targetOrg, err) {
				return
			}
			c.Set("resolved_org_id", targetOrg)
			c.Next()
			return
		}
		if err != nil {
			denyUnresolved(c, err)
			return
		}
		if !authorizeResolvedOrg(c, resolver, kind, targetOrg, fullPath) {
			return
		}
		c.Next()
	}
}

const scopeDenied = "this token's scope does not permit this action"

// lookupFailedDetail is the 503 for a lookup that failed, which says nothing about the resource.
const lookupFailedDetail = "the resource could not be looked up; try again"

// membershipUnverified and policyUnverified are resolvedOrgDenial's reasons for a read that failed.
// policyUnverified refuses a member of the organization, membershipUnverified an identity that may be
// outside it.
const (
	membershipUnverified = "unable to verify your membership of this organization"
	policyUnverified     = "unable to verify this organization's token policy"
)

// passesMissing decides a request to a route that answers a refusal as a missing resource (entry.missing).
// lookup is the error of resolving targetOrg. It answers a refusal and returns false.
//
// A read error can return 503 so clients do not treat an unverified resource as deleted. For concealed
// team records the wall also checks the caller's own visibility reads before answering "missing".
// For concealed projects and workspaces the handler checks visibility. A token policy read can fail
// before the handler runs and return 503, while a missing parent can still return 404.
func passesMissing(c *gin.Context, resolver OrgResolver, entry routeEntry, kind string, targetOrg uuid.UUID, lookup error) bool {
	checksTeamRecord := entry.concealed && entry.record != noTeamRecord
	// A token whose scope does not allow the method is refused for that first, on any resource.
	boundVal, _ := c.Get("token_org_id")
	if boundOrg, ok := boundVal.(uuid.UUID); ok && kind == models.APIKeyKindOrg && !scopeAllowsMethod(c, boundOrg) {
		if entry.concealed && !checksTeamRecord {
			denyWall(c, http.StatusNotFound, entry.missing)
		} else {
			denyWall(c, http.StatusForbidden, scopeDenied)
		}
		return false
	}
	if lookup != nil && !namesNoRecord(lookup) {
		denyUnresolved(c, lookup)
		return false
	}
	undecided := func(err error) bool {
		logger.Errorf("org-wall: deciding whether the caller sees what %s %s names: %s", c.Request.Method, c.FullPath(), failure.Class(err))
		denyWall(c, http.StatusServiceUnavailable, lookupFailedDetail)
		return false
	}
	userVal, _ := c.Get("user_id")
	userID, _ := userVal.(uuid.UUID)
	missing := func() bool {
		if kind == models.APIKeyKindUser {
			if _, err := resolver.UserInOrg(userID, uuid.Nil); err != nil {
				return undecided(err)
			}
			if checksTeamRecord {
				if err := resolver.CheckTeamRecordReads(c.Request.Context(), userID, entry.record); err != nil {
					return undecided(err)
				}
			}
		}
		denyWall(c, http.StatusNotFound, entry.missing)
		return false
	}
	if lookup != nil {
		return missing()
	}
	member, err := tokenBelongsTo(c, resolver, kind, targetOrg)
	if err != nil {
		return undecided(err)
	}
	if !member {
		return missing()
	}
	detail := resolvedOrgDenial(c, resolver, kind, targetOrg, c.FullPath())
	if !entry.concealed {
		if detail != "" {
			denyWall(c, denialStatus(detail), detail)
		}
		return detail == ""
	}
	sees := true
	if checksTeamRecord && kind == models.APIKeyKindUser {
		if sees, err = resolver.UserSeesTeamRecord(c.Request.Context(), userID, entry.record, c.Param(entry.param)); err != nil && !namesNoRecord(err) {
			return undecided(err)
		}
	}
	switch {
	case detail == "":
		return true // the handler answers what the caller may not see
	case sees && (detail == policyUnverified || detail == membershipUnverified):
		// Team record visibility was checked above. For other records, keep the 503 on read errors.
		denyWall(c, http.StatusServiceUnavailable, lookupFailedDetail)
		return false
	}
	logger.Warnf("org-wall: refusal on %s answered as missing: %s", c.FullPath(), detail)
	return missing()
}

// tokenBelongsTo reports whether orgID is the organization the token is bound to or, for a user's token,
// one the user is a member of. What the token may do there is resolvedOrgDenial's to decide.
func tokenBelongsTo(c *gin.Context, resolver OrgResolver, kind string, orgID uuid.UUID) (bool, error) {
	switch kind {
	case models.APIKeyKindOrg:
		boundVal, _ := c.Get("token_org_id")
		boundOrg, ok := boundVal.(uuid.UUID)
		return ok && boundOrg == orgID, nil
	case models.APIKeyKindUser:
		userVal, _ := c.Get("user_id")
		userID, ok := userVal.(uuid.UUID)
		if !ok {
			return false, nil
		}
		return resolver.UserInOrg(userID, orgID)
	default:
		return resolvedOrgDenial(c, resolver, kind, orgID, c.FullPath()) == "", nil
	}
}

// AuthorizeBodyResolvedOrg applies the same per-kind authorization the wall performs,
// to a target organization the HANDLER resolved for itself.
//
// It exists for routes classified agnostic() because their target org is carried in the
// request body or a query filter rather than the URL, which the wall reads path params
// from and therefore cannot resolve. Those routes skip the wall entirely - both the
// org-binding comparison and scopeAllowsMethod - so without this call the handler's
// own RBAC check is the ONLY authorization, and RBAC answers "may this user do this?"
// rather than "may this token do this?". An org-bound token then reaches every
// organization its human owner belongs to (#806).
//
// Call it once the handler knows which resource the request targets, and BEFORE the
// handler's RBAC check. It writes the error response and returns false when the caller
// is not entitled; a true return means the caller may proceed to the normal per-user
// authorization.
//
// resolve is invoked only for api-key identities, so the org lookup costs nothing on the
// browser path. Pass one of the OrgResolver's By*ID methods, which is the same chain the
// wall would have walked had the id been in the URL. A resolve error is answered as
// the wall answers it: see denyUnresolved.
//
// Non-token identities (JWT, session) return true untouched: the wall never governs
// them and this helper must not start.
func AuthorizeBodyResolvedOrg(c *gin.Context, resolver OrgResolver, resolve func(OrgResolver) (uuid.UUID, error)) bool {
	kindVal, isToken := c.Get("token_kind")
	if !isToken {
		return true
	}
	kind, _ := kindVal.(string)

	if resolver == nil {
		// Fail closed. A handler wired without a resolver cannot authorize a token,
		// and silently allowing it would reintroduce exactly the gap this closes.
		logger.Warnf("org-wall: no resolver wired for %s %s - denying api-key access", c.Request.Method, c.FullPath())
		denyWall(c, http.StatusForbidden, "this token may not access this endpoint")
		return false
	}

	targetOrg, err := resolve(resolver)
	if err != nil {
		denyUnresolved(c, err)
		return false
	}
	return authorizeResolvedOrg(c, resolver, kind, targetOrg, c.FullPath())
}

// denyUnresolved answers a request whose target organization could not be resolved. A resource that does
// not exist is a 404 rather than a 403, so the wall does not disclose the resources of other tenants. A
// lookup that failed says nothing about the resource and is a 503: Terraform drops a resource from its
// state on a 404, so a short database failure must not look like one.
func denyUnresolved(c *gin.Context, err error) {
	if namesNoRecord(err) {
		ResourceNotFound(c)
		return
	}
	logger.Errorf("org-wall: looking up the organization of %s %s: %s", c.Request.Method, c.FullPath(), failure.Class(err))
	denyWall(c, http.StatusServiceUnavailable, lookupFailedDetail)
}

// namesNoRecord reports whether a lookup failed because its id matches no record: none was found, or
// PostgreSQL cannot read the id as the column's type (22P02) or as text at all (22021).
func namesNoRecord(err error) bool {
	var pgErr *pgconn.PgError
	return errors.Is(err, gorm.ErrRecordNotFound) ||
		errors.As(err, &pgErr) && (pgErr.Code == "22P02" || pgErr.Code == "22021")
}

// authorizeResolvedOrg authorizes an already-resolved target org against the request's
// api-key identity, by token kind:
//
//   - org-bound token  → the target org MUST equal the token's bound org, and the
//     token's scope must permit the request's method. Another org is answered as absent;
//     there is deliberately no fallback to the key owner's RBAC, which is exactly the
//     escalation authorizeQueueDepth documents having fixed for one route.
//   - user-bound token → the user MUST be a member of the target org, subject to the
//     org's user_tokens_enabled policy with the owner anti-lockout carve-out.
//
// It writes the error response and returns false on denial. On success it caches the
// org as resolved_org_id for downstream handlers.
func authorizeResolvedOrg(c *gin.Context, resolver OrgResolver, kind string, targetOrg uuid.UUID, fullPath string) bool {
	if detail := resolvedOrgDenial(c, resolver, kind, targetOrg, fullPath); detail != "" {
		denyWall(c, denialStatus(detail), detail)
		return false
	}
	// Cache the resolved org for downstream handlers.
	c.Set("resolved_org_id", targetOrg)
	return true
}

// TokenMayReachOrg reports whether the request's api-key identity may reach orgID, by the rules
// the wall applies to every resolved organization, without writing a response. A request that is
// not authenticated by an api key is out of the wall's scope and is reported true. It is for
// routes outside the /api/v2 wall that accept a token, such as the registry protocol, and for
// filtering a listing across organizations.
func TokenMayReachOrg(c *gin.Context, resolver OrgResolver, orgID uuid.UUID) bool {
	_, detail := TokenOrgDenial(c, resolver, orgID)
	return detail == ""
}

// TokenOrgDenial is TokenMayReachOrg with the wall's answer: the status and the reason it refuses the
// request's api-key identity orgID with, and an empty reason when it does not. A 404 means that the
// identity is outside the organization.
func TokenOrgDenial(c *gin.Context, resolver OrgResolver, orgID uuid.UUID) (status int, detail string) {
	kindVal, isToken := c.Get("token_kind")
	if !isToken {
		return http.StatusOK, ""
	}
	if resolver == nil {
		return http.StatusForbidden, "this token may not access this endpoint"
	}
	kind, _ := kindVal.(string)
	if detail = resolvedOrgDenial(c, resolver, kind, orgID, c.FullPath()); detail == "" {
		return http.StatusOK, ""
	}
	return denialStatus(detail), detail
}

// denialStatus is the status the wall refuses with for a reason of resolvedOrgDenial.
func denialStatus(detail string) int {
	if detail == outsideOrgDetail {
		return http.StatusNotFound
	}
	return http.StatusForbidden
}

// outsideOrgDetail is the 404 for a resource or organization that does not exist, and for one that
// belongs to an organization the identity is not in. The two answers are the same, so a token learns
// nothing about other organizations. An identity of the organization that lacks scope, or that its
// token policy refuses, gets a 403 with the reason.
const outsideOrgDetail = "resource not found"

// ResourceNotFound answers a missing resource or one the caller cannot read with the wall's 404.
func ResourceNotFound(c *gin.Context) {
	denyWall(c, http.StatusNotFound, outsideOrgDetail)
}

// runnerRoutePrefix is the runner control plane, the only routes a launcher token works on.
const runnerRoutePrefix = "/api/v2/runner/"

const launcherTokenRefusal = "a launcher token may only be used on the runner routes"

// isLauncherToken reports whether the request's api key holds launcher scopes and nothing else
// (apikey.Service.CreateRunnerToken).
func isLauncherToken(c *gin.Context) bool {
	raw, _ := c.Get("api_key")
	key, ok := raw.(*models.APIKey)
	return ok && key != nil && key.IsLauncherToken()
}

// resolvedOrgDenial is the wall's decision for a resolved org: "" when the identity may reach it,
// otherwise the reason it may not.
func resolvedOrgDenial(c *gin.Context, resolver OrgResolver, kind string, targetOrg uuid.UUID, fullPath string) string {
	// The wall refuses a launcher token before it resolves anything. A route outside the wall asks here
	// after it found the resource, so any other answer than an absent resource's would confirm it.
	if isLauncherToken(c) && !strings.HasPrefix(fullPath, runnerRoutePrefix) {
		return outsideOrgDetail
	}
	switch kind {
	case models.APIKeyKindStateRecovery:
		raw, _ := c.Get("api_key")
		key, _ := raw.(*models.APIKey)
		p, ok := apikey.ParseStateRecoveryPrincipal(key)
		if !ok || p.OrganizationID != targetOrg {
			return outsideOrgDetail
		}
		if strings.HasPrefix(fullPath, "/api/v2/workspaces/:id") && c.Param("id") != p.WorkspaceID {
			return outsideOrgDetail
		}
	case models.APIKeyKindOrg:
		boundVal, ok := c.Get("token_org_id")
		boundOrg, _ := boundVal.(uuid.UUID)
		if !ok || boundOrg != targetOrg {
			logger.Warnf("org-wall: org-bound token (org %s) blocked from org %s on %s", boundOrg, targetOrg, fullPath)
			return outsideOrgDetail
		}
		// Token-side scope enforcement: a read-only token may not perform
		// a mutating request even within its own org. A project/team-scoped
		// token is held here to its scope's level only; which resources it
		// reaches is decided by the handlers' permission checks, which judge
		// it as its project or team (the wall cannot match the resource to
		// the scoped project/team here).
		if !scopeAllowsMethod(c, targetOrg) {
			logger.Warnf("org-wall: org-bound token scope denies %s on %s (org %s)", c.Request.Method, fullPath, targetOrg)
			return scopeDenied
		}
	case models.APIKeyKindUser:
		userVal, ok := c.Get("user_id")
		userID, _ := userVal.(uuid.UUID)
		if !ok {
			return "token is not associated with a user"
		}
		member, memberErr := resolver.UserInOrg(userID, targetOrg)
		if memberErr != nil {
			logger.Warnf("org-wall: membership lookup failed for user %s in org %s on %s: %s", userID, targetOrg, fullPath, failure.Class(memberErr))
			return membershipUnverified
		}
		if !member {
			logger.Warnf("org-wall: user-bound token (user %s) blocked from org %s on %s", userID, targetOrg, fullPath)
			return outsideOrgDetail
		}
		// tfe_organization user_tokens_enabled: an org may disable user-bound
		// tokens entirely. Org owners stay exempt (anti-lockout - without an
		// org token yet, a locked org would be unrecoverable). Fail closed on
		// lookup errors, consistent with the wall's posture.
		restricted, restrictErr := resolver.OrgDisallowsUserTokens(targetOrg)
		if namesNoRecord(restrictErr) {
			return outsideOrgDetail
		}
		if restrictErr != nil {
			logger.Warnf("org-wall: user-tokens policy lookup failed for org %s on %s: %s", targetOrg, fullPath, failure.Class(restrictErr))
			return policyUnverified
		}
		if restricted {
			owner, ownerErr := resolver.UserIsOrgOwner(userID, targetOrg)
			if ownerErr != nil {
				logger.Warnf("org-wall: owner lookup failed for user %s in org %s on %s: %s", userID, targetOrg, fullPath, failure.Class(ownerErr))
				return policyUnverified
			}
			if !owner {
				logger.Warnf("org-wall: user-bound token (user %s) denied - user tokens disabled for org %s on %s", userID, targetOrg, fullPath)
				return "user tokens are disabled for this organization"
			}
		}
	default:
		return "unrecognized token kind"
	}
	return ""
}

// AuthorizeTokenOrgAdmin holds an api-key caller to admin scope on orgID, whatever the request's
// method. It is for connecting an organization to a VCS provider, which starts with reads that hand
// out something a later request accepts as authority to make the change, the signed state a VCS
// installation callback takes: the wall asks only read scope of a GET, so without this a narrower
// token could obtain what the change takes.
//
// An org-bound token passes only when it is bound to orgID and holds the admin level for the
// organization itself (or is unrestricted). A token scoped only to projects or teams does not and is
// refused. The key owner's permissions are never consulted to let a refused token through: the caller
// must not fall back on them.
//
// check is the permission check that allows the change. A token refused here is put to it as well, so
// that a refusal only for the key's level is logged as every other one is (rbac.RequestKey). Its
// answer is not used.
//
// A user-bound token acts as its owner and carries no scopes, so it passes here and the
// handler's own permission check decides. Non-token identities (JWT, session) pass untouched.
//
// Call it once the organization is known and before the handler's permission check. It writes
// the error response and returns false when the token may not proceed.
func AuthorizeTokenOrgAdmin(c *gin.Context, orgID uuid.UUID, check func(context.Context) (bool, error)) bool {
	kindVal, isToken := c.Get("token_kind")
	if !isToken {
		return true
	}
	if kind, _ := kindVal.(string); kind != models.APIKeyKindOrg {
		return true
	}
	boundVal, _ := c.Get("token_org_id")
	if boundOrg, ok := boundVal.(uuid.UUID); !ok || boundOrg != orgID {
		denyWall(c, http.StatusNotFound, outsideOrgDetail)
		return false
	}
	raw, _ := c.Get("api_key")
	if key, ok := raw.(*models.APIKey); ok && holdsOrgAdmin(key) {
		return true
	}
	logger.Warnf("org-wall: org-bound token scope denies administration of org %s via %s %s", orgID, c.Request.Method, c.FullPath())
	_, _ = check(rbac.AsChange(c.Request.Context()))
	denyWall(c, http.StatusForbidden, scopeDenied)
	return false
}

// holdsOrgAdmin reports whether key holds the admin level for its organization itself, not for a team
// or a project: it is unrestricted, or an organization scope of it names admin.
func holdsOrgAdmin(key *models.APIKey) bool {
	level := rbac.KeyLevel(key)
	if level == rbac.LevelUnrestricted {
		return true
	}
	return rbac.LevelReaches(level, "admin") && hasOrgScope(key)
}

func hasOrgScope(key *models.APIKey) bool {
	checker, err := apikey.NewScopeChecker([]string(key.Scopes))
	return err == nil && len(checker.GetScopedOrganizations()) > 0
}

// scopeAllowsMethod reports whether the org-bound token in context may perform
// the current request's HTTP method within targetOrg (the token has already been
// confirmed bound to targetOrg by the caller). It enforces the token's coarse
// scope level and, per AUD-042, fails closed for mutating methods when it cannot
// affirmatively authorize the request.
//
// A mutating method takes the write level of rbac.KeyLevel, the level the permission checks judge
// the token by; a token that names none, malformed scopes included, makes no change. Which resources
// a project or team token reaches is left to the handlers, which judge it as its project or team
// (rbac.Subject), never as its owner. A read is held to the scopes only where they say something
// about reading: an org-level scope for targetOrg, or else a project or team scope, must name a level.
func scopeAllowsMethod(c *gin.Context, targetOrg uuid.UUID) bool {
	return scopeAllowsLevel(c, targetOrg, apikey.CoarseLevelForMethod(c.Request.Method))
}

// TokenMayWriteOrg reports whether the wall would let the request's api-key identity make a
// mutating request in orgID, without writing a response. A response's permission flags answer
// with it alongside the handler's permission check, so a token whose scope caps it at read is not
// advertised a write the wall refuses. Identities the wall does not cap by scope (sessions, user
// tokens) are reported true and left to the handler's check.
func TokenMayWriteOrg(c *gin.Context, orgID uuid.UUID) bool {
	kindVal, isToken := c.Get("token_kind")
	if !isToken {
		return true
	}
	if kind, _ := kindVal.(string); kind != models.APIKeyKindOrg {
		return true
	}
	boundVal, _ := c.Get("token_org_id")
	if boundOrg, ok := boundVal.(uuid.UUID); !ok || boundOrg != orgID {
		return false
	}
	return scopeAllowsLevel(c, orgID, "write")
}

// TokenHoldsOrgAdmin reports whether the request's api-key identity holds the admin level of the
// scope it is judged by in orgID, without writing a response. It is for a handler that hands out
// or revokes a credential of the whole organization or a whole team (the organization token, the
// audit trail token, a team token), so a key never manages a credential stronger than the scope
// it acts under. It accepts: an organization-level admin scope (or an unrestricted key) on the
// bound organization, which is how an owner's admin key and the organization token itself hold
// it; and a team authentication token (IsTeamToken) whose own team scope is admin, which is how
// the owners team token holds it. The owners-team restriction is the handler's own owner check;
// this function only gates the level. A project-scoped key, a read or write organization key, or
// a team-scoped key that is not a team authentication token never holds it. Identities the wall
// does not cap by scope (sessions, user tokens) are reported true and left to the handler's
// check.
func TokenHoldsOrgAdmin(c *gin.Context, orgID uuid.UUID) bool {
	kindVal, isToken := c.Get("token_kind")
	if !isToken {
		return true
	}
	if kind, _ := kindVal.(string); kind != models.APIKeyKindOrg {
		return true
	}
	boundVal, _ := c.Get("token_org_id")
	if boundOrg, ok := boundVal.(uuid.UUID); !ok || boundOrg != orgID {
		return false
	}
	raw, _ := c.Get("api_key")
	key, ok := raw.(*models.APIKey)
	if !ok {
		return false
	}
	// Without an organization scope the key is judged as a team or a project. Only a team
	// authentication token holds the admin level here, and only on its own team, so an admin
	// scope on an unrelated project or team cannot stand in for it.
	return holdsOrgAdmin(key) || key.IsTeamToken && key.TeamID != nil && rbac.LevelReaches(rbac.KeyLevel(key), "admin")
}

// scopeAllowsLevel is scopeAllowsMethod for a coarse level ("read", "write" or "admin").
func scopeAllowsLevel(c *gin.Context, targetOrg uuid.UUID, required string) bool {
	apiKeyVal, ok := c.Get("api_key")
	if !ok {
		return true
	}
	apiKey, ok := apiKeyVal.(*models.APIKey)
	if !ok {
		return true
	}
	// A change takes the level the permission checks judge the key by, so the wall never takes from one
	// of its scopes what they judge by another.
	if required != "read" {
		return rbac.LevelReaches(rbac.KeyLevel(apiKey), required)
	}
	checker, err := apikey.NewScopeChecker([]string(apiKey.Scopes))
	if err != nil || checker.IsUnrestricted() {
		return true
	}
	granted, hasOrgScope := checker.GrantsOrgLevel(targetOrg, required)
	if hasOrgScope {
		return granted
	}
	// No org-level scope for targetOrg. A token scoped to a project or a team is judged by
	// the handler's permission checks as that project or team, never as its owner
	// (rbac.Subject, set by the auth middleware); here it is held only to its scope's level.
	if len(checker.GetScopedProjects()) > 0 || len(checker.GetScopedTeams()) > 0 {
		return checker.GrantsScopedLevel(required)
	}
	return true
}

func denyWall(c *gin.Context, status int, detail string) {
	jsonapi.AbortError(c, status, http.StatusText(status), detail)
}
