// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

// fakeResolver implements OrgResolver for the wall tests without a database.
// Every By* method returns org/err; UserInOrg returns member/memberErr.
type fakeResolver struct {
	org       uuid.UUID
	err       error
	member    bool
	memberErr error
	// tfe_organization user_tokens_enabled policy knobs.
	userTokensOff bool
	orgOwner      bool
	// Whether the user sees the team the request names something of.
	seesTeam  bool
	seesErr   error
	readsOK   bool // the reads without a record succeed although seesErr is set
	policyErr error
	ownerErr  error
}

func (f *fakeResolver) resolve() (uuid.UUID, error) { return f.org, f.err }

func (f *fakeResolver) ByOrgName(string) (uuid.UUID, error)                  { return f.resolve() }
func (f *fakeResolver) ByOrgMembershipID(string) (uuid.UUID, error)          { return f.resolve() }
func (f *fakeResolver) ByProjectID(string) (uuid.UUID, error)                { return f.resolve() }
func (f *fakeResolver) ByWorkspaceID(string) (uuid.UUID, error)              { return f.resolve() }
func (f *fakeResolver) ByRunID(string) (uuid.UUID, error)                    { return f.resolve() }
func (f *fakeResolver) ByPreparationID(string) (uuid.UUID, error)            { return f.resolve() }
func (f *fakeResolver) ByRunTriggerID(string) (uuid.UUID, error)             { return f.resolve() }
func (f *fakeResolver) ByNotificationConfigID(string) (uuid.UUID, error)     { return f.resolve() }
func (f *fakeResolver) ByChangeRequestID(string) (uuid.UUID, error)          { return f.resolve() }
func (f *fakeResolver) ByRunTaskID(string) (uuid.UUID, error)                { return f.resolve() }
func (f *fakeResolver) ByAuthTokenID(string) (uuid.UUID, error)              { return f.resolve() }
func (f *fakeResolver) ByTaskStageID(string) (uuid.UUID, error)              { return f.resolve() }
func (f *fakeResolver) ByTaskResultID(string) (uuid.UUID, error)             { return f.resolve() }
func (f *fakeResolver) ByTaskResultOutcomeID(string) (uuid.UUID, error)      { return f.resolve() }
func (f *fakeResolver) ByConfigVersionID(string) (uuid.UUID, error)          { return f.resolve() }
func (f *fakeResolver) ByStateVersionID(string) (uuid.UUID, error)           { return f.resolve() }
func (f *fakeResolver) ByStateVersionOutputID(string) (uuid.UUID, error)     { return f.resolve() }
func (f *fakeResolver) ByVariableID(string) (uuid.UUID, error)               { return f.resolve() }
func (f *fakeResolver) ByVariableSetID(string) (uuid.UUID, error)            { return f.resolve() }
func (f *fakeResolver) ByGitCredentialID(string) (uuid.UUID, error)          { return f.resolve() }
func (f *fakeResolver) ByTeamID(string) (uuid.UUID, error)                   { return f.resolve() }
func (f *fakeResolver) ByTeamWorkspaceAccessID(string) (uuid.UUID, error)    { return f.resolve() }
func (f *fakeResolver) ByTeamProjectAccessID(string) (uuid.UUID, error)      { return f.resolve() }
func (f *fakeResolver) ByAgentPoolID(string) (uuid.UUID, error)              { return f.resolve() }
func (f *fakeResolver) ByRunnerID(string) (uuid.UUID, error)                 { return f.resolve() }
func (f *fakeResolver) ByVCSConnectionID(string) (uuid.UUID, error)          { return f.resolve() }
func (f *fakeResolver) ByOIDCConfigID(string) (uuid.UUID, error)             { return f.resolve() }
func (f *fakeResolver) ByRegistryProviderID(string) (uuid.UUID, error)       { return f.resolve() }
func (f *fakeResolver) ByAnsibleInventoryID(string) (uuid.UUID, error)       { return f.resolve() }
func (f *fakeResolver) ByAnsibleHostID(string) (uuid.UUID, error)            { return f.resolve() }
func (f *fakeResolver) ByAnsibleGroupID(string) (uuid.UUID, error)           { return f.resolve() }
func (f *fakeResolver) ByAnsibleInventorySourceID(string) (uuid.UUID, error) { return f.resolve() }
func (f *fakeResolver) ByAnsibleCredentialID(string) (uuid.UUID, error)      { return f.resolve() }
func (f *fakeResolver) ByAnsibleCredentialTypeID(string) (uuid.UUID, error)  { return f.resolve() }
func (f *fakeResolver) ByAnsiblePlaybookID(string) (uuid.UUID, error)        { return f.resolve() }
func (f *fakeResolver) ByAnsibleJobTemplateID(string) (uuid.UUID, error)     { return f.resolve() }
func (f *fakeResolver) ByAnsibleJobTemplateVariableID(string) (uuid.UUID, error) {
	return f.resolve()
}

func (f *fakeResolver) ByAnsibleJobID(string) (uuid.UUID, error) { return f.resolve() }

func (f *fakeResolver) ByWorkItemID(string) (uuid.UUID, error) { return f.resolve() }

func (f *fakeResolver) ByIdentityBindingID(string) (uuid.UUID, error) { return f.resolve() }
func (f *fakeResolver) ByPullSecretID(string) (uuid.UUID, error)      { return f.resolve() }
func (f *fakeResolver) ByRunImageID(string) (uuid.UUID, error)        { return f.resolve() }

func (f *fakeResolver) ByAnsibleScheduleID(string) (uuid.UUID, error) { return f.resolve() }

func (f *fakeResolver) ByAnsibleWorkflowID(string) (uuid.UUID, error) { return f.resolve() }

func (f *fakeResolver) ByAnsibleWorkflowNodeID(string) (uuid.UUID, error) { return f.resolve() }

func (f *fakeResolver) ByAnsibleWorkflowEdgeID(string) (uuid.UUID, error) { return f.resolve() }

func (f *fakeResolver) ByAnsibleInventorySyncID(string) (uuid.UUID, error) { return f.resolve() }

func (f *fakeResolver) ByAnsibleNotificationTemplateID(string) (uuid.UUID, error) { return f.resolve() }

func (f *fakeResolver) ByAnsibleWorkflowJobID(string) (uuid.UUID, error) { return f.resolve() }

func (f *fakeResolver) ByAnsibleWorkflowNodeJobID(string) (uuid.UUID, error) { return f.resolve() }

func (f *fakeResolver) UserInOrg(uuid.UUID, uuid.UUID) (bool, error) {
	return f.member, f.memberErr
}

func (f *fakeResolver) OrgDisallowsUserTokens(uuid.UUID) (bool, error) {
	return f.userTokensOff, f.policyErr
}

func (f *fakeResolver) UserSeesTeamRecord(context.Context, uuid.UUID, teamRecord, string) (bool, error) {
	return f.seesTeam, f.seesErr
}

func (f *fakeResolver) CheckTeamRecordReads(context.Context, uuid.UUID, teamRecord) error {
	if f.readsOK {
		return nil
	}
	return f.seesErr
}

func (f *fakeResolver) UserIsOrgOwner(uuid.UUID, uuid.UUID) (bool, error) {
	return f.orgOwner, f.ownerErr
}

// wallTestCase configures one request through the wall.
type wallTestCase struct {
	// route registered on the engine (must match a wallRegistry key, except
	// for the unclassified case).
	route string
	// reqPath is the concrete request path that matches route.
	reqPath string
	// method defaults to GET when empty.
	method string
	// preset values placed in context before the wall runs.
	tokenKind  string // empty => no token_kind (JWT/session)
	tokenOrgID *uuid.UUID
	userID     *uuid.UUID
	apiKey     *models.APIKey
	resolver   *fakeResolver
	wantStatus int
}

func runWall(t *testing.T, tc wallTestCase) int {
	t.Helper()
	gin.SetMode(gin.TestMode)
	engine := gin.New()

	// Seed context the way AuthMiddleware would, then run the wall.
	engine.Use(func(c *gin.Context) {
		if tc.tokenKind != "" {
			c.Set("token_kind", tc.tokenKind)
		}
		if tc.tokenOrgID != nil {
			c.Set("token_org_id", *tc.tokenOrgID)
		}
		if tc.userID != nil {
			c.Set("user_id", *tc.userID)
		}
		if tc.apiKey != nil {
			c.Set("api_key", tc.apiKey)
		}
		c.Next()
	})
	engine.Use(OrgResolutionWall(tc.resolver))
	handler := func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	}
	method := tc.method
	if method == "" {
		method = http.MethodGet
	}
	engine.Handle(method, tc.route, handler)

	w := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), method, tc.reqPath, nil)
	engine.ServeHTTP(w, req)
	return w.Code
}

func TestOrgWall_JWTPassesThrough(t *testing.T) {
	// No token_kind => JWT/session identity; the wall must not interfere
	// even on an unclassified route.
	code := runWall(t, wallTestCase{
		route:      "/api/v2/anything",
		reqPath:    "/api/v2/anything",
		resolver:   &fakeResolver{},
		wantStatus: http.StatusOK,
	})
	if code != http.StatusOK {
		t.Fatalf("JWT request: got %d, want 200", code)
	}
}

func TestOrgWall_UnclassifiedRouteDeniesToken(t *testing.T) {
	code := runWall(t, wallTestCase{
		route:      "/api/v2/unclassified",
		reqPath:    "/api/v2/unclassified",
		tokenKind:  models.APIKeyKindOrg,
		resolver:   &fakeResolver{},
		wantStatus: http.StatusForbidden,
	})
	if code != http.StatusForbidden {
		t.Fatalf("unclassified route: got %d, want 403", code)
	}
}

func TestOrgWall_AgnosticRoutePasses(t *testing.T) {
	code := runWall(t, wallTestCase{
		route:      "/api/v2/ping",
		reqPath:    "/api/v2/ping",
		tokenKind:  models.APIKeyKindOrg,
		resolver:   &fakeResolver{},
		wantStatus: http.StatusOK,
	})
	if code != http.StatusOK {
		t.Fatalf("agnostic route: got %d, want 200", code)
	}
}

func TestOrgWall_OrgBoundSameOrgAllows(t *testing.T) {
	org := uuid.New()
	code := runWall(t, wallTestCase{
		route:      "/api/v2/workspaces/:id",
		reqPath:    "/api/v2/workspaces/ws-123",
		tokenKind:  models.APIKeyKindOrg,
		tokenOrgID: &org,
		resolver:   &fakeResolver{org: org},
		wantStatus: http.StatusOK,
	})
	if code != http.StatusOK {
		t.Fatalf("org-bound same org: got %d, want 200", code)
	}
}

func TestOrgWall_OrgBoundCrossOrgDenied(t *testing.T) {
	boundOrg := uuid.New()
	targetOrg := uuid.New()
	code := runWall(t, wallTestCase{
		route:      "/api/v2/workspaces/:id",
		reqPath:    "/api/v2/workspaces/ws-123",
		tokenKind:  models.APIKeyKindOrg,
		tokenOrgID: &boundOrg,
		resolver:   &fakeResolver{org: targetOrg},
		wantStatus: http.StatusNotFound,
	})
	if code != http.StatusNotFound {
		t.Fatalf("org-bound cross org: got %d, want 404", code)
	}
}

// TestOrgWall_AgentTokenRotateIsOrgResolved pins the rotate action's classification: it resolves
// the token's org (never agnostic), so a key bound to another org is denied at the wall and a
// read-only or runner-registration key cannot mint a replacement credential.
func TestOrgWall_AgentTokenRotateIsOrgResolved(t *testing.T) {
	const route = "/api/v2/authentication-tokens/:id/actions/rotate"
	if entry, ok := wallRegistry[route]; !ok || entry.agnostic || entry.param != "id" {
		t.Fatalf("rotate route must be resource-classified on :id, got %+v (present=%v)", entry, ok)
	}
	org, other := uuid.New(), uuid.New()
	cases := []struct {
		name     string
		boundOrg uuid.UUID
		scope    string
		want     int
	}{
		{"same-org write key", org, "write", http.StatusOK},
		{"cross-org write key", other, "write", http.StatusNotFound},
		{"same-org read key", org, "read", http.StatusForbidden},
		{"same-org runner:register key", org, "runner:register", http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code := runWall(t, wallTestCase{
				route:      route,
				reqPath:    "/api/v2/authentication-tokens/" + uuid.NewString() + "/actions/rotate",
				method:     http.MethodPost,
				tokenKind:  models.APIKeyKindOrg,
				tokenOrgID: &tc.boundOrg,
				apiKey:     orgKey(tc.boundOrg, tc.scope),
				resolver:   &fakeResolver{org: org},
			})
			if code != tc.want {
				t.Fatalf("got %d, want %d", code, tc.want)
			}
		})
	}
}

func TestOrgWall_ResolveNotFoundReturns404(t *testing.T) {
	boundOrg := uuid.New()
	code := runWall(t, wallTestCase{
		route:      "/api/v2/workspaces/:id",
		reqPath:    "/api/v2/workspaces/missing",
		tokenKind:  models.APIKeyKindOrg,
		tokenOrgID: &boundOrg,
		resolver:   &fakeResolver{err: gorm.ErrRecordNotFound},
		wantStatus: http.StatusNotFound,
	})
	if code != http.StatusNotFound {
		t.Fatalf("unresolvable resource: got %d, want 404", code)
	}
}

// A token no variable set answers to gets the same answer for one that exists as for one that does not.
func TestOrgWall_VarsetAnswersAsMissing(t *testing.T) {
	org, user := uuid.New(), uuid.New()
	for _, kind := range []string{models.APIKeyKindJob, models.APIKeyKindHosted, models.APIKeyKindStateRecovery, models.APIKeyKindUser} {
		want := http.StatusNotFound
		if kind == models.APIKeyKindJob {
			want = http.StatusForbidden // refused before the set is looked up
		}
		for name, resolver := range map[string]*fakeResolver{
			"existing": {org: org},
			"missing":  {err: gorm.ErrRecordNotFound},
		} {
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				if code := runWall(t, wallTestCase{
					route: "/api/v2/varsets/:id/relationships/vars", reqPath: "/api/v2/varsets/varset-1/relationships/vars",
					method: method, tokenKind: kind, tokenOrgID: &org, userID: &user, resolver: resolver,
				}); code != want {
					t.Errorf("%s token, %s on a %s set = %d, want %d", kind, method, name, code, want)
				}
			}
		}
	}
}

func TestOrgWall_UserBoundMemberAllows(t *testing.T) {
	user := uuid.New()
	org := uuid.New()
	code := runWall(t, wallTestCase{
		route:      "/api/v2/workspaces/:id",
		reqPath:    "/api/v2/workspaces/ws-123",
		tokenKind:  models.APIKeyKindUser,
		userID:     &user,
		resolver:   &fakeResolver{org: org, member: true},
		wantStatus: http.StatusOK,
	})
	if code != http.StatusOK {
		t.Fatalf("user-bound member: got %d, want 200", code)
	}
}

func TestOrgWall_UserBoundNonMemberDenied(t *testing.T) {
	user := uuid.New()
	org := uuid.New()
	code := runWall(t, wallTestCase{
		route:      "/api/v2/workspaces/:id",
		reqPath:    "/api/v2/workspaces/ws-123",
		tokenKind:  models.APIKeyKindUser,
		userID:     &user,
		resolver:   &fakeResolver{org: org, member: false},
		wantStatus: http.StatusNotFound,
	})
	if code != http.StatusNotFound {
		t.Fatalf("user-bound non-member: got %d, want 404", code)
	}
}

func TestOrgWall_OrgBoundByNameRoute(t *testing.T) {
	org := uuid.New()
	code := runWall(t, wallTestCase{
		route:      "/api/v2/organizations/:name",
		reqPath:    "/api/v2/organizations/acme",
		tokenKind:  models.APIKeyKindOrg,
		tokenOrgID: &org,
		resolver:   &fakeResolver{org: org},
		wantStatus: http.StatusOK,
	})
	if code != http.StatusOK {
		t.Fatalf("org-bound by-name same org: got %d, want 200", code)
	}
}

func orgKey(org uuid.UUID, level string) *models.APIKey {
	return &models.APIKey{
		Kind:           models.APIKeyKindOrg,
		Scopes:         models.StringArray{"org:" + org.String() + ":" + level},
		OrganizationID: &org,
	}
}

func TestOrgWall_ReadTokenAllowedToRead(t *testing.T) {
	org := uuid.New()
	code := runWall(t, wallTestCase{
		route:      "/api/v2/workspaces/:id",
		reqPath:    "/api/v2/workspaces/ws-1",
		method:     http.MethodGet,
		tokenKind:  models.APIKeyKindOrg,
		tokenOrgID: &org,
		apiKey:     orgKey(org, "read"),
		resolver:   &fakeResolver{org: org},
		wantStatus: http.StatusOK,
	})
	if code != http.StatusOK {
		t.Fatalf("read token GET: got %d, want 200", code)
	}
}

func TestOrgWall_ReadTokenDeniedWrite(t *testing.T) {
	org := uuid.New()
	code := runWall(t, wallTestCase{
		route:      "/api/v2/workspaces/:id",
		reqPath:    "/api/v2/workspaces/ws-1",
		method:     http.MethodPatch,
		tokenKind:  models.APIKeyKindOrg,
		tokenOrgID: &org,
		apiKey:     orgKey(org, "read"),
		resolver:   &fakeResolver{org: org},
		wantStatus: http.StatusForbidden,
	})
	if code != http.StatusForbidden {
		t.Fatalf("read token PATCH: got %d, want 403", code)
	}
}

func TestOrgWall_WriteTokenAllowedWrite(t *testing.T) {
	org := uuid.New()
	code := runWall(t, wallTestCase{
		route:      "/api/v2/workspaces/:id",
		reqPath:    "/api/v2/workspaces/ws-1",
		method:     http.MethodDelete,
		tokenKind:  models.APIKeyKindOrg,
		tokenOrgID: &org,
		apiKey:     orgKey(org, "write"),
		resolver:   &fakeResolver{org: org},
		wantStatus: http.StatusOK,
	})
	if code != http.StatusOK {
		t.Fatalf("write token DELETE: got %d, want 200", code)
	}
}

func TestOrgWall_AdminTokenSatisfiesWrite(t *testing.T) {
	org := uuid.New()
	code := runWall(t, wallTestCase{
		route:      "/api/v2/workspaces/:id",
		reqPath:    "/api/v2/workspaces/ws-1",
		method:     http.MethodPost,
		tokenKind:  models.APIKeyKindOrg,
		tokenOrgID: &org,
		apiKey:     orgKey(org, "admin"),
		resolver:   &fakeResolver{org: org},
		wantStatus: http.StatusOK,
	})
	if code != http.StatusOK {
		t.Fatalf("admin token POST: got %d, want 200", code)
	}
}

// A token scoped only to a project or a team cannot be evaluated at org granularity, so which
// resources it reaches is left to the handlers, whose permission checks judge it as its project or
// team (rbac.Subject) rather than as its owner. The wall still holds it to its scope's level. This
// test used to pass a read-level project token's write through to the handler; it is refused here
// now, since a read scope can never authorize a write whatever the resource.
func TestOrgWall_ProjectOrTeamScopedTokenHeldToItsLevel(t *testing.T) {
	org := uuid.New()
	for _, tc := range []struct {
		scope  string
		method string
		want   int
	}{
		{"project:" + uuid.New().String() + ":read", http.MethodGet, http.StatusOK},
		{"project:" + uuid.New().String() + ":read", http.MethodPost, http.StatusForbidden},
		{"project:" + uuid.New().String() + ":read", http.MethodDelete, http.StatusForbidden},
		{"project:" + uuid.New().String() + ":write", http.MethodPost, http.StatusOK},
		{"project:" + uuid.New().String() + ":admin", http.MethodPatch, http.StatusOK},
		{"team:" + uuid.New().String() + ":read", http.MethodPost, http.StatusForbidden},
		{"team:" + uuid.New().String() + ":admin", http.MethodPost, http.StatusOK},
	} {
		key := &models.APIKey{Kind: models.APIKeyKindOrg, Scopes: models.StringArray{tc.scope}, OrganizationID: &org}
		code := runWall(t, wallTestCase{
			route:      "/api/v2/workspaces/:id",
			reqPath:    "/api/v2/workspaces/ws-1",
			method:     tc.method,
			tokenKind:  models.APIKeyKindOrg,
			tokenOrgID: &org,
			apiKey:     key,
			resolver:   &fakeResolver{org: org},
			wantStatus: tc.want,
		})
		if code != tc.want {
			t.Errorf("%s with scope %s: got %d, want %d", tc.method, tc.scope, code, tc.want)
		}
	}
}

// A change is held to the level of the scope the key is judged by (rbac.KeyLevel), so a scope it is not
// judged by lends it nothing.
func TestOrgWall_MixedScopesHeldToTheLevelTheKeyIsJudgedBy(t *testing.T) {
	org := uuid.New()
	team, project := "team:"+uuid.NewString()+":", "project:"+uuid.NewString()+":"
	for _, tc := range []struct {
		scopes models.StringArray
		want   int
	}{
		{models.StringArray{team + "write", project + "read"}, http.StatusOK},
		{models.StringArray{team + "read", project + "write"}, http.StatusForbidden},
		{models.StringArray{team + "maintain", project + "write"}, http.StatusForbidden},
		{models.StringArray{"org:" + uuid.NewString() + ":write", project + "write"}, http.StatusForbidden},
		{models.StringArray{"org:" + org.String() + ":runner:register", team + "admin"}, http.StatusForbidden},
		{models.StringArray{"platform:admin"}, http.StatusForbidden},
	} {
		got := runWall(t, wallTestCase{
			route: "/api/v2/workspaces/:id", reqPath: "/api/v2/workspaces/ws-1", method: http.MethodPost,
			tokenKind: models.APIKeyKindOrg, tokenOrgID: &org, resolver: &fakeResolver{org: org},
			apiKey: &models.APIKey{Kind: models.APIKeyKindOrg, Scopes: tc.scopes, OrganizationID: &org},
		})
		if got != tc.want {
			t.Errorf("a change with %v: got %d, want %d", tc.scopes, got, tc.want)
		}
	}
}

// AUD-042: a token bound to the target org whose scopes are malformed cannot be
// authorized - it must fail closed for mutating methods (previously it failed
// open and was allowed to write).
func TestOrgWall_MalformedScopeDeniedWrite(t *testing.T) {
	org := uuid.New()
	key := &models.APIKey{
		Kind:           models.APIKeyKindOrg,
		Scopes:         models.StringArray{"org:not-a-uuid:write"}, // unparseable resource id
		OrganizationID: &org,
	}
	code := runWall(t, wallTestCase{
		route:      "/api/v2/workspaces/:id",
		reqPath:    "/api/v2/workspaces/ws-1",
		method:     http.MethodPost,
		tokenKind:  models.APIKeyKindOrg,
		tokenOrgID: &org,
		apiKey:     key,
		resolver:   &fakeResolver{org: org},
		wantStatus: http.StatusForbidden,
	})
	if code != http.StatusForbidden {
		t.Fatalf("malformed-scope token POST: got %d, want 403", code)
	}
}

// A malformed-scope token may still perform reads (the token is bound to this org
// and reads are lower risk) - only mutations fail closed.
func TestOrgWall_MalformedScopeAllowedRead(t *testing.T) {
	org := uuid.New()
	key := &models.APIKey{
		Kind:           models.APIKeyKindOrg,
		Scopes:         models.StringArray{"org:not-a-uuid:write"},
		OrganizationID: &org,
	}
	code := runWall(t, wallTestCase{
		route:      "/api/v2/workspaces/:id",
		reqPath:    "/api/v2/workspaces/ws-1",
		method:     http.MethodGet,
		tokenKind:  models.APIKeyKindOrg,
		tokenOrgID: &org,
		apiKey:     key,
		resolver:   &fakeResolver{org: org},
		wantStatus: http.StatusOK,
	})
	if code != http.StatusOK {
		t.Fatalf("malformed-scope token GET: got %d, want 200", code)
	}
}

// AUD-042: a token bound to the target org but carrying no scope applicable to it
// (no org-level scope for this org, no project/team scope) has no basis to mutate
// - it must fail closed for mutating methods rather than defer to a handler.
func TestOrgWall_NoApplicableScopeDeniedWrite(t *testing.T) {
	org := uuid.New()
	otherOrg := uuid.New()
	key := &models.APIKey{
		Kind:           models.APIKeyKindOrg,
		Scopes:         models.StringArray{"org:" + otherOrg.String() + ":write"}, // scope for a different org
		OrganizationID: &org,
	}
	code := runWall(t, wallTestCase{
		route:      "/api/v2/workspaces/:id",
		reqPath:    "/api/v2/workspaces/ws-1",
		method:     http.MethodDelete,
		tokenKind:  models.APIKeyKindOrg,
		tokenOrgID: &org,
		apiKey:     key,
		resolver:   &fakeResolver{org: org},
		wantStatus: http.StatusForbidden,
	})
	if code != http.StatusForbidden {
		t.Fatalf("no-applicable-scope token DELETE: got %d, want 403", code)
	}
}

// An unrestricted (empty-scopes) org-bound token retains full access - the
// backward-compatible default must not be tightened by AUD-042.
func TestOrgWall_UnrestrictedTokenAllowedWrite(t *testing.T) {
	org := uuid.New()
	key := &models.APIKey{
		Kind:           models.APIKeyKindOrg,
		Scopes:         models.StringArray{}, // empty = unrestricted
		OrganizationID: &org,
	}
	code := runWall(t, wallTestCase{
		route:      "/api/v2/workspaces/:id",
		reqPath:    "/api/v2/workspaces/ws-1",
		method:     http.MethodPost,
		tokenKind:  models.APIKeyKindOrg,
		tokenOrgID: &org,
		apiKey:     key,
		resolver:   &fakeResolver{org: org},
		wantStatus: http.StatusOK,
	})
	if code != http.StatusOK {
		t.Fatalf("unrestricted token POST: got %d, want 200", code)
	}
}

// --- tfe_organization: org creation is a user-token capability (S1) ---

func TestOrgWall_OrgBoundCannotCreateOrg(t *testing.T) {
	org := uuid.New()
	code := runWall(t, wallTestCase{
		route:      "/api/v2/organizations",
		reqPath:    "/api/v2/organizations",
		method:     http.MethodPost,
		tokenKind:  models.APIKeyKindOrg,
		tokenOrgID: &org,
		resolver:   &fakeResolver{org: org},
		wantStatus: http.StatusForbidden,
	})
	if code != http.StatusForbidden {
		t.Fatalf("org-bound POST /organizations: got %d, want 403", code)
	}
}

func TestOrgWall_UserBoundCanCreateOrg(t *testing.T) {
	user := uuid.New()
	code := runWall(t, wallTestCase{
		route:      "/api/v2/organizations",
		reqPath:    "/api/v2/organizations",
		method:     http.MethodPost,
		tokenKind:  models.APIKeyKindUser,
		userID:     &user,
		resolver:   &fakeResolver{},
		wantStatus: http.StatusOK,
	})
	if code != http.StatusOK {
		t.Fatalf("user-bound POST /organizations: got %d, want 200", code)
	}
}

func TestOrgWall_OrgBoundCanListOrgs(t *testing.T) {
	org := uuid.New()
	code := runWall(t, wallTestCase{
		route:      "/api/v2/organizations",
		reqPath:    "/api/v2/organizations",
		tokenKind:  models.APIKeyKindOrg,
		tokenOrgID: &org,
		resolver:   &fakeResolver{org: org},
		wantStatus: http.StatusOK,
	})
	if code != http.StatusOK {
		t.Fatalf("org-bound GET /organizations: got %d, want 200 (handler narrows the list)", code)
	}
}

// --- tfe_organization: user_tokens_enabled enforcement (R4) ---

func TestOrgWall_UserTokensDisabledDeniesUserBound(t *testing.T) {
	org := uuid.New()
	user := uuid.New()
	code := runWall(t, wallTestCase{
		route:      "/api/v2/organizations/:name",
		reqPath:    "/api/v2/organizations/acme",
		tokenKind:  models.APIKeyKindUser,
		userID:     &user,
		resolver:   &fakeResolver{org: org, member: true, userTokensOff: true},
		wantStatus: http.StatusForbidden,
	})
	if code != http.StatusForbidden {
		t.Fatalf("user token with user-tokens disabled: got %d, want 403", code)
	}
}

func TestOrgWall_UserTokensDisabledOwnerExempt(t *testing.T) {
	org := uuid.New()
	user := uuid.New()
	code := runWall(t, wallTestCase{
		route:      "/api/v2/organizations/:name",
		reqPath:    "/api/v2/organizations/acme",
		tokenKind:  models.APIKeyKindUser,
		userID:     &user,
		resolver:   &fakeResolver{org: org, member: true, userTokensOff: true, orgOwner: true},
		wantStatus: http.StatusOK,
	})
	if code != http.StatusOK {
		t.Fatalf("owner user token with user-tokens disabled: got %d, want 200 (anti-lockout exemption)", code)
	}
}

func TestOrgWall_UserTokensEnabledAllowsUserBound(t *testing.T) {
	org := uuid.New()
	user := uuid.New()
	code := runWall(t, wallTestCase{
		route:      "/api/v2/organizations/:name",
		reqPath:    "/api/v2/organizations/acme",
		tokenKind:  models.APIKeyKindUser,
		userID:     &user,
		resolver:   &fakeResolver{org: org, member: true},
		wantStatus: http.StatusOK,
	})
	if code != http.StatusOK {
		t.Fatalf("user token with user-tokens enabled: got %d, want 200", code)
	}
}

// TestOrgWall_RunnerPlaybookPreparationRoutesAreAgnostic pins the two runner control-plane
// routes a self-hosted Ansible agent needs to prepare a playbook. The wall fails closed, so
// an unclassified route would 403 every runner token before RunnerAuth or the handler's
// org/pool/assignment binding ever ran, and no browser test would notice.
func TestOrgWall_RunnerPlaybookPreparationRoutesAreAgnostic(t *testing.T) {
	const jobID = "0b2f6c1e-8a51-4a37-9a0e-6f1d3c2b4a59"
	tests := []struct {
		route  string
		method string
	}{
		{"/api/v2/runner/jobs/:id/events", http.MethodPost},
		{"/api/v2/runner/jobs/:id/playbook-snapshot", http.MethodGet},
	}
	for _, tt := range tests {
		t.Run(tt.route, func(t *testing.T) {
			if entry, ok := wallRegistry[tt.route]; !ok || !entry.agnostic {
				t.Errorf("wallRegistry[%q] = %+v (present=%v), want an agnostic entry", tt.route, entry, ok)
			}
			org := uuid.New()
			code := runWall(t, wallTestCase{
				route:      tt.route,
				reqPath:    strings.Replace(tt.route, ":id", jobID, 1),
				method:     tt.method,
				tokenKind:  models.APIKeyKindOrg,
				tokenOrgID: &org,
				resolver:   &fakeResolver{},
				wantStatus: http.StatusOK,
			})
			if code != http.StatusOK {
				t.Errorf("api-key caller on %s %s: got %d, want 200 (the request must reach the handler)", tt.method, tt.route, code)
			}
		})
	}
}

// A launcher token works on the runner control plane and reaches no other route, whatever the
// method and however the route is classified.
func TestOrgWall_LauncherTokenKeepsToTheRunnerRoutes(t *testing.T) {
	org, user, runner := uuid.New(), uuid.New(), uuid.New()
	key := &models.APIKey{Kind: models.APIKeyKindOrg, OrganizationID: &org, UserID: &user, Scopes: models.StringArray{
		"runner:" + runner.String() + ":heartbeat", "runner:" + runner.String() + ":jobs",
	}}
	for _, tc := range []struct {
		route, path, method string
		want                int
	}{
		{"/api/v2/runner/heartbeat", "/api/v2/runner/heartbeat", http.MethodPost, http.StatusOK},
		{"/api/v2/runner/jobs/:id/status", "/api/v2/runner/jobs/run-1/status", http.MethodGet, http.StatusOK},
		{"/api/v2/state-versions/:id/download", "/api/v2/state-versions/sv-1/download", http.MethodGet, http.StatusForbidden},
		{"/api/v2/organizations/:name", "/api/v2/organizations/acme", http.MethodGet, http.StatusForbidden},
		{"/api/v2/account/details", "/api/v2/account/details", http.MethodGet, http.StatusForbidden},
		{"/api/v2/runs", "/api/v2/runs", http.MethodPost, http.StatusForbidden},
	} {
		got := runWall(t, wallTestCase{
			route: tc.route, reqPath: tc.path, method: tc.method, tokenKind: models.APIKeyKindOrg,
			tokenOrgID: &org, userID: &user, apiKey: key, resolver: &fakeResolver{org: org, member: true},
		})
		if got != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.path, got, tc.want)
		}
	}

	// The routes outside the wall ask TokenMayReachOrg.
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/modules/acme", nil)
	c.Set("token_kind", models.APIKeyKindOrg)
	c.Set("token_org_id", org)
	c.Set("api_key", key)
	if TokenMayReachOrg(c, &fakeResolver{org: org, member: true}, org) {
		t.Error("a launcher token reaches the organization outside the runner routes")
	}
}

// An organization key is held to its scope on a route the wall resolves no organization for, as it
// is on every other route: a key whose scope grants no read reaches only the routes that judge a
// registration key themselves, and a read key makes no mutating request.
func TestOrgWall_AgnosticRouteHoldsAnOrganizationKeyToItsScope(t *testing.T) {
	org, user, pool := uuid.New(), uuid.New(), uuid.New()
	registration := &models.APIKey{
		Kind: models.APIKeyKindOrg, OrganizationID: &org, UserID: &user, AgentPoolID: &pool, IsAgentToken: true,
		Scopes: models.StringArray{"org:" + org.String() + ":runner:register"},
	}
	read := &models.APIKey{
		Kind: models.APIKeyKindOrg, OrganizationID: &org, UserID: &user,
		Scopes: models.StringArray{"org:" + org.String() + ":read"},
	}
	project := &models.APIKey{
		Kind: models.APIKeyKindOrg, OrganizationID: &org, UserID: &user,
		Scopes: models.StringArray{"project:" + uuid.NewString() + ":write"},
	}
	for _, tc := range []struct {
		name          string
		key           *models.APIKey
		route, method string
		want          int
	}{
		{"registration key, dashboard stats", registration, "/api/v2/dashboard/stats", http.MethodGet, http.StatusForbidden},
		{"registration key, dashboard operations", registration, "/api/v2/dashboard/operations", http.MethodGet, http.StatusForbidden},
		{"registration key, organization list", registration, "/api/v2/organizations", http.MethodGet, http.StatusForbidden},
		{"registration key, account", registration, "/api/v2/account/details", http.MethodGet, http.StatusForbidden},
		{"registration key, activities", registration, "/api/v2/activities", http.MethodGet, http.StatusForbidden},
		{"registration key, registers", registration, "/api/v2/runner/register", http.MethodPost, http.StatusOK},
		{"registration key, queue depth", registration, "/api/v2/agent-pools/:id/queue-depth", http.MethodGet, http.StatusOK},
		{"registration key, just-in-time token", registration, "/api/v2/agent-pools/:id/jit-token", http.MethodPost, http.StatusOK},
		{"read key, dashboard stats", read, "/api/v2/dashboard/stats", http.MethodGet, http.StatusOK},
		{"read key, organization list", read, "/api/v2/organizations", http.MethodGet, http.StatusOK},
		{"read key, account", read, "/api/v2/account/details", http.MethodGet, http.StatusOK},
		{"read key, creates a run", read, "/api/v2/runs", http.MethodPost, http.StatusForbidden},
		// The platform-admin routes judge the token themselves (platformadmin.Require answers a
		// non-administrator 404), so the wall must not impose a scope level and turn that into a 403.
		{"read key, grants platform admin", read, "/api/v2/admin/users/:id/actions/grant_admin", http.MethodPost, http.StatusOK},
		{"registration key, lists admin users", registration, "/api/v2/admin/users", http.MethodGet, http.StatusOK},
		{"registration key, reads platform settings", registration, "/api/v2/platform/settings", http.MethodGet, http.StatusOK},
		{"read key, edits a terraform version", read, "/api/v2/admin/terraform-versions/:id", http.MethodPatch, http.StatusOK},
		{"registration key, lists terraform versions", registration, "/api/v2/admin/terraform-versions", http.MethodGet, http.StatusOK},
		{"project write key, creates a run", project, "/api/v2/runs", http.MethodPost, http.StatusOK},
		{"project write key, dashboard stats", project, "/api/v2/dashboard/stats", http.MethodGet, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runWall(t, wallTestCase{
				route: tc.route, reqPath: strings.Replace(tc.route, ":id", pool.String(), 1), method: tc.method,
				tokenKind: models.APIKeyKindOrg, tokenOrgID: &org, userID: &user, apiKey: tc.key,
				resolver: &fakeResolver{org: org, member: true},
			})
			if got != tc.want {
				t.Errorf("%s %s = %d, want %d", tc.method, tc.route, got, tc.want)
			}
		})
	}
}

func TestOrgWall_ProviderLockCrossOrg(t *testing.T) {
	bound := uuid.New()
	code := runWall(t, wallTestCase{
		route:     "/api/v2/runs/:id/provider-lock",
		reqPath:   "/api/v2/runs/run-123/provider-lock",
		tokenKind: models.APIKeyKindOrg, tokenOrgID: &bound,
		resolver: &fakeResolver{org: uuid.New()}, wantStatus: http.StatusNotFound,
	})
	if code != http.StatusNotFound {
		t.Fatal(code)
	}
}
