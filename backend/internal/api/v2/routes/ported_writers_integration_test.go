// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	svcaudit "github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type writerFixture struct {
	af     *audittest.Fixture
	name   string
	db     *gorm.DB
	router *gin.Engine
	keys   *apikey.Service
	user   *models.User
	token  string
	keyID  uuid.UUID
	// session is the user's browser session cookie.
	session *http.Cookie
}

func newWriterFixture(t *testing.T) *writerFixture {
	t.Helper()
	t.Setenv("DEV_INSECURE_KEY", "1")
	af := audittest.New(t)
	// A copy of the package's template, migrated once per test process (audittest.Run in TestMain).
	name := af.CloneTemplate()
	db, err := af.Open(name, audittest.App)
	if err != nil {
		t.Fatal(err)
	}
	sfx := uuid.NewString()[:8]
	f := &writerFixture{af: af, name: name, db: db}
	f.user = &models.User{ID: uuid.New(), ZitadelSubject: "writer-" + sfx, Email: "zoë-" + sfx + "@test.local"}
	if err := db.Create(f.user).Error; err != nil {
		t.Fatal(err)
	}
	f.keys = apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db), repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	key, tok, err := f.keys.CreateUserToken(f.user.ID, "writer token", nil)
	if err != nil {
		t.Fatal(err)
	}
	f.token, f.keyID = tok, key.ID
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(f.keys)
	ss := auth.NewSessions(repository.NewBrowserSessionRepository(db), auth.DefaultSessionLimits, time.Now)
	authService.SetBrowserSessions(ss)
	raw, _, err := ss.Start(&models.BrowserSession{UserID: f.user.ID, ZitadelSubject: f.user.ZitadelSubject, ZitadelSID: "sid-" + sfx, Email: f.user.Email})
	if err != nil {
		t.Fatal(err)
	}
	f.session = &http.Cookie{Name: auth.SessionCookieName, Value: raw}
	gin.SetMode(gin.TestMode)
	f.router = buildHarnessRouter(t, db, authService, identityFromEnv())
	return f
}

// sendSession sends a request as the user's browser session.
func (f *writerFixture) sendSession(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/vnd.api+json")
	req.AddCookie(f.session)
	browserHeaders(req)
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}

func (f *writerFixture) send(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/vnd.api+json")
	req.Header.Set("Authorization", "Bearer "+f.token)
	req.Header.Set("User-Agent", "writer-test/1.0")
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}

// storedEvent is every column of one audit event the D2 mapping fixes.
type storedEvent struct {
	ID                                                string
	Action, ResourceType, Category, Phase, ChainScope string
	OrganizationID, ProjectID, UserID, TokenID        *string
	ResourceID, ResourceRef, Route, IP, UA            *string
	ActorType, ActorDisplay, TokenKind, AuthMethod    *string
	InvocationID, Reason, Initiator                   *string
	StatusCode                                        *int
	Details                                           *string
}

func (f *writerFixture) events(t *testing.T, where string, args ...any) []storedEvent {
	t.Helper()
	var rows []storedEvent
	if err := f.db.Raw(`SELECT id::text, action, resource_type, category, phase, chain_scope, organization_id::text, project_id::text, user_id::text,
		token_id::text, resource_id, resource_ref, route, ip_address AS ip, user_agent AS ua, actor_type, actor_display, token_kind,
		auth_method, invocation_id::text, reason, initiator::text, status_code, details::text
		FROM public.audit_logs WHERE `+where+` ORDER BY seq`, args...).Scan(&rows).Error; err != nil {
		t.Fatal(err)
	}
	return rows
}

func str(p *string) string {
	if p == nil {
		return "<null>"
	}
	return *p
}

// assertHandlerMapping checks D2's handler-writer family on one stored event.
func (f *writerFixture) assertHandlerMapping(t *testing.T, ev storedEvent, route, resourceType string, org uuid.UUID, wantResourceID string) {
	t.Helper()
	checks := map[string][2]string{
		"category":      {ev.Category, "resource"},
		"phase":         {ev.Phase, "event"},
		"chain_scope":   {ev.ChainScope, "org:" + org.String()},
		"route":         {str(ev.Route), route},
		"actor_type":    {str(ev.ActorType), "token"},
		"auth_method":   {str(ev.AuthMethod), "api_key"},
		"token_kind":    {str(ev.TokenKind), "user"},
		"token_id":      {str(ev.TokenID), f.keyID.String()},
		"actor_display": {str(ev.ActorDisplay), "writer token"},
		"user_id":       {str(ev.UserID), f.user.ID.String()},
		"user_agent":    {str(ev.UA), "writer-test/1.0"},
		"resource_type": {ev.ResourceType, resourceType},
		"resource_id":   {str(ev.ResourceID), wantResourceID},
		"invocation_id": {str(ev.InvocationID), "<null>"},
		"reason":        {str(ev.Reason), "<null>"},
		"initiator":     {str(ev.Initiator), "<null>"},
	}
	for col, c := range checks {
		if c[0] != c[1] {
			t.Errorf("%s %s: %s = %q, want %q", ev.Action, resourceType, col, c[0], c[1])
		}
	}
	if ev.StatusCode != nil || ev.IP == nil {
		t.Errorf("%s %s: status_code %v, ip_address %v", ev.Action, resourceType, ev.StatusCode, ev.IP)
	}
}

// TestPortedWriters proves AC-09 for the handler writers and the platform-admin service: each records
// after its change with D2's mapping, records nothing when its change fails or changes nothing, keeps
// today's detail keys, and logs a failed write without failing the request.
func TestPortedWriters(t *testing.T) {
	f := newWriterFixture(t)
	sfx := uuid.NewString()[:8]
	orgName := "writers-" + sfx

	t.Run("organization create, update and delete", func(t *testing.T) {
		w := f.send(t, http.MethodPost, "/api/v2/organizations", `{"data":{"type":"organizations","attributes":{"name":"`+orgName+`","email":"w@test.local"}}}`)
		if w.Code != http.StatusCreated {
			t.Fatalf("create: %d %s", w.Code, w.Body.String())
		}
		var org models.Organization
		if err := f.db.Where("name = ?", orgName).First(&org).Error; err != nil {
			t.Fatal(err)
		}
		created := f.events(t, "organization_id = ? AND action = 'create' AND resource_type = 'organization'", org.ID)
		if len(created) != 1 {
			t.Fatalf("%d create events", len(created))
		}
		f.assertHandlerMapping(t, created[0], "/api/v2/organizations", "organization", org.ID, "<null>")
		if str(created[0].ResourceRef) != org.ID.String() || !strings.Contains(str(created[0].Details), `"resource_name": "`+orgName+`"`) {
			t.Errorf("create carries the allocated ID and name: ref %s details %s", str(created[0].ResourceRef), str(created[0].Details))
		}
		if w := f.send(t, http.MethodPost, "/api/v2/organizations", `{"data":{"type":"organizations","attributes":{"name":"`+orgName+`","email":"w@test.local"}}}`); w.Code < 400 {
			t.Fatalf("a duplicate create succeeded: %d", w.Code)
		}
		if n := len(f.events(t, "organization_id = ? AND action = 'create' AND resource_type = 'organization'", org.ID)); n != 1 {
			t.Fatalf("a failed create recorded an event (%d)", n)
		}
		if w := f.send(t, http.MethodPatch, "/api/v2/organizations/"+orgName, `{"data":{"type":"organizations","attributes":{"description":"d"}}}`); w.Code != http.StatusOK {
			t.Fatalf("update: %d %s", w.Code, w.Body.String())
		}
		updated := f.events(t, "organization_id = ? AND action = 'update' AND resource_type = 'organization'", org.ID)
		if len(updated) != 1 || !strings.Contains(str(updated[0].Details), `"description": "d"`) {
			t.Fatalf("update events: %+v", updated)
		}
		f.assertHandlerMapping(t, updated[0], "/api/v2/organizations/:name", "organization", org.ID, "<null>")
	})

	var project models.Project
	t.Run("project create and update", func(t *testing.T) {
		w := f.send(t, http.MethodPost, "/api/v2/organizations/"+orgName+"/projects", `{"data":{"type":"projects","attributes":{"name":"p-`+sfx+`"}}}`)
		if w.Code != http.StatusCreated {
			t.Fatalf("project create: %d %s", w.Code, w.Body.String())
		}
		if err := f.db.Where("name = ?", "p-"+sfx).First(&project).Error; err != nil {
			t.Fatal(err)
		}
		evs := f.events(t, "project_id = ? AND action = 'create'", project.ID)
		if len(evs) != 1 || str(evs[0].ResourceRef) != project.ID.String() || strings.Contains(str(evs[0].Details), "workspace_id") {
			t.Fatalf("project create events: %+v", evs)
		}
		f.assertHandlerMapping(t, evs[0], "/api/v2/organizations/:name/projects", "project", project.OrganizationID, "<null>")
		if w := f.send(t, http.MethodPatch, "/api/v2/projects/"+project.ID.String(), `{"data":{"type":"projects","attributes":{"description":"x"}}}`); w.Code != http.StatusOK {
			t.Fatalf("project update by id: %d %s", w.Code, w.Body.String())
		}
		if n := len(f.events(t, "project_id = ? AND action = 'update'", project.ID)); n != 1 {
			t.Fatalf("project update events: %d", n)
		}
	})

	t.Run("workspace create, a no-op update and delete", func(t *testing.T) {
		// The audit template runs model migrations. API startup also installs the trigger that
		// copies the project's organization to the workspace row.
		if _, err := models.EnsureWorkspaceNamesInOrganization(f.db); err != nil {
			t.Fatal(err)
		}
		wsName := "w-" + sfx
		w := f.send(t, http.MethodPost, "/api/v2/organizations/"+orgName+"/workspaces",
			`{"data":{"type":"workspaces","attributes":{"name":"`+wsName+`"},"relationships":{"project":{"data":{"type":"projects","id":"`+project.ID.String()+`"}}}}}`)
		if w.Code != http.StatusCreated {
			t.Fatalf("workspace create: %d %s", w.Code, w.Body.String())
		}
		var ws models.Workspace
		if err := f.db.Where("name = ? AND project_id = ?", wsName, project.ID).First(&ws).Error; err != nil {
			t.Fatal(err)
		}
		evs := f.events(t, "details->>'workspace_id' = ? AND action = 'create'", ws.ID)
		if len(evs) != 1 || str(evs[0].ResourceRef) != ws.ID {
			t.Fatalf("workspace create events: %+v", evs)
		}
		f.assertHandlerMapping(t, evs[0], "/api/v2/organizations/:name/workspaces", "workspace", project.OrganizationID, "<null>")
		before := len(f.events(t, "details->>'workspace_id' = ?", ws.ID))
		if w := f.send(t, http.MethodPatch, "/api/v2/organizations/"+orgName+"/workspaces/"+wsName, `{"data":{"type":"workspaces","attributes":{}}}`); w.Code != http.StatusOK {
			t.Fatalf("no-op update: %d %s", w.Code, w.Body.String())
		}
		if after := len(f.events(t, "details->>'workspace_id' = ?", ws.ID)); after != before {
			t.Fatalf("a workspace update that changed nothing recorded an event")
		}
		byName := "/api/v2/organizations/" + orgName + "/workspaces/" + wsName
		for _, tc := range []struct {
			name  string
			attrs string
		}{
			{"inheritance only", `"setting-overwrites":{"execution-mode":false,"agent-pool":false}`},
			{"inheritance discards the supplied pool", `"execution-mode":"agent","agent-pool-id":"` + uuid.NewString() + `","setting-overwrites":{"execution-mode":false,"agent-pool":false}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				// Start with an explicit remote override, with the same mode and pool as inheritance.
				if err := f.db.Model(&ws).Update("execution_overwritten", true).Error; err != nil {
					t.Fatal(err)
				}
				const updateEvents = "resource_ref = ? AND action = 'update' AND resource_type = 'workspace'"
				before := len(f.events(t, updateEvents, ws.ID))
				w := f.send(t, http.MethodPatch, byName, `{"data":{"type":"workspaces","attributes":{`+tc.attrs+`}}}`)
				if w.Code != http.StatusOK {
					t.Fatalf("workspace update: %d %s", w.Code, w.Body.String())
				}
				events := f.events(t, updateEvents, ws.ID)
				if len(events) != before+1 {
					t.Fatalf("workspace update recorded %d events, want 1", len(events)-before)
				}
				ev := events[before]
				f.assertHandlerMapping(t, ev, "/api/v2/organizations/:name/workspaces/:workspace_name", "workspace", project.OrganizationID, "<null>")
				var details map[string]any
				if err := json.Unmarshal([]byte(str(ev.Details)), &details); err != nil {
					t.Fatal(err)
				}
				want := map[string]any{"workspace_id": ws.ID, "resource_id": ws.ID, "resource_name": ws.Name, "execution_overwritten": false}
				if !maps.Equal(details, want) {
					t.Errorf("workspace update details = %s, want %v", str(ev.Details), want)
				}
			})
		}
		t.Run("resubmitting the same tag names", func(t *testing.T) {
			const body = `{"data":{"type":"workspaces","attributes":{"tag-names":["build","staging"]}}}`
			const updates = "resource_ref = ? AND action = 'update' AND resource_type = 'workspace'"
			before := len(f.events(t, updates, ws.ID))
			for i := 1; i <= 2; i++ {
				w := f.send(t, http.MethodPatch, byName, body)
				if w.Code != http.StatusOK {
					t.Fatalf("tag-names request %d: %d %s", i, w.Code, w.Body.String())
				}
				evs := f.events(t, updates, ws.ID)
				if len(evs) != before+i {
					t.Fatalf("tag-names request %d: %d update events since setup, want %d", i, len(evs)-before, i)
				}
				if !strings.Contains(str(evs[before+i-1].Details), `"tag_names": ["build", "staging"]`) {
					t.Fatalf("tag-names update details: %s", str(evs[before+i-1].Details))
				}
			}
		})
		t.Run("a vcs-repo-only update", func(t *testing.T) {
			if err := f.db.Model(&ws).Updates(map[string]any{"vcs_repository": "acme/network", "vcs_branch": "main"}).Error; err != nil {
				t.Fatal(err)
			}
			const updates = "resource_ref = ? AND action = 'update' AND resource_type = 'workspace'"
			before := len(f.events(t, updates, ws.ID))
			w := f.send(t, http.MethodPatch, byName, `{"data":{"type":"workspaces","attributes":{"vcs-repo":{"identifier":"acme/network","ingress-submodules":true}}}}`)
			if w.Code != http.StatusOK {
				t.Fatalf("vcs-repo update: %d %s", w.Code, w.Body.String())
			}
			if err := f.db.First(&ws, "id = ?", ws.ID).Error; err != nil || !ws.VCSIngressSubmodules || ws.VCSBranch != "main" {
				t.Fatalf("stored ingress-submodules = %t, branch = %q, error %v", ws.VCSIngressSubmodules, ws.VCSBranch, err)
			}
			evs := f.events(t, updates, ws.ID)
			if len(evs) != before+1 {
				t.Fatalf("vcs-repo update recorded %d events, want 1", len(evs)-before)
			}
			if !strings.Contains(str(evs[before].Details), `"vcs_ingress_submodules": true`) {
				t.Fatalf("vcs-repo update details: %s", str(evs[before].Details))
			}
			f.assertHandlerMapping(t, evs[before], "/api/v2/organizations/:name/workspaces/:workspace_name", "workspace", project.OrganizationID, "<null>")
		})
		if w := f.send(t, http.MethodDelete, "/api/v2/organizations/"+orgName+"/workspaces/"+wsName, ""); w.Code != http.StatusNoContent {
			t.Fatalf("workspace delete: %d %s", w.Code, w.Body.String())
		}
		if n := len(f.events(t, "details->>'workspace_id' = ? AND action = 'delete'", ws.ID)); n != 1 {
			t.Fatalf("workspace delete events: %d", n)
		}
		if w := f.send(t, http.MethodDelete, "/api/v2/organizations/"+orgName+"/workspaces/"+wsName, ""); w.Code != http.StatusNotFound {
			t.Fatalf("second delete: %d", w.Code)
		}
		if n := len(f.events(t, "details->>'workspace_id' = ? AND action = 'delete'", ws.ID)); n != 1 {
			t.Fatalf("a delete that removed nothing recorded an event")
		}
	})

	t.Run("project delete by id and the organization delete", func(t *testing.T) {
		if w := f.send(t, http.MethodDelete, "/api/v2/projects/"+project.ID.String(), ""); w.Code != http.StatusNoContent {
			t.Fatalf("project delete: %d %s", w.Code, w.Body.String())
		}
		if n := len(f.events(t, "project_id = ? AND action = 'delete' AND resource_type = 'project'", project.ID)); n != 1 {
			t.Fatalf("project delete events: %d", n)
		}
		// A delete of a project another request already removed answers 404 and records nothing.
		if w := f.send(t, http.MethodDelete, "/api/v2/projects/"+project.ID.String(), ""); w.Code != http.StatusNotFound {
			t.Fatalf("second project delete: %d %s", w.Code, w.Body.String())
		}
		if n := len(f.events(t, "project_id = ? AND action = 'delete' AND resource_type = 'project'", project.ID)); n != 1 {
			t.Fatalf("a project delete that removed nothing recorded an event (%d)", n)
		}
		var org models.Organization
		if err := f.db.Where("name = ?", orgName).First(&org).Error; err != nil {
			t.Fatal(err)
		}
		if w := f.send(t, http.MethodDelete, "/api/v2/organizations/"+orgName, ""); w.Code != http.StatusNoContent {
			t.Fatalf("organization delete: %d %s", w.Code, w.Body.String())
		}
		dels := f.events(t, "organization_id = ? AND action = 'delete' AND resource_type = 'organization'", org.ID)
		if len(dels) != 1 {
			t.Fatalf("organization delete events: %d", len(dels))
		}
		f.assertHandlerMapping(t, dels[0], "/api/v2/organizations/:name", "organization", org.ID, "<null>")
		if w := f.send(t, http.MethodDelete, "/api/v2/organizations/"+orgName, ""); w.Code != http.StatusNotFound {
			t.Fatalf("second organization delete: %d %s", w.Code, w.Body.String())
		}
		if n := len(f.events(t, "organization_id = ? AND action = 'delete' AND resource_type = 'organization'", org.ID)); n != 1 {
			t.Fatalf("an organization delete that removed nothing recorded an event (%d)", n)
		}
	})

	t.Run("api key create and delete, and a key already removed", func(t *testing.T) {
		keyOrg := "keys-" + sfx
		if w := f.send(t, http.MethodPost, "/api/v2/organizations", `{"data":{"type":"organizations","attributes":{"name":"`+keyOrg+`","email":"k@test.local"}}}`); w.Code != http.StatusCreated {
			t.Fatalf("organization create: %d %s", w.Code, w.Body.String())
		}
		var ko models.Organization
		if err := f.db.Where("name = ?", keyOrg).First(&ko).Error; err != nil {
			t.Fatal(err)
		}
		scopes := `["org:` + ko.ID.String() + `:read"]`
		w := f.sendSession(t, http.MethodPost, "/api/v2/settings/api-keys", `{"data":{"type":"api-keys","attributes":{"name":"audited key","scopes":`+scopes+`}}}`)
		if w.Code != http.StatusCreated {
			t.Fatalf("key create: %d %s", w.Code, w.Body.String())
		}
		var created struct {
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
			t.Fatal(err)
		}
		if w := f.sendSession(t, http.MethodDelete, "/api/v2/settings/api-keys/"+created.Data.ID, ""); w.Code != http.StatusNoContent {
			t.Fatalf("key delete: %d %s", w.Code, w.Body.String())
		}
		evs := f.events(t, "resource_type = 'api_key' AND resource_id = ?", created.Data.ID)
		if len(evs) != 2 || evs[0].Action != "create" || evs[1].Action != "delete" {
			t.Fatalf("key events: %+v", evs)
		}
		for i, route := range []string{"/api/v2/settings/api-keys", "/api/v2/settings/api-keys/:id"} {
			ev := evs[i]
			if ev.Category != "resource" || ev.ChainScope != "org:"+ko.ID.String() || str(ev.OrganizationID) != ko.ID.String() || str(ev.ResourceRef) != created.Data.ID || str(ev.Route) != route ||
				str(ev.ActorType) != "user" || str(ev.AuthMethod) != "session" || str(ev.UserID) != f.user.ID.String() ||
				str(ev.ActorDisplay) != f.user.Email || ev.TokenID != nil || !strings.Contains(str(ev.Details), `"key_name": "audited key"`) {
				t.Errorf("key %s event: %+v", ev.Action, ev)
			}
		}
		// A key another request removed before this request read it: 404 and no event.
		w = f.sendSession(t, http.MethodPost, "/api/v2/settings/api-keys", `{"data":{"type":"api-keys","attributes":{"name":"raced key","scopes":`+scopes+`}}}`)
		if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || w.Code != http.StatusCreated {
			t.Fatalf("second key create: %d %s", w.Code, w.Body.String())
		}
		if err := f.db.Where("id = ?", created.Data.ID).Delete(&models.APIKey{}).Error; err != nil {
			t.Fatal(err)
		}
		if w := f.sendSession(t, http.MethodDelete, "/api/v2/settings/api-keys/"+created.Data.ID, ""); w.Code != http.StatusNotFound {
			t.Fatalf("delete of a removed key: %d %s", w.Code, w.Body.String())
		}
		if evs := f.events(t, "resource_type = 'api_key' AND resource_id = ? AND action = 'delete'", created.Data.ID); len(evs) != 0 {
			t.Fatalf("a key delete that removed nothing recorded %d events", len(evs))
		}
	})

	t.Run("platform-admin grant and revoke, and a no-op grant", func(t *testing.T) {
		target := &models.User{ID: uuid.New(), ZitadelSubject: "target-" + sfx, Email: "target-" + sfx + "@test.local"}
		if err := f.db.Create(target).Error; err != nil {
			t.Fatal(err)
		}
		svc := platformadmin.NewService(repository.NewUserRepository(f.db), nil, svcaudit.New(f.db), platformadmin.Config{})
		ctx := coreaudit.ContextWithMeta(context.Background(), coreaudit.Meta{UserID: &f.user.ID})
		if _, err := svc.Grant(ctx, f.user, target.ID); err != nil {
			t.Fatalf("grant: %v", err)
		}
		// A grant of an already-set user answers as it does today and records nothing.
		if _, err := svc.Grant(ctx, f.user, target.ID); !errors.Is(err, platformadmin.ErrAlreadyAdmin) {
			t.Fatalf("second grant: %v, want ErrAlreadyAdmin", err)
		}
		evs := f.events(t, "resource_id = ? AND resource_type = 'user'", target.ID.String())
		if len(evs) != 1 || evs[0].Category != "system" || evs[0].ChainScope != "platform" {
			t.Fatalf("grant events: %+v", evs)
		}
		for _, key := range []string{`"actor": "` + f.user.ID.String() + `"`, `"target_user_id": "` + target.ID.String() + `"`, `"target_email": "` + target.Email + `"`, `"source": "api"`} {
			if !strings.Contains(str(evs[0].Details), key) {
				t.Errorf("grant details lack %s: %s", key, str(evs[0].Details))
			}
		}
		if _, err := svc.Revoke(ctx, f.user, target.ID); err != nil {
			t.Fatalf("revoke: %v", err)
		}
		if _, err := svc.Revoke(ctx, f.user, target.ID); !errors.Is(err, platformadmin.ErrNotAdmin) {
			t.Fatalf("second revoke: %v, want ErrNotAdmin", err)
		}
		evs = f.events(t, "resource_id = ? AND resource_type = 'user'", target.ID.String())
		if len(evs) != 2 || evs[1].Action != platformadmin.ActionRevoked || !strings.Contains(str(evs[1].Details), `"source": "api"`) {
			t.Fatalf("revoke events: %+v", evs)
		}
	})

	t.Run("startup reconciliation with a failing recorder still applies its change", func(t *testing.T) {
		// A declared administrator no longer on the list: Reconcile clears both columns.
		declared := &models.User{ID: uuid.New(), ZitadelSubject: "declared-" + sfx, Email: "declared-" + sfx + "@test.local", PlatformAdmin: true, PlatformAdminDeclared: true}
		if err := f.db.Create(declared).Error; err != nil {
			t.Fatal(err)
		}
		svc := platformadmin.NewService(repository.NewUserRepository(f.db), nil, failingRecorder{}, platformadmin.Config{Declared: platformadmin.NewDeclared([]string{"someone-else-" + sfx + "@test.local"})})
		var reconcileErr error
		logged := captureLog(t, func() { reconcileErr = svc.Reconcile(context.Background()) })
		if reconcileErr != nil {
			t.Fatalf("reconcile: %v", reconcileErr)
		}
		var got models.User
		f.db.First(&got, "id = ?", declared.ID)
		if got.PlatformAdmin || got.PlatformAdminDeclared {
			t.Fatal("reconciliation did not apply its change")
		}
		if !strings.Contains(logged, "audit write failed") {
			t.Fatalf("no audit write failed line: %s", logged)
		}
	})

	t.Run("sign-in and startup reconciliation keep their source and SQL NULL request fields", func(t *testing.T) {
		target := &models.User{ID: uuid.New(), ZitadelSubject: "reconciled-" + sfx, Email: "reconciled-" + sfx + "@test.local"}
		if err := f.db.Create(target).Error; err != nil {
			t.Fatal(err)
		}
		recorder := svcaudit.New(f.db)
		users := repository.NewUserRepository(f.db)
		listed := platformadmin.NewService(users, nil, recorder, platformadmin.Config{Declared: platformadmin.NewDeclared([]string{target.Email})})
		if err := listed.ApplyDeclared(t.Context(), target, auth.BrowserIdentity{Email: target.Email, EmailVerified: true}); err != nil {
			t.Fatal(err)
		}
		unlisted := platformadmin.NewService(users, nil, recorder, platformadmin.Config{Declared: platformadmin.NewDeclared([]string{"other-" + sfx + "@test.local"})})
		if err := unlisted.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		events := f.events(t, "resource_id = ? AND resource_type = 'user'", target.ID.String())
		if len(events) != 2 {
			t.Fatalf("reconciliation events: %+v", events)
		}
		for i, want := range []struct{ action, source, display, initiator string }{
			{platformadmin.ActionDeclared, "sign-in", "sign_in", `"kind": "sign_in"`},
			{platformadmin.ActionUndeclared, "startup", "startup", `"kind": "startup"`},
		} {
			ev := events[i]
			if ev.Action != want.action || str(ev.ActorType) != "system" || str(ev.ActorDisplay) != want.display ||
				str(ev.UserID) != target.ID.String() || ev.IP != nil || ev.UA != nil || ev.Route != nil ||
				!strings.Contains(str(ev.Details), `"source": "`+want.source+`"`) ||
				!strings.Contains(str(ev.Initiator), want.initiator) {
				t.Errorf("reconciliation event for %s: %+v", want.source, ev)
			}
		}
	})

	t.Run("a failed write is logged and the request completes", func(t *testing.T) {
		name := "writers-broken-" + sfx
		w := f.send(t, http.MethodPost, "/api/v2/organizations", `{"data":{"type":"organizations","attributes":{"name":"`+name+`","email":"b@test.local"}}}`)
		if w.Code != http.StatusCreated {
			t.Fatalf("create: %d", w.Code)
		}
		var org models.Organization
		f.db.Where("name = ?", name).First(&org)
		// Remove the chain's head behind its rows, so the insert trigger raises on the next event.
		if err := audittest.Corrupt(f.af, f.name, `DELETE FROM public.audit_chain_heads WHERE chain_scope = 'org:`+org.ID.String()+`'`); err != nil {
			t.Fatal(err)
		}
		var code int
		logged := captureLog(t, func() {
			code = f.send(t, http.MethodPatch, "/api/v2/organizations/"+name, `{"data":{"type":"organizations","attributes":{"description":"after"}}}`).Code
		})
		if code != http.StatusOK {
			t.Fatalf("the update did not complete: %d", code)
		}
		if !strings.Contains(logged, "audit write failed") {
			t.Fatalf("no audit write failed line in the log: %s", logged)
		}
	})
}

// failingRecorder refuses every event.
type failingRecorder struct{}

func (failingRecorder) Record(context.Context, coreaudit.Event) error {
	return errors.New("recorder down")
}

func (failingRecorder) RecordAll(context.Context, []coreaudit.Event) error {
	return errors.New("recorder down")
}
func (r failingRecorder) WithTx(*gorm.DB) coreaudit.Recorder { return r }

// captureLog runs fn with the API logger writing to a pipe and returns what it wrote. The logger binds
// os.Stdout when it is initialized, so both are swapped for the duration and restored afterwards.
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	logger.Init("")
	done := make(chan string)
	go func() {
		var b bytes.Buffer
		_, _ = io.Copy(&b, r)
		done <- b.String()
	}()
	fn()
	os.Stdout = stdout
	logger.Init("")
	_ = w.Close()
	return <-done
}

// TestActorDisplay proves AC-11: a session event carries the user and their email, a user-token event
// the token's name, ID and kind and the token's user, and both keep those values after the email
// changes and the token is deleted.
func TestActorDisplay(t *testing.T) {
	f := newWriterFixture(t)
	orgName := "actor-" + uuid.NewString()[:8]
	if w := f.send(t, http.MethodPost, "/api/v2/organizations", `{"data":{"type":"organizations","attributes":{"name":"`+orgName+`","email":"a@test.local"}}}`); w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	var org models.Organization
	if err := f.db.Where("name = ?", orgName).First(&org).Error; err != nil {
		t.Fatal(err)
	}
	if w := f.sendSession(t, http.MethodPatch, "/api/v2/organizations/"+orgName, `{"data":{"type":"organizations","attributes":{"description":"by session"}}}`); w.Code != http.StatusOK {
		t.Fatalf("session update: %d %s", w.Code, w.Body.String())
	}
	if w := f.send(t, http.MethodPatch, "/api/v2/organizations/"+orgName, `{"data":{"type":"organizations","attributes":{"description":"by token"}}}`); w.Code != http.StatusOK {
		t.Fatalf("token update: %d %s", w.Code, w.Body.String())
	}
	read := func() (session, token storedEvent) {
		evs := f.events(t, "organization_id = ? AND action = 'update'", org.ID)
		if len(evs) != 2 {
			t.Fatalf("%d update events, want 2", len(evs))
		}
		return evs[0], evs[1]
	}
	check := func(label string) (storedEvent, storedEvent) {
		t.Helper()
		session, token := read()
		if str(session.ActorType) != "user" || str(session.AuthMethod) != "session" || str(session.ActorDisplay) != f.user.Email ||
			str(session.UserID) != f.user.ID.String() || session.TokenID != nil {
			t.Fatalf("%s: session event %+v", label, session)
		}
		if str(token.ActorType) != "token" || str(token.ActorDisplay) != "writer token" || str(token.TokenID) != f.keyID.String() ||
			str(token.TokenKind) != "user" || str(token.UserID) != f.user.ID.String() {
			t.Fatalf("%s: token event %+v", label, token)
		}
		return session, token
	}
	session, token := check("as recorded")
	feed := f.send(t, http.MethodGet, "/api/v2/activities", "")
	type activityResource struct {
		ID string `json:"id"`
	}
	var personal struct {
		Data []activityResource `json:"data"`
	}
	if err := json.Unmarshal(feed.Body.Bytes(), &personal); err != nil || feed.Code != http.StatusOK {
		t.Fatalf("the user's own feed: %d (%v)", feed.Code, err)
	}
	for _, ev := range []storedEvent{session, token} {
		if !slices.Contains(personal.Data, activityResource{ID: ev.ID}) {
			t.Errorf("the user's own feed is missing the %s update %s", str(ev.ActorType), ev.ID)
		}
	}
	if err := f.db.Model(&models.User{}).Where("id = ?", f.user.ID).Update("email", "changed-"+f.user.Email).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Where("id = ?", f.keyID).Delete(&models.APIKey{}).Error; err != nil {
		t.Fatal(err)
	}
	check("after the email change and the token's deletion")
}
