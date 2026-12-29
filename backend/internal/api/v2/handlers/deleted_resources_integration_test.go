// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestDeletedResources(t *testing.T) {
	auditFixture := audittest.New(t)
	db, err := auditFixture.Open(auditFixture.CloneTemplate(), audittest.App)
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	f := orgVersionFixtureOn(t, db)
	f.creator.Username = "recovery-owner-" + f.sfx
	if err := f.db.Model(f.creator).Update("username", f.creator.Username).Error; err != nil {
		t.Fatal(err)
	}
	org := f.createOrg(t, "recovery-"+f.sfx)
	other := f.createOrg(t, "recovery-other-"+f.sfx)
	orgs := repository.NewOrganizationRepository(f.db)
	projects := repository.NewProjectRepository(f.db)
	workspaces := repository.NewWorkspaceRepository(f.db)
	teams := repository.NewTeamRepository(f.db)
	for _, id := range []uuid.UUID{org.ID, other.ID} {
		t.Cleanup(func() {
			if _, err := orgs.Remove(id); err != nil {
				t.Errorf("cleaning up organization: %v", err)
			}
		})
	}
	viewer := models.User{ID: uuid.New(), ZitadelSubject: "recovery-viewer-" + f.sfx, Email: "recovery-viewer-" + f.sfx + "@test.local"}
	admin := models.User{ID: uuid.New(), ZitadelSubject: "recovery-admin-" + f.sfx, Email: "recovery-admin-" + f.sfx + "@test.local", PlatformAdmin: true}
	for _, user := range []*models.User{&viewer, &admin} {
		if err := f.db.Create(user).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := f.db.Delete(user).Error; err != nil {
				t.Errorf("cleaning up user: %v", err)
			}
		})
	}
	var viewers models.Team
	if err := f.db.Take(&viewers, "organization_id = ? AND name = ?", org.ID, models.TeamNameViewers).Error; err != nil {
		t.Fatal(err)
	}
	member := models.TeamMember{TeamID: viewers.ID, UserID: viewer.ID}
	if err := f.db.Create(&member).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Where("team_id = ? AND user_id = ?", viewers.ID, viewer.ID).Delete(&models.TeamMember{}).Error; err != nil {
			t.Errorf("cleaning up membership: %v", err)
		}
	})
	project := models.Project{OrganizationID: org.ID, Name: "recovery"}
	otherProject := models.Project{OrganizationID: other.ID, Name: "private"}
	for _, p := range []*models.Project{&project, &otherProject} {
		if err := f.db.Create(p).Error; err != nil {
			t.Fatal(err)
		}
	}
	workspace := models.Workspace{ProjectID: project.ID, Name: "app"}
	otherWorkspace := models.Workspace{ProjectID: otherProject.ID, Name: "private"}
	for _, w := range []*models.Workspace{&workspace, &otherWorkspace} {
		if err := f.db.Create(w).Error; err != nil {
			t.Fatal(err)
		}
	}
	for i, serial := range []int{20, 7} {
		state := models.StateVersion{WorkspaceID: workspace.ID, Version: i + 1, Serial: &serial, Size: int64(i + 10)}
		if err := f.db.Create(&state).Error; err != nil {
			t.Fatal(err)
		}
	}

	version := models.ConfigurationVersion{WorkspaceID: workspace.ID}
	if err := f.db.Create(&version).Error; err != nil {
		t.Fatal(err)
	}
	run := models.Run{WorkspaceID: workspace.ID, ConfigurationVersionID: &version.ID, Operation: models.RunOperationPlanOnly, Status: models.RunStatusDiscarded}
	if err := f.db.Create(&run).Error; err != nil {
		t.Fatal(err)
	}
	for _, w := range []*models.Workspace{&workspace, &otherWorkspace} {
		if removed, err := workspaces.Tombstone(w.ID, f.creator.ID); !removed || err != nil {
			t.Fatalf("tombstoning workspace: %t, %v", removed, err)
		}
	}

	resolver := middleware.NewDBOrgResolver(f.db)
	router := storedAsSentRouter()
	router.Use(func(c *gin.Context) {
		if kind := c.GetHeader("X-Test-Kind"); kind != "" {
			c.Set("auth_method", "api_key")
			if kind == "platform-admin" {
				kind = models.APIKeyKindUser
				c.Set("api_key_scopes", []string{apikey.PlatformAdminScope})
			}
			c.Set("token_kind", kind)
			c.Set("token_org_id", other.ID)
			c.Set("api_key", &models.APIKey{Kind: kind, OrganizationID: &other.ID})
		}
		c.Next()
	})
	router.Use(middleware.OrgResolutionWall(resolver))
	authService := auth.NewService(repository.NewUserRepository(f.db))
	keyService := apikey.NewService(repository.NewAPIKeyRepository(f.db), orgs, projects, teams)
	authService.SetAPIKeyService(keyService)
	recovery := NewDeletedResourcesHandler(f.db, orgs, projects, workspaces, authService,
		rbac.NewServiceWithTeams(orgs, teams, projects), resolver, platformadmin.NewService(nil, authService, nil, platformadmin.Config{}))
	recovery.Register(router.Group("/api/v2"))

	call := func(method, path string, user uuid.UUID, kind, body string, want int) []byte {
		t.Helper()
		return callDeletedResource(t, router, method, path, user, kind, body, want)
	}
	list := func(path string, user uuid.UUID, kind string) []json.RawMessage {
		t.Helper()
		var result struct{ Data []json.RawMessage }
		if err := json.Unmarshal(call(http.MethodGet, path, user, kind, "", 200), &result); err != nil || result.Data == nil {
			t.Fatalf("reading list: %+v, %v", result, err)
		}
		return result.Data
	}

	workspaceList := "/organizations/" + org.Name + "/deleted-workspaces"
	root := "/deleted-workspaces/" + workspace.ID + "/actions/"
	items := list(workspaceList, f.creator.ID, "user")
	if len(items) != 1 {
		t.Fatalf("workspaces = %s", items)
	}
	for _, expected := range []string{`"state-version-count":2`, `"state-bytes":21`, `"current-state-serial":7`, `"project":"recovery"`, `"configuration-version-count":1`, `"run-count":1`, `"deleted-by":"` + f.creator.Username + `"`} {
		if !strings.Contains(string(items[0]), expected) {
			t.Errorf("want %s in %s", expected, items[0])
		}
	}
	call(http.MethodGet, workspaceList, viewer.ID, "", "", 403)
	call(http.MethodPost, "/deleted-workspaces/"+otherWorkspace.ID+"/actions/restore", viewer.ID, "", "", 404)
	call(http.MethodPost, root+"restore", f.creator.ID, "org", "", 404)
	call(http.MethodPost, root+"restore", f.creator.ID, "", storedAsSentDocument(t, "deleted-workspaces", map[string]any{"project-id": otherProject.ID}), 422)
	// Model an executing row left under the tombstone.
	if err := f.db.Model(&run).Update("status", models.RunStatusPlanning).Error; err != nil {
		t.Fatal(err)
	}
	t.Run("executing work", func(t *testing.T) {
		body := callDeletedResource(t, router, http.MethodPost, root+"restore", f.creator.ID, "", "", 409)
		if !strings.Contains(string(body), run.ID) {
			t.Errorf("restore conflict did not name the run: %s", body)
		}
	})
	if err := f.db.Model(&run).Update("status", models.RunStatusDiscarded).Error; err != nil {
		t.Fatal(err)
	}
	t.Run("name taken", func(t *testing.T) {
		taken := models.Workspace{ProjectID: project.ID, Name: workspace.Name}
		if err := f.db.Create(&taken).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Unscoped().Delete(&models.Workspace{}, "id = ?", taken.ID) })
		body := callDeletedResource(t, router, http.MethodPost, root+"restore", f.creator.ID, "", "", 409)
		// workspace-names is refused on a workspace restore, so the error must point at name.
		if !strings.Contains(string(body), `"pointer":"/data/attributes/name"`) {
			t.Errorf("conflict does not point at the name: %s", body)
		}
	})
	call(http.MethodPost, root+"restore", f.creator.ID, "", "", 200)
	var restored models.Workspace
	if err := f.db.Take(&restored, "id = ?", workspace.ID).Error; err != nil || restored.ProjectID != project.ID || !strings.Contains(restored.LockedReason, " by "+f.creator.Username) {
		t.Fatalf("restored workspace = %+v, %v", restored, err)
	}
	if unlocked, err := workspaces.Unlock(workspace.ID, &repository.LockHolder{UserID: f.creator.ID}); !unlocked || err != nil {
		t.Fatalf("unlocking restored workspace: %t, %v", unlocked, err)
	}
	if removed, err := projects.Tombstone(project.ID, f.creator.ID); !removed || err != nil {
		t.Fatalf("tombstoning project: %t, %v", removed, err)
	}
	items = list("/organizations/"+org.Name+"/deleted-projects", f.creator.ID, "")
	if len(items) != 1 || !strings.Contains(string(items[0]), `"workspace-count":1`) || !strings.Contains(string(items[0]), `"state-bytes":21`) {
		t.Errorf("projects = %s", items)
	}
	conflictingProject := models.Project{OrganizationID: org.ID, Name: "conflicting"}
	if err := f.db.Create(&conflictingProject).Error; err != nil {
		t.Fatal(err)
	}
	conflictingWorkspace := models.Workspace{ProjectID: conflictingProject.ID, Name: workspace.Name}
	if err := f.db.Create(&conflictingWorkspace).Error; err != nil {
		t.Fatal(err)
	}
	projectRoot := "/deleted-projects/" + project.ID.String() + "/actions/"
	conflict := call(http.MethodPost, projectRoot+"restore", f.creator.ID, "", "", 409)
	if !strings.Contains(string(conflict), "/data/attributes/workspace-names/"+workspace.ID) {
		t.Errorf("conflict does not identify the workspace: %s", conflict)
	}
	call(http.MethodPost, projectRoot+"restore", f.creator.ID, "", storedAsSentDocument(t, "deleted-projects",
		map[string]any{"workspace-names": map[string]string{workspace.ID: "restored-app"}}), 200)
	if err := f.db.Take(&restored, "id = ?", workspace.ID).Error; err != nil || restored.Name != "restored-app" || !restored.Locked {
		t.Fatalf("restored workspace name = %q, locked = %t, %v", restored.Name, restored.Locked, err)
	}
	if unlocked, err := workspaces.Unlock(workspace.ID, &repository.LockHolder{UserID: f.creator.ID}); !unlocked || err != nil {
		t.Fatalf("unlocking restored workspace: %t, %v", unlocked, err)
	}
	if removed, err := projects.Tombstone(project.ID, f.creator.ID); !removed || err != nil {
		t.Fatalf("tombstoning restored project: %t, %v", removed, err)
	}
	call(http.MethodPost, projectRoot+"purge", f.creator.ID, "", "", 204)
	if err := f.db.Unscoped().Delete(&conflictingWorkspace).Error; err != nil {
		t.Fatal(err)
	}

	retainedProject := models.Project{OrganizationID: org.ID, Name: "retained-under-org"}
	if err := f.db.Create(&retainedProject).Error; err != nil {
		t.Fatal(err)
	}
	retainedWorkspace := models.Workspace{ProjectID: retainedProject.ID, Name: "retain"}
	if err := f.db.Create(&retainedWorkspace).Error; err != nil {
		t.Fatal(err)
	}
	state := models.StateVersion{WorkspaceID: retainedWorkspace.ID, Version: 1, Size: 31}
	if err := f.db.Create(&state).Error; err != nil {
		t.Fatal(err)
	}
	_, orgToken, err := keyService.CreateOrganizationToken(f.creator.ID, org.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	var pool models.AgentPool
	if err := f.db.Take(&pool, "organization_id = ?", org.ID).Error; err != nil {
		t.Fatal(err)
	}
	_, poolToken, err := keyService.CreateAgentToken(f.creator.ID, pool.ID, org.ID, "recovery test")
	if err != nil {
		t.Fatal(err)
	}
	checkTokens := func(want int) {
		t.Helper()
		for _, token := range []string{orgToken, poolToken} {
			context, _ := gin.CreateTestContext(httptest.NewRecorder())
			context.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/register", nil)
			err := authService.Authenticate(context, token)
			got := http.StatusOK
			var rejection *auth.AuthError
			if errors.As(err, &rejection) {
				got = rejection.Status
			} else if err != nil {
				t.Fatalf("authenticating test token: %v", err)
			}
			if got != want {
				t.Fatalf("token authentication = %d, want %d", got, want)
			}
		}
	}
	checkTokens(http.StatusOK)
	if code, body := storedAsSentCall(t, tombstoneDeleteRouter(f), http.MethodDelete, "/api/v2/organizations/"+org.Name, f.creator.ID, ""); code != 204 {
		t.Fatalf("deleting organization = %d (%s)", code, body)
	}
	checkTokens(http.StatusUnauthorized)
	orgRoot := "/deleted-organizations/" + org.ID.String() + "/actions/"
	for _, path := range []string{
		"/deleted-workspaces/" + retainedWorkspace.ID + "/actions/restore",
		"/deleted-projects/" + retainedProject.ID.String() + "/actions/restore",
	} {
		if body := call(http.MethodPost, path, f.creator.ID, "user", "", 409); !strings.Contains(string(body), `"the parent is deleted: restore the organization first"`) {
			t.Errorf("restore under a deleted organization = %s", body)
		}
		call(http.MethodPost, path, viewer.ID, "", "", 404)
	}
	for _, action := range []string{"restore", "purge"} {
		call(http.MethodPost, orgRoot+action, f.creator.ID, "org", "", 403)
		call(http.MethodPost, orgRoot+action, viewer.ID, "", "", 404)
	}
	call(http.MethodGet, "/deleted-organizations", f.creator.ID, "org", "", 403)
	if len(list("/deleted-organizations", admin.ID, "user")) != 0 {
		t.Error("an administrator's unscoped token saw a deleted organization outside its memberships")
	}
	if len(list("/deleted-organizations", viewer.ID, "")) != 0 {
		t.Error("viewer saw a deleted organization")
	}
	for _, actor := range []struct {
		id   uuid.UUID
		kind string
	}{{f.creator.ID, ""}, {f.creator.ID, "user"}, {admin.ID, ""}, {admin.ID, "platform-admin"}} {
		items = list("/deleted-organizations", actor.id, actor.kind)
		found := false
		for _, item := range items {
			if strings.Contains(string(item), org.ID.String()) {
				found = true
				for _, expected := range []string{`"state-version-count":1`, `"state-bytes":31`, `"workspace-count":1`} {
					if !strings.Contains(string(item), expected) {
						t.Errorf("want %s in %s", expected, item)
					}
				}
			}
		}
		if !found {
			t.Errorf("deleted organization missing for %s", actor.id)
		}
	}
	call(http.MethodPost, orgRoot+"restore", f.creator.ID, "user", "", 200)
	checkTokens(http.StatusUnauthorized)
	if unlocked, err := workspaces.Unlock(retainedWorkspace.ID, &repository.LockHolder{UserID: f.creator.ID}); !unlocked || err != nil {
		t.Fatalf("unlocking restored workspace: %t, %v", unlocked, err)
	}
	if removed, err := orgs.Tombstone(org.ID, f.creator.ID); !removed || err != nil {
		t.Fatalf("tombstoning restored organization: %t, %v", removed, err)
	}
	call(http.MethodPost, orgRoot+"purge", admin.ID, "user", "", 404)
	call(http.MethodPost, orgRoot+"purge", admin.ID, "", "", 204)
	for _, event := range []struct {
		ref, action string
		actor       uuid.UUID
	}{{workspace.ID, "restore", f.creator.ID}, {project.ID.String(), "purge", f.creator.ID}, {org.ID.String(), "delete", f.creator.ID}, {org.ID.String(), "restore", f.creator.ID}, {org.ID.String(), "purge", admin.ID}} {
		var n int64
		if err := f.db.Model(&models.AuditLog{}).Where("resource_ref = ? AND action = ? AND user_id = ?", event.ref, event.action, event.actor).Count(&n).Error; err != nil || n != 1 {
			t.Errorf("audit event %+v = %d, %v", event, n, err)
		}
	}
}

func callDeletedResource(t *testing.T, router http.Handler, method, path string, user uuid.UUID, kind, body string, want int) []byte {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, "/api/v2"+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/vnd.api+json")
	req.Header.Set("X-Test-User", user.String())
	req.Header.Set("X-Test-Kind", kind)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != want {
		t.Fatalf("%s %s = %d (%s), want %d", method, path, rec.Code, rec.Body, want)
	}
	return rec.Body.Bytes()
}
