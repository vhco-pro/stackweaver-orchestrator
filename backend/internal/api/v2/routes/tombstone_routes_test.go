// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

func TestTombstoneRoutes(t *testing.T) {
	h := setupGoldenHarness(t)
	seedAnswerObjects(t, h)
	for family, table := range otherOrganizationFamilies {
		if id, ok := firstID(h.db, table); ok {
			h.families[family] = id
		}
	}
	var owner models.User
	if err := h.db.Raw("SELECT u.* FROM users u JOIN api_keys k ON k.user_id = u.id WHERE k.name = ?", "golden-harness").Take(&owner).Error; err != nil {
		t.Fatal(err)
	}
	session, _, err := auth.NewSessions(repository.NewBrowserSessionRepository(h.db), auth.DefaultSessionLimits, time.Now).
		Start(&models.BrowserSession{UserID: owner.ID, ZitadelSubject: owner.ZitadelSubject, ZitadelSID: "tombstones", Email: owner.Email})
	if err != nil {
		t.Fatal(err)
	}
	requestBodies := map[string]string{
		"POST /api/v2/organizations/:name/ansible/playbooks/actions/bulk-import":    `{"data":{"type":"ansible-playbooks","attributes":{"repository":"owner/repo","branch":"main","playbooks":[{"path":"site.yml"}]}}}`,
		"POST /api/v2/organizations/:name/ansible/playbooks/actions/find-or-create": `{"data":{"type":"ansible-playbooks","attributes":{"repository":"owner/repo","branch":"main","path":"site.yml"}}}`,
		"POST /api/v2/organizations/:name/ansible/schedules":                        `{"data":{"type":"schedules","attributes":{"name":"tick","schedule-type":"job_template","cron-expression":"0 1 * * *","timezone":"UTC"}}}`,
		"POST /api/v2/organizations/:name/oidc-configurations":                      `{"data":{"type":"aws-oidc-configurations","attributes":{"role-arn":"arn:aws:iam::123456789012:role/test"}}}`,
		"PATCH /api/v2/ansible/notification-templates/:id":                          `{"data":{"type":"ansible-notification-templates","attributes":{"description":"test"}}}`,
		"PATCH /api/v2/ansible/schedules/:schedule_id":                              `{"data":{"type":"schedules","attributes":{"description":"test"}}}`,
	}
	send := func(route gin.RouteInfo, path string) *httptest.ResponseRecorder {
		key := route.Method + " " + route.Path
		body := requestBodies[key]
		if body == "" {
			body = answerBodies[key]
		}
		if route.Path == "/api/v2/organizations/:name/ansible/vcs-playbook-files" {
			path += "?repository=owner/repo&branch=main"
		}
		if body == "" {
			body = "{}"
		}
		body = strings.ReplaceAll(body, "{id}", path[strings.LastIndex(path, "/")+1:])
		req := httptest.NewRequestWithContext(t.Context(), route.Method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: session})
		browserHeaders(req)
		rec := httptest.NewRecorder()
		h.router.ServeHTTP(rec, req)
		return rec
	}

	// These requests carry a token of their own instead of a session.
	upload := models.ConfigurationVersion{WorkspaceID: h.families["workspaces"], Status: models.ConfigurationVersionStatusPending}
	if err := h.db.Create(&upload).Error; err != nil {
		t.Fatal(err)
	}
	stage := models.TaskStage{ID: "ts-retained", RunID: h.families["runs"], Stage: models.TaskStagePostPlan, Status: models.TaskStageStatusRunning}
	result := models.TaskResult{ID: "taskrs-retained", TaskStageID: stage.ID, TaskName: "check", TaskURL: "https://tasks.example.test", EnforcementLevel: "advisory", Status: models.TaskResultStatusRunning}
	if err := h.db.Where("run_id = ? AND stage = ?", stage.RunID, stage.Stage).Delete(&models.TaskStage{}).Error; err != nil {
		t.Fatal(err)
	}
	for _, row := range []any{&stage, &result} {
		if err := h.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	withToken := func(method, path, bearer, body string) int {
		req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		h.router.ServeHTTP(rec, req)
		return rec.Code
	}
	callback, callbackBody := "/api/v2/task-results/"+result.ID+"/callback", `{"data":{"type":"task-results","attributes":{"status":"running"}}}`
	planJSON := "/api/v2/plans/" + stage.RunID + "/json-output"
	if err := h.db.Model(&models.Run{}).Where("id = ?", stage.RunID).Update("plan_output", `{"format_version":"1.2"}`).Error; err != nil {
		t.Fatal(err)
	}
	var planned models.Run
	if err := h.db.Take(&planned, "id = ?", stage.RunID).Error; err != nil {
		t.Fatal(err)
	}
	digest, err := runtask.PlanContentDigest(&planned)
	if err != nil {
		t.Fatal(err)
	}
	taskToken := terraform.MintTaskPlanToken(terraform.TaskPlanTokenClaims{
		ResultID: result.ID, RunID: planned.ID, StageID: stage.ID, WorkspaceID: planned.WorkspaceID,
		Purpose: models.TaskPlanStructure, PlanSHA256: digest,
	})
	if code := withToken(http.MethodPatch, callback, taskToken, callbackBody); code != http.StatusOK {
		t.Fatalf("the callback of a live run = %d", code)
	}
	if code := withToken(http.MethodGet, planJSON, taskToken, ""); code != http.StatusOK {
		t.Fatalf("the plan of a live run = %d", code)
	}

	// Keep the organization and its membership live while testing the Terraform
	// descendants and project-owned Ansible objects.
	stamp := func(table string, model any) {
		t.Helper()
		var ids []string
		if err := h.db.Table(table).Pluck("id", &ids).Error; err != nil || len(ids) == 0 {
			t.Fatalf("finding %s: %v, %v", table, ids, err)
		}
		if err := h.db.Model(model).Where("id IN ?", ids).UpdateColumn("deleted_at", time.Now()).Error; err != nil {
			t.Fatal(err)
		}
	}
	stamp("workspaces", &models.Workspace{})
	stamp("projects", &models.Project{})

	projectFamilies := map[string]bool{
		"workspaces": true, "projects": true, "runs": true, "plans": true, "applies": true,
		"state-versions": true, "state-version-outputs": true, "configuration-versions": true,
		"variables": true, "job-templates": true, "playbooks": true, "jobs": true,
	}
	orgFamilies := map[string]bool{
		"organizations": true, "inventories": true, "inventory-sources": true, "inventory-syncs": true,
		"credentials": true, "notification-templates": true, "workflows": true, "workflow-jobs": true,
		"workflow-node-jobs": true, "workflow-nodes": true, "workflow-edges": true, "schedules": true,
		"hosts": true, "groups": true, "varsets": true, "agent-pools": true, "runners": true, "teams": true,
		"organization-memberships": true, "identity-bindings": true, "pull-secrets": true, "run-images": true,
		"registry-providers": true, "credential-types": true, "work-items": true,
	}
	check := func(families map[string]bool) {
		t.Helper()
		var compared int
		for _, route := range h.router.Routes() {
			switch route.Method {
			case http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodDelete:
			default:
				continue
			}
			if !strings.HasPrefix(route.Path, "/api/v2/") || strings.HasPrefix(route.Path, "/api/v2/runner/") {
				continue
			}
			pattern, path := strings.Split(route.Path, "/"), h.buildPath(route.Path)
			parts := strings.Split(path, "/")
			var targeted bool
			for i, part := range pattern {
				if i > 0 && strings.HasPrefix(part, ":") && parts[i] != missingID && families[pattern[i-1]] {
					targeted = true
				}
			}
			if !targeted {
				continue
			}
			want := http.StatusNotFound
			if status, ok := answerStatuses[route.Method+" "+route.Path]; ok {
				want = status
			}
			rec := send(route, path)
			if rec.Code != want {
				t.Errorf("%s %s = %d %.230s, want %d", route.Method, route.Path, rec.Code, rec.Body.String(), want)
			}
			compared++
		}
		if compared < 35 {
			t.Fatalf("only checked %d routes", compared)
		}
		t.Logf("checked %d routes", compared)
	}
	check(projectFamilies)
	for _, request := range []struct{ method, path, bearer, body string }{
		{http.MethodPut, "/api/v2/configuration-versions/" + upload.ID + "/upload?token=" + upload.UploadToken, "", "archive"},
		{http.MethodPatch, callback, taskToken, callbackBody},
		{http.MethodGet, planJSON, taskToken, ""},
	} {
		if code := withToken(request.method, request.path, request.bearer, request.body); code != http.StatusNotFound {
			t.Errorf("%s %s = %d, want 404", request.method, strings.Split(request.path, "?")[0], code)
		}
	}

	org := h.named["org_name"]
	for _, path := range []string{
		"/api/v2/organizations/" + org + "/workspaces",
		"/api/v2/organizations/" + org + "/projects",
		"/api/v2/dashboard/operations",
		"/api/v2/dashboard/stats",
	} {
		rec := send(gin.RouteInfo{Method: http.MethodGet}, path)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d %.230s", path, rec.Code, rec.Body.String())
		}
		for family := range projectFamilies {
			if id := h.families[family]; id != "" && strings.Contains(rec.Body.String(), `"`+id+`"`) {
				t.Errorf("GET %s displays retained %s %s", path, family, id)
			}
		}
	}
	stamp("organizations", &models.Organization{})
	check(orgFamilies)
}

func TestTombstoneRemoteStateRead(t *testing.T) {
	f := setupScopedTokens(t)
	token := f.stateToken(t, "read")
	version := models.StateVersion{WorkspaceID: f.wsInP.ID, Version: 1}
	if err := f.h.db.Create(&version).Error; err != nil {
		t.Fatal(err)
	}
	current := "/api/v2/workspaces/" + f.wsInP.ID + "/current-state-version"
	download := "/api/v2/state-versions/" + version.ID + "/download"
	if rec := f.do(t, token, http.MethodGet, current, nil); rec.Code != http.StatusOK {
		t.Fatalf("reading the live version = HTTP %d: %s", rec.Code, rec.Body)
	}
	repo := repository.NewWorkspaceRepository(f.h.db)
	if retired, err := repo.Tombstone(f.wsInP.ID, f.owner.ID); !retired || err != nil {
		t.Fatalf("tombstoning the workspace = %v, %v", retired, err)
	}
	for _, path := range []string{current, download} {
		if rec := f.do(t, token, http.MethodGet, path, nil); rec.Code != http.StatusNotFound {
			t.Errorf("reading state through %s = HTTP %d, want 404", path, rec.Code)
		}
	}
}

// A router without storage says so when a state is downloaded, as the other storage routes do.
func TestStateDownloadWithoutStorage(t *testing.T) {
	f := setupScopedTokens(t)
	version := models.StateVersion{WorkspaceID: f.wsInP.ID, Version: 1}
	if err := f.h.db.Create(&version).Error; err != nil {
		t.Fatal(err)
	}
	rec := f.do(t, f.stateToken(t, "read"), http.MethodGet, "/api/v2/state-versions/"+version.ID+"/download", nil)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "Storage client not initialized") {
		t.Errorf("downloading a state without storage = HTTP %d: %s", rec.Code, rec.Body)
	}
}

// brokenStore fails every request the way an Azure or S3 client does, with the service's address in
// the error. Its text also holds the words that once decided a status.
type brokenStore struct{ *storagetest.Memory }

var errBrokenStore = errors.New("GET https://internalaccount.blob.example/internalcontainer: 403, tenant not found, account locked")

func (brokenStore) Get(context.Context, string) ([]byte, error) { return nil, errBrokenStore }

func (brokenStore) GetStream(context.Context, string) (io.ReadCloser, error) {
	return nil, errBrokenStore
}

func (brokenStore) Stat(context.Context, string) (storage.ObjectInfo, error) {
	return storage.ObjectInfo{}, errBrokenStore
}

func (brokenStore) Put(context.Context, string, []byte) error { return errBrokenStore }

// TestStorageErrorsStayOutOfAnswers: a storage failure is a 500 with a fixed text. The error itself
// names the platform's account and container, which no tenant may read.
func TestStorageErrorsStayOutOfAnswers(t *testing.T) {
	f := setupScopedTokens(t, v2routes.WithStorage(brokenStore{storagetest.NewMemory()}))
	version := models.StateVersion{WorkspaceID: f.wsInP.ID, Version: 1}
	upload := models.ConfigurationVersion{WorkspaceID: f.wsInP.ID, Status: models.ConfigurationVersionStatusPending, UploadToken: uuid.NewString()}
	for _, row := range []any{&version, &upload} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	remove := map[string]any{"data": map[string]any{"type": "state-versions", "attributes": map[string]any{"address": "null_resource.a"}}}
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"removing a resource":       f.do(t, f.stateToken(t, "write"), http.MethodPost, "/api/v2/workspaces/"+f.wsInP.ID+"/state-versions/remove-resource", remove),
		"uploading a configuration": f.do(t, "", http.MethodPut, "/api/v2/configuration-versions/"+upload.ID+"/upload?token="+upload.UploadToken, "configuration"),
	} {
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "internal"+"account") {
			t.Errorf("%s = HTTP %d: %s, want a 500 without the storage error", name, rec.Code, rec.Body)
		}
	}
}
