// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Integration tests for run images (#933, D6, AC29, AC27): a run image is saved and a job starts
// with it only from a registry images.allowed_registries lists, any registry when it is empty; a
// run's job token names the image its level rule resolves, with the level it came from.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestRunImages

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/settings"
)

func TestRunImages_SaveRefusesARegistryOutsideTheAllowlist(t *testing.T) {
	f := setupPlatformAdminFixture(t)
	t.Cleanup(func() { f.db.Where("organization_id = ?", f.orgA.ID).Delete(&models.RunImage{}) })
	orgs := repository.NewOrganizationRepository(f.db)
	h := NewRunImageHandler(f.db, orgs, f.authSvc, rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)))
	r := platformAdminRouter()
	r.POST("/api/v2/organizations/:name/run-images", h.Create)
	r.PATCH("/api/v2/run-images/:id", h.Update)
	r.GET("/api/v2/organizations/:name/run-images", h.List)
	create := func(attrs string) (int, string) {
		rec := platformAdminCall(t, r, http.MethodPost, "/api/v2/organizations/"+f.orgA.Name+"/run-images", browserAs(f.owner), `{"data":{"type":"run-images","attributes":`+attrs+`}}`)
		return rec.Code, rec.Body.String()
	}

	// Empty: any registry.
	if code, body := create(`{"name":"anywhere","kind":"tofu","image":"quay.io/acme/tofu-aws:1.10"}`); code != http.StatusCreated {
		t.Fatalf("an empty allowlist refused a run image: %d %s", code, body)
	}

	h.allowed = []string{"ghcr.io/acme"}
	code, body := create(`{"name":"outside","kind":"tofu","image":"docker.io/library/alpine:3"}`)
	if code != http.StatusUnprocessableEntity || !strings.Contains(body, "images.allowed_registries") {
		t.Fatalf("a registry outside the allowlist = %d %s, want 422 naming the setting", code, body)
	}
	code, body = create(`{"name":"inside","kind":"ansible","image":"ghcr.io/acme/ee:24","digest":"sha256:` + strings.Repeat("ab", 32) + `"}`)
	if code != http.StatusCreated {
		t.Fatalf("a listed registry = %d %s", code, body)
	}
	var doc struct {
		Data struct {
			ID         string         `json:"id"`
			Attributes map[string]any `json:"attributes"`
		} `json:"data"`
	}
	_ = json.Unmarshal([]byte(body), &doc)
	if doc.Data.Attributes["image"] != "ghcr.io/acme/ee:24" || doc.Data.Attributes["kind"] != "ansible" {
		t.Errorf("created = %v", doc.Data.Attributes)
	}
	// Moving an image outside the list is refused the same way.
	rec := platformAdminCall(t, r, http.MethodPatch, "/api/v2/run-images/"+doc.Data.ID, browserAs(f.owner), `{"data":{"type":"run-images","attributes":{"image":"docker.io/library/alpine:3"}}}`)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("an update outside the allowlist = %d %s", rec.Code, rec.Body.String())
	}
	for _, bad := range []string{
		`{"name":"x","kind":"terraform","image":"ghcr.io/acme/x"}`,
		`{"name":"x","kind":"tofu","image":"--privileged"}`,
		`{"name":"x","kind":"tofu","image":"ghcr.io/acme/x","digest":"md5:abc"}`,
	} {
		if code, body := create(bad); code != http.StatusUnprocessableEntity {
			t.Errorf("%s = %d %s, want 422", bad, code, body)
		}
	}
	// A member reads, but does not write.
	if rec := platformAdminCall(t, r, http.MethodGet, "/api/v2/organizations/"+f.orgA.Name+"/run-images", browserAs(f.member), ""); rec.Code != http.StatusOK {
		t.Errorf("a member listing run images = %d", rec.Code)
	}
	if rec := platformAdminCall(t, r, http.MethodPost, "/api/v2/organizations/"+f.orgA.Name+"/run-images", browserAs(f.member), `{"data":{"type":"run-images","attributes":{"name":"m","kind":"tofu","image":"ghcr.io/acme/x"}}}`); rec.Code != http.StatusForbidden {
		t.Errorf("a member creating a run image = %d, want 403", rec.Code)
	}
}

func TestRunImages_JobStartRefusesAnImageOutsideTheAllowlist(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	r, svc, h := f.cacheRouterWithHandler(t, store)
	img := &models.RunImage{ID: uuid.New(), OrganizationID: f.orgA, Name: "aws-" + uuid.NewString()[:6], Kind: models.RunImageKindTofu, Image: "quay.io/acme/tofu-aws:1.10", Digest: "sha256:" + strings.Repeat("cd", 32)}
	if err := f.db.Create(img).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", img.ID).Delete(&models.RunImage{}) })
	run := f.seedRun(t, f.runnerA1)
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).Update("run_image_id", img.ID).Error; err != nil {
		t.Fatal(err)
	}

	code, tok := f.mintJobToken(t, r, svc, "a1", run.ID, "job")
	if code != http.StatusOK || tok.Image == nil {
		t.Fatalf("mint = %d %+v, want the run image", code, tok.Image)
	}
	if tok.Image.Ref != "quay.io/acme/tofu-aws:1.10@sha256:"+strings.Repeat("cd", 32) || tok.Image.Level != "workspace" || tok.Image.ID != img.ID.String() {
		t.Errorf("the job token's image = %+v", tok.Image)
	}

	h.allowedRegistries = []string{"ghcr.io"}
	rec := runnerDo(t, r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/token", nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "images.allowed_registries") {
		t.Errorf("a job whose image left the allowlist = %d %s, want 409 naming the setting", rec.Code, rec.Body.String())
	}
}

// Deletion can clear a preparation image when the tool provides a default.
func TestRunImages_DeletePreservesRequiredPreparationImage(t *testing.T) {
	f := setupPlatformAdminFixture(t)
	orgs := repository.NewOrganizationRepository(f.db)
	h := NewRunImageHandler(f.db, orgs, f.authSvc, rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)))
	r := platformAdminRouter()
	r.DELETE("/api/v2/run-images/:id", h.Delete)

	image := &models.RunImage{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "own-prepare", Kind: models.RunImageKindTofu, Image: "registry.example.com/prepare:1"}
	project := &models.Project{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "prepare-images-" + image.ID.String()[:8]}
	ws := &models.Workspace{
		ID: "ws-" + image.ID.String()[:13], ProjectID: project.ID, Name: "prepared",
		PreparationTool: "custom", PreparationCommand: "make", PreparationRunImageID: &image.ID,
	}
	for _, row := range []any{image, project, ws} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		f.db.Unscoped().Where("id = ?", ws.ID).Delete(&models.Workspace{})
		f.db.Unscoped().Where("id = ?", project.ID).Delete(&models.Project{})
		f.db.Where("id = ?", image.ID).Delete(&models.RunImage{})
	})

	path := "/api/v2/run-images/" + image.ID.String()
	rec := platformAdminCall(t, r, http.MethodDelete, path, browserAs(f.owner), "")
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "Choose a replacement preparation image") || !strings.Contains(rec.Body.String(), project.Name+"/"+ws.Name) {
		t.Errorf("delete with custom preparation = %d %s, want conflict with replacement guidance", rec.Code, rec.Body.String())
	}
	var after models.Workspace
	if err := f.db.Take(&after, "id = ?", ws.ID).Error; err != nil {
		t.Fatal(err)
	}
	if after.PreparationRunImageID == nil || *after.PreparationRunImageID != image.ID || after.PreparationCommand != "make" {
		t.Fatalf("refused deletion changed preparation settings: image %v, command %q", after.PreparationRunImageID, after.PreparationCommand)
	}

	team := f.team(t, f.orgA, "image-managers", f.member)
	access := &models.TeamOrganizationAccess{TeamID: team.ID, ManageAgentPools: true}
	if err := f.db.Create(access).Error; err != nil {
		t.Fatal(err)
	}
	for _, deleted := range []bool{false, true} {
		if deleted {
			workspaces := repository.NewWorkspaceRepository(f.db)
			if removed, err := workspaces.Tombstone(ws.ID, f.owner.ID); err != nil || !removed {
				t.Fatalf("deleting the workspace = %v, %v", removed, err)
			}
			rec := platformAdminCall(t, r, http.MethodDelete, path, browserAs(f.owner), "")
			body := rec.Body.String()
			if rec.Code != http.StatusConflict || !strings.Contains(body, project.Name+"/"+ws.Name) || !strings.Contains(body, "Recently deleted") || !strings.Contains(body, "purge") {
				t.Errorf("delete with deleted workspace = %d %s, want conflict naming the workspace and recovery options", rec.Code, body)
			}
		}

		rec := platformAdminCall(t, r, http.MethodDelete, path, browserAs(f.member), "")
		body := rec.Body.String()
		if rec.Code != http.StatusConflict || !strings.Contains(body, "1 workspace you cannot view here") || strings.Contains(body, ws.Name) || strings.Contains(body, project.Name) || strings.Contains(body, ws.ID) {
			t.Errorf("delete without workspace access (deleted=%v) = %d %s, want conflict with only a count", deleted, rec.Code, body)
		}
	}
	projects := repository.NewProjectRepository(f.db)
	if removed, err := projects.Tombstone(project.ID, f.owner.ID); err != nil || !removed {
		t.Fatalf("deleting the project = %v, %v", removed, err)
	}
	rec = platformAdminCall(t, r, http.MethodDelete, path, browserAs(f.owner), "")
	if body := rec.Body.String(); rec.Code != http.StatusConflict || !strings.Contains(body, project.Name+"/"+ws.Name) ||
		!strings.Contains(body, "Restore their projects from Recently deleted") || !strings.Contains(body, "restore any workspaces that are still deleted") {
		t.Errorf("delete with deleted project = %d %s, want conflict with project and workspace recovery guidance", rec.Code, body)
	}
	if err := projects.Restore(project.ID, f.owner.ID, repository.RestoreOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := repository.NewWorkspaceRepository(f.db).Restore(ws.ID, f.owner.ID, repository.RestoreOptions{}); err != nil {
		t.Fatal(err)
	}

	// CDK Terrain has a default image when the workspace's override is cleared.
	if err := f.db.Model(ws).Update("preparation_tool", "cdk-terrain").Error; err != nil {
		t.Fatal(err)
	}
	rec = platformAdminCall(t, r, http.MethodDelete, path, browserAs(f.owner), "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete with default available = %d %s", rec.Code, rec.Body.String())
	}
	var fallback models.Workspace
	if err := f.db.Take(&fallback, "id = ?", ws.ID).Error; err != nil {
		t.Fatal(err)
	}
	if fallback.PreparationRunImageID != nil || fallback.PreparationCommand != "make" {
		t.Errorf("after deletion image = %v, command = %q, want no image and the command kept", fallback.PreparationRunImageID, fallback.PreparationCommand)
	}
}

func TestRunImages_DeleteClearsSelectionsOnRestore(t *testing.T) {
	f := setupPlatformAdminFixture(t)
	orgs := repository.NewOrganizationRepository(f.db)
	projects := repository.NewProjectRepository(f.db)
	workspaces := repository.NewWorkspaceRepository(f.db)
	h := NewRunImageHandler(f.db, orgs, f.authSvc, rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), projects))
	r := platformAdminRouter()
	r.DELETE("/api/v2/run-images/:id", h.Delete)

	image := &models.RunImage{OrganizationID: f.orgA.ID, Name: "selected", Kind: models.RunImageKindTofu, Image: "registry.example.com/selected:1"}
	inherited := &models.RunImage{OrganizationID: f.orgA.ID, Name: "inherited", Kind: models.RunImageKindTofu, Image: "registry.example.com/inherited:1"}
	if err := f.db.Create([]*models.RunImage{image, inherited}).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(&models.RunImage{}, "id IN ?", []uuid.UUID{image.ID, inherited.ID}).Error; err != nil {
			t.Error(err)
		}
	})
	if err := f.db.Model(f.orgA).Update("tofu_run_image_id", inherited.ID).Error; err != nil {
		t.Fatal(err)
	}
	project := &models.Project{OrganizationID: f.orgA.ID, Name: "image-selections", TofuRunImageID: &image.ID}
	if err := f.db.Create(project).Error; err != nil {
		t.Fatal(err)
	}
	ws := &models.Workspace{ProjectID: project.ID, Name: "image-selection", RunImageID: &image.ID}
	if err := f.db.Create(ws).Error; err != nil {
		t.Fatal(err)
	}
	if removed, err := workspaces.Tombstone(ws.ID, f.owner.ID); err != nil || !removed {
		t.Fatalf("deleting the workspace = %v, %v", removed, err)
	}
	if removed, err := projects.Tombstone(project.ID, f.owner.ID); err != nil || !removed {
		t.Fatalf("deleting the project = %v, %v", removed, err)
	}
	rec := platformAdminCall(t, r, http.MethodDelete, "/api/v2/run-images/"+image.ID.String(), browserAs(f.owner), "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("deleting the run image = %d %s", rec.Code, rec.Body.String())
	}
	if err := projects.Restore(project.ID, f.owner.ID, repository.RestoreOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := workspaces.Restore(ws.ID, f.owner.ID, repository.RestoreOptions{}); err != nil {
		t.Fatal(err)
	}
	var restored models.Workspace
	if err := f.db.Preload("Project.Organization").Take(&restored, "id = ?", ws.ID).Error; err != nil {
		t.Fatal(err)
	}
	if restored.RunImageID != nil || restored.Project.TofuRunImageID != nil {
		t.Errorf("restored selections = workspace %v, project %v, want both cleared", restored.RunImageID, restored.Project.TofuRunImageID)
	}
	if resolved := settings.EffectiveWorkspaceRunImage(&restored); resolved.Level != settings.LevelOrganization || resolved.Value == nil || *resolved.Value != inherited.ID {
		t.Errorf("restored workspace resolved %s image %v, want organization image %v", resolved.Level, resolved.Value, inherited.ID)
	}
}

// Deleting a run image locks what it clears in the order a project removal does, the project and then
// its workspaces. A removal that holds the project when the deletion starts makes the deletion wait,
// instead of meeting it in a deadlock that one of them loses with an error.
func TestRunImages_DeleteWaitsForAProjectRemoval(t *testing.T) {
	f := setupPlatformAdminFixture(t)
	orgs := repository.NewOrganizationRepository(f.db)
	h := NewRunImageHandler(f.db, orgs, f.authSvc, rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)))
	r := platformAdminRouter()
	r.DELETE("/api/v2/run-images/:id", h.Delete)

	image := &models.RunImage{OrganizationID: f.orgA.ID, Name: "locked", Kind: models.RunImageKindTofu, Image: "registry.example.com/locked:1"}
	if err := f.db.Create(image).Error; err != nil {
		t.Fatal(err)
	}
	project := &models.Project{OrganizationID: f.orgA.ID, Name: "image-lock-order", TofuRunImageID: &image.ID}
	if err := f.db.Create(project).Error; err != nil {
		t.Fatal(err)
	}
	ws := &models.Workspace{ProjectID: project.ID, Name: "image-lock-order", RunImageID: &image.ID}
	if err := f.db.Create(ws).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Unscoped().Where("id = ?", ws.ID).Delete(&models.Workspace{})
		f.db.Unscoped().Where("id = ?", project.ID).Delete(&models.Project{})
		f.db.Where("id = ?", image.ID).Delete(&models.RunImage{})
	})

	// The first two locks of ProjectRepository.Tombstone: the project, then its workspaces.
	removal := f.db.Begin()
	t.Cleanup(func() { removal.Rollback() })
	var pid int
	if err := removal.Raw(`SELECT pg_backend_pid()`).Scan(&pid).Error; err != nil {
		t.Fatal(err)
	}
	if err := removal.Exec(`SELECT id FROM projects WHERE id = ? FOR UPDATE`, project.ID).Error; err != nil {
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- platformAdminCall(t, r, http.MethodDelete, "/api/v2/run-images/"+image.ID.String(), browserAs(f.owner), "")
	}()
	for deadline := time.Now().Add(30 * time.Second); ; {
		var waiting int
		if err := f.db.Raw(`SELECT count(*) FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid))`, pid).Scan(&waiting).Error; err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the deletion never waited for the project the removal holds")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := removal.Exec(`SELECT id FROM workspaces WHERE project_id = ? ORDER BY id FOR UPDATE`, project.ID).Error; err != nil {
		t.Errorf("the removal could not lock the project's workspaces: %v", err)
	}
	if err := removal.Commit().Error; err != nil {
		t.Errorf("committing the removal: %v", err)
	}
	if rec := <-done; rec.Code != http.StatusNoContent {
		t.Errorf("deleting the run image = %d %s, want 204 once the removal committed", rec.Code, rec.Body.String())
	}
}
