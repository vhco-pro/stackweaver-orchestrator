// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/go-tfe"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// serveConfigurationVersions adds the configuration version routes to the fixture's router.
func (f *runCreateScopeFixture) serveConfigurationVersions() {
	h := NewConfigurationVersionHandlerV2(repository.NewConfigurationVersionRepository(f.db), f.handler.workspaceRepo,
		f.handler.authService, nil, f.handler.rbacService)
	f.router.POST("/api/v2/workspaces/:id/configuration-versions", h.Create)
}

func (f *runCreateScopeFixture) client(t *testing.T) *tfe.Client {
	t.Helper()
	srv := httptest.NewServer(f.router)
	t.Cleanup(srv.Close)
	client, err := tfe.NewClient(&tfe.Config{Address: srv.URL, Token: "t", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestSavedPlanCreate(t *testing.T) {
	f := setupRunCreateScope(t)
	f.serveConfigurationVersions()
	client := f.client(t)
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspace).Update("auto_apply", true).Error; err != nil {
		t.Fatal(err)
	}

	cv, err := client.ConfigurationVersions.Create(t.Context(), f.workspace, tfe.ConfigurationVersionCreateOptions{
		AutoQueueRuns: tfe.Bool(false), Speculative: tfe.Bool(false), Provisional: tfe.Bool(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !cv.Provisional {
		t.Error("the created configuration version does not report provisional")
	}
	var version models.ConfigurationVersion
	if err := f.db.Take(&version, "id = ?", cv.ID).Error; err != nil || !version.Provisional {
		t.Fatalf("stored version provisional = %t, %v, want true", version.Provisional, err)
	}
	if err := f.db.Model(&version).Update("status", models.ConfigurationVersionStatusUploaded).Error; err != nil {
		t.Fatal(err)
	}

	workspace := &tfe.Workspace{ID: f.workspace}
	saved, err := client.Runs.Create(t.Context(), tfe.RunCreateOptions{Workspace: workspace, ConfigurationVersion: cv, SavePlan: tfe.Bool(true)})
	if err != nil {
		t.Fatal(err)
	}
	if !saved.SavePlan || saved.AutoApply {
		t.Errorf("created run save-plan = %t, auto-apply = %t, want true and false", saved.SavePlan, saved.AutoApply)
	}
	stored := func(id string) models.Run {
		t.Helper()
		var run models.Run
		if err := f.db.Take(&run, "id = ?", id).Error; err != nil {
			t.Fatal(err)
		}
		return run
	}
	run := stored(saved.ID)
	if !run.SavePlan || run.AutoApply || run.Operation != models.RunOperationPlanAndApply || run.SavedPlanConfirmedAt != nil {
		t.Errorf("stored run = save_plan %t, auto_apply %t, %s, confirmed at %v", run.SavePlan, run.AutoApply, run.Operation, run.SavedPlanConfirmedAt)
	}

	// The same version, sent directly after each other, makes a run each.
	again, err := client.Runs.Create(t.Context(), tfe.RunCreateOptions{Workspace: workspace, ConfigurationVersion: &tfe.ConfigurationVersion{ID: f.baseline}, SavePlan: tfe.Bool(true)})
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := client.Runs.Create(t.Context(), tfe.RunCreateOptions{Workspace: workspace, ConfigurationVersion: &tfe.ConfigurationVersion{ID: f.baseline}, SavePlan: tfe.Bool(false)})
	if err != nil {
		t.Fatal(err)
	}
	if again.ID == ordinary.ID || ordinary.SavePlan || !ordinary.AutoApply {
		t.Errorf("saved run %s and ordinary run %s, save-plan %t, auto-apply %t", again.ID, ordinary.ID, ordinary.SavePlan, ordinary.AutoApply)
	}
	for _, id := range []string{saved.ID, again.ID} {
		if got := stored(id).Status; got != models.RunStatusPending {
			t.Errorf("saved run %s = %s, want it left pending", id, got)
		}
	}

	// A run that names no version passes over the newer provisional one.
	implicit, err := client.Runs.Create(t.Context(), tfe.RunCreateOptions{Workspace: workspace})
	if err != nil {
		t.Fatal(err)
	}
	if run := stored(implicit.ID); run.ConfigurationVersionID == nil || *run.ConfigurationVersionID != f.baseline {
		t.Errorf("implicit run uses %v, want %s", run.ConfigurationVersionID, f.baseline)
	}

	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/workspaces/"+f.workspace+"/runs", nil))
	var list struct {
		Meta struct {
			Attributes []string `json:"run-create-attributes"`
		}
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || !slices.Contains(list.Meta.Attributes, "save-plan") {
		t.Errorf("run-create-attributes = %v, %v, want save-plan among them", list.Meta.Attributes, err)
	}
}

func TestSavedPlanCreateRefusals(t *testing.T) {
	f := setupRunCreateScope(t)
	version := func(columns models.ConfigurationVersion) string {
		t.Helper()
		columns.WorkspaceID, columns.Status = f.workspace, models.ConfigurationVersionStatusUploaded
		if err := f.db.Create(&columns).Error; err != nil {
			t.Fatal(err)
		}
		return columns.ID
	}
	speculative := version(models.ConfigurationVersion{Speculative: true})
	provisional := version(models.ConfigurationVersion{Provisional: true})

	post := func(attributes, configuration string) *httptest.ResponseRecorder {
		relationship := ""
		if configuration != "" {
			relationship = `,"configuration-version":{"data":{"type":"configuration-versions","id":"` + configuration + `"}}`
		}
		body := `{"data":{"type":"runs","attributes":` + attributes + `,"relationships":{"workspace":{"data":{"type":"workspaces","id":"` +
			f.workspace + `"}}` + relationship + `}}}`
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runs", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		return rec
	}
	setWorkspace := func(t *testing.T, column string, value any) {
		t.Helper()
		if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspace).Update(column, value).Error; err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name, attributes, configuration, detail string
		arrange                                 func(t *testing.T)
	}{
		{name: "plan-only", attributes: `{"save-plan":true,"plan-only":true}`, configuration: f.baseline, detail: "plan-only"},
		{name: "auto-apply", attributes: `{"save-plan":true,"auto-apply":true}`, configuration: f.baseline, detail: "auto-apply"},
		{name: "allow-empty-apply", attributes: `{"save-plan":true,"allow-empty-apply":true}`, configuration: f.baseline, detail: "allow-empty-apply"},
		{name: "speculative version", attributes: `{"save-plan":true}`, configuration: speculative, detail: "speculative"},
		{name: "ordinary run on a provisional version", attributes: `{}`, configuration: provisional, detail: "provisional"},
		{name: "plan-only run on a provisional version", attributes: `{"plan-only":true}`, configuration: provisional, detail: "provisional"},
		{name: "workspace with a repository", attributes: `{"save-plan":true}`, configuration: f.baseline, detail: "repository", arrange: func(t *testing.T) {
			t.Helper()
			setWorkspace(t, "vcs_repository", "example/repository")
			t.Cleanup(func() { setWorkspace(t, "vcs_repository", "") })
		}},
		{name: "no version to plan", attributes: `{"save-plan":true}`, detail: "configuration version", arrange: func(t *testing.T) {
			t.Helper()
			baseline := f.db.Model(&models.ConfigurationVersion{}).Where("id = ?", f.baseline)
			if err := baseline.Update("status", models.ConfigurationVersionStatusErrored).Error; err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.arrange != nil {
				tc.arrange(t)
			}
			rec := post(tc.attributes, tc.configuration)
			var doc struct {
				Errors []struct {
					Detail string
					Source struct{ Pointer string }
				}
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatalf("%d %s: %v", rec.Code, rec.Body.String(), err)
			}
			if rec.Code != http.StatusUnprocessableEntity || len(doc.Errors) != 1 ||
				doc.Errors[0].Source.Pointer != "/data/attributes/save-plan" || !strings.Contains(doc.Errors[0].Detail, tc.detail) {
				t.Errorf("%d %s, want 422 at save-plan naming %q", rec.Code, rec.Body.String(), tc.detail)
			}
			var runs int64
			if err := f.db.Model(&models.Run{}).Where("workspace_id = ?", f.workspace).Count(&runs).Error; err != nil || runs != 0 {
				t.Errorf("runs after the refusal = %d, %v, want none", runs, err)
			}
		})
	}
}
