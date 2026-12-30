// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/preparation"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/runtask"
)

// A preparation and its log are read with the permission for the plan log of the run's workspace, and a
// run links to the preparation of its configuration version (D6).
func TestPreparationRead(t *testing.T) {
	f := setupWorkspaceByIDAuthzFixture(t)
	orgRepo := repository.NewOrganizationRepository(f.db)
	runs := NewRunHandlerV2(
		repository.NewRunRepository(f.db), repository.NewWorkspaceRepository(f.db), orgRepo,
		auth.NewService(repository.NewUserRepository(f.db)), nil, repository.NewConfigurationVersionRepository(f.db), nil, nil, nil, nil,
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
		nil, nil, nil, repository.NewTaskStageRepository(f.db), nil, middleware.NewDBOrgResolver(f.db),
	)
	runs.SetPreparations(repository.NewPreparationRepository(f.db))
	f.router.GET("/preparations/:id", runs.GetPreparation)
	f.router.GET("/preparations/:id/output", runs.GetPreparationOutput)
	f.router.GET("/runs/:id", runs.Get)
	f.router.GET("/preparation-tools", f.h.ListPreparationTools)

	cv := &models.ConfigurationVersion{WorkspaceID: f.workspaceID, Status: models.ConfigurationVersionStatusUploaded, Source: "tfe-vcs"}
	if err := f.db.Create(cv).Error; err != nil {
		t.Fatal(err)
	}
	run := &models.Run{WorkspaceID: f.workspaceID, ConfigurationVersionID: &cv.ID, Status: models.RunStatusPlanned}
	plain := &models.Run{WorkspaceID: f.workspaceID, Status: models.RunStatusPlanned}
	for _, row := range []any{run, plain} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	prep := &models.Preparation{
		ConfigurationVersionID: &cv.ID, Tool: "cdk-terrain", Language: "typescript", Command: "npm ci", Image: "node:26-alpine",
		ImageDigest: "sha256:abc", Status: models.PreparationStatusFailed, ErrorMessage: "the command exited with 1",
		Units: []preparation.Unit{{Name: "service", Directory: "cdktf.out/stacks/service", DependsOn: []string{"network"}, WorkspaceName: "service-prod"}},
	}
	if err := f.db.Create(prep).Error; err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{"first attempt\n", "second attempt\n"} {
		item := &models.WorkItem{
			Kind: models.WorkItemConfigurationPrepare, OrganizationID: f.org.ID, RunID: &run.ID, PreparationID: &prep.ID,
			Status: models.WorkItemStatusFailed, Output: output,
		}
		if err := f.db.Create(item).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		f.db.Where("run_id = ?", run.ID).Delete(&models.WorkItem{})
		f.db.Where("workspace_id = ?", f.workspaceID).Delete(&models.Run{})
		f.db.Where("workspace_id = ?", f.workspaceID).Delete(&models.ConfigurationVersion{})
	})

	rec := wsAuthzRecord(t, f, http.MethodGet, "/preparations/"+prep.ID, "", f.owner.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("read = %d %s", rec.Code, rec.Body.String())
	}
	var doc struct {
		Data struct {
			ID, Type      string
			Attributes    map[string]any
			Relationships map[string]struct{ Data struct{ ID, Type string } }
		}
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	a := doc.Data.Attributes
	if doc.Data.ID != prep.ID || doc.Data.Type != "preparations" || a["tool"] != "cdk-terrain" || a["command"] != "npm ci" ||
		a["image"] != "node:26-alpine" || a["image-digest"] != "sha256:abc" || a["status"] != "failed" || a["error-message"] != "the command exited with 1" {
		t.Errorf("preparation = %+v", doc.Data)
	}
	if units := a["units"].([]any); len(units) != 1 || units[0].(map[string]any)["workspace-name"] != "service-prod" {
		t.Errorf("units = %v", a["units"])
	}
	if doc.Data.Relationships["workspace"].Data.ID != f.workspaceID {
		t.Errorf("workspace relationship = %+v", doc.Data.Relationships)
	}

	output := wsAuthzRecord(t, f, http.MethodGet, "/preparations/"+prep.ID+"/output", "", f.owner.ID)
	if output.Code != http.StatusOK || output.Body.String() != "first attempt\nsecond attempt\n" {
		t.Errorf("output = %d %q", output.Code, output.Body.String())
	}
	rest := wsAuthzRecord(t, f, http.MethodGet, "/preparations/"+prep.ID+"/output?offset=6&limit=7", "", f.owner.ID)
	if rest.Body.String() != "attempt" {
		t.Errorf("a part of the output = %q", rest.Body.String())
	}

	reader := &models.User{ID: uuid.New(), ZitadelSubject: "prep-" + f.workspaceID, Email: "prep-" + f.workspaceID + "@test.local"}
	team := &models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "preparation-readers"}
	access := &models.TeamWorkspaceAccess{TeamID: team.ID, WorkspaceID: f.workspaceID, Access: new("custom"), Runs: new("read"), StateVersions: new("read-outputs")}
	for _, row := range []any{
		reader, team,
		&models.OrganizationMember{OrganizationID: f.org.ID, UserID: reader.ID},
		&models.TeamMember{TeamID: team.ID, UserID: reader.ID},
		access,
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("creating %T: %v", row, err)
		}
		t.Cleanup(func() {
			if err := f.db.Delete(row).Error; err != nil {
				t.Errorf("deleting %T: %v", row, err)
			}
		})
	}
	for _, tc := range []struct {
		name, protected, stateVersions string
		withheld                       bool
		wantError, wantOutput          string
	}{
		{"run reader without full state", "true", "read-outputs", true, runtask.PrivateDiagnosticsNotice, ""},
		{"run reader with full state", "true", "read", false, prep.ErrorMessage, "attempt"},
		{"protected delivery off", "false", "read-outputs", false, prep.ErrorMessage, "attempt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", tc.protected)
			if err := f.db.Model(access).UpdateColumn("state_versions", tc.stateVersions).Error; err != nil {
				t.Fatal(err)
			}
			path := "/preparations/" + prep.ID
			rec := wsAuthzRecord(t, f, http.MethodGet, path, "", reader.ID)
			if rec.Code != http.StatusOK {
				t.Fatalf("preparation = %d %s", rec.Code, rec.Body.String())
			}
			var metadata struct {
				Data struct {
					Attributes struct {
						ErrorMessage   string `json:"error-message"`
						OutputWithheld bool   `json:"output-withheld"`
					}
				}
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &metadata); err != nil {
				t.Fatal(err)
			}
			if got := metadata.Data.Attributes; got.ErrorMessage != tc.wantError || got.OutputWithheld != tc.withheld {
				t.Errorf("preparation error = %q, output withheld = %t, want %q and %t", got.ErrorMessage, got.OutputWithheld, tc.wantError, tc.withheld)
			}
			if tc.protected == "true" && rec.Header().Get("Cache-Control") != "private, no-store" {
				t.Errorf("preparation Cache-Control = %q, want private, no-store", rec.Header().Get("Cache-Control"))
			}
			rec = wsAuthzRecord(t, f, http.MethodGet, path+"/output?offset=6&limit=7", "", reader.ID)
			if rec.Code != http.StatusOK || rec.Body.String() != tc.wantOutput {
				t.Errorf("preparation output = %d %q, want 200 %q", rec.Code, rec.Body.String(), tc.wantOutput)
			}
			if got := rec.Header().Get("Cache-Control"); got != "private, no-store" {
				t.Errorf("preparation output Cache-Control = %q, want private, no-store", got)
			}
		})
	}

	for _, path := range []string{"/preparations/" + prep.ID, "/preparations/" + prep.ID + "/output"} {
		if code := wsAuthzReq(t, f, http.MethodGet, path, "", f.outsider.ID); code != http.StatusNotFound {
			t.Errorf("%s as another organization = %d, want 404", path, code)
		}
	}
	if code := wsAuthzReq(t, f, http.MethodGet, "/preparations/prep-nothing", "", f.owner.ID); code != http.StatusNotFound {
		t.Errorf("an unknown preparation = %d, want 404", code)
	}

	for id, want := range map[string]string{run.ID: prep.ID, plain.ID: ""} {
		rec := wsAuthzRecord(t, f, http.MethodGet, "/runs/"+id, "", f.owner.ID)
		var got struct {
			Data struct {
				Relationships struct {
					Preparation struct {
						Data struct{ ID, Type string }
					}
				}
			}
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
			t.Fatalf("run = %d %s", rec.Code, rec.Body.String())
		}
		if linked := got.Data.Relationships.Preparation.Data.ID; linked != want {
			t.Errorf("run %s links preparation %q, want %q", id, linked, want)
		}
	}

	tools := wsAuthzRecord(t, f, http.MethodGet, "/preparation-tools", "", f.owner.ID)
	for _, want := range []string{`"id":"cdk-terrain"`, `"type":"preparation-tools"`, `"name":"CDK Terrain"`, `"mark":"cdk-terrain.svg"`, `"package-manager":"pnpm"`, `"id":"custom"`, `"needs-own-settings":true`} {
		if !strings.Contains(tools.Body.String(), want) {
			t.Errorf("tools miss %s: %s", want, tools.Body.String())
		}
	}
}
