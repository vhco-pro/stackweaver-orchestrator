// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/settings"
)

func TestEffectiveSettings_WorkspaceVersionSetting(t *testing.T) {
	t.Setenv(settings.EnvTofuDefaultVersion, "1.12.0")
	f := setupPlatformAdminFixture(t)
	db := f.db
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	pool.SetMaxOpenConns(1)
	pool.SetMaxIdleConns(1)
	if err := db.Exec("CREATE TEMP TABLE tofu_versions (LIKE public.tofu_versions INCLUDING ALL)").Error; err != nil {
		t.Fatal(err)
	}
	rows := []models.TofuVersion{
		{Version: "1.9.4", Enabled: true},
		{Version: "1.9.5"},
		{Version: "1.10.1", Enabled: true},
	}
	if err := db.Create(&rows).Error; err != nil {
		t.Fatal(err)
	}
	project := &models.Project{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "version-setting-" + f.sfx}
	if err := db.Create(project).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Delete(project) })
	ws := &models.Workspace{ProjectID: project.ID, Name: "version-setting"}
	if err := db.Create(ws).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Delete(ws) })
	orgs := repository.NewOrganizationRepository(db)
	projects := repository.NewProjectRepository(db)
	h := NewEffectiveSettingsHandlerV2(repository.NewWorkspaceRepository(db), nil, nil, nil,
		projects, orgs, f.authSvc, rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(db), projects))
	router := platformAdminRouter()
	router.GET("/api/v2/workspaces/:id/effective-settings", h.GetWorkspace)
	path := "/api/v2/workspaces/" + ws.ID + "/effective-settings"

	for _, tc := range []struct {
		name, input, value, level, setting string
	}{
		{"resolved constraint", "~> 1.9.0", `"1.9.4"`, "workspace", "~> 1.9.0"},
		{"resolved latest", "latest", `"1.10.1"`, "workspace", "latest"},
		{"unmatched", "~> 1.8.0", "null", "workspace", "~> 1.8.0"},
		{"disabled pin", "1.9.5", `"1.9.5"`, "workspace", ""},
		{"inherited", "", `"1.12.0"`, "deployment", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := db.Model(ws).UpdateColumn("tofu_version", tc.input).Error; err != nil {
				t.Fatal(err)
			}
			rec := platformAdminCall(t, router, http.MethodGet, path, browserAs(f.owner), "")
			if rec.Code != http.StatusOK {
				t.Fatalf("effective settings = %d %s", rec.Code, rec.Body.String())
			}
			var doc struct {
				Data struct {
					Attributes struct {
						Version struct {
							Value   json.RawMessage
							Level   string
							Setting json.RawMessage
						} `json:"tofu-version"`
					}
				}
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			got := doc.Data.Attributes.Version
			wantSetting := "null"
			if tc.setting != "" {
				raw, err := json.Marshal(tc.setting)
				if err != nil {
					t.Fatal(err)
				}
				wantSetting = string(raw)
			}
			if string(got.Value) != tc.value || got.Level != tc.level || string(got.Setting) != wantSetting {
				t.Errorf("got value %s, level %q and setting %s, want %s, %q and %s", got.Value, got.Level, got.Setting, tc.value, tc.level, wantSetting)
			}
		})
	}

	t.Run("unreadable catalogue", func(t *testing.T) {
		if err := db.Model(ws).UpdateColumn("tofu_version", "latest").Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Exec("ALTER TABLE pg_temp.tofu_versions RENAME COLUMN version TO unreadable_version").Error; err != nil {
			t.Fatal(err)
		}
		rec := platformAdminCall(t, router, http.MethodGet, path, browserAs(f.owner), "")
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("effective settings = %d %s, want 500", rec.Code, rec.Body.String())
		}
	})
}
