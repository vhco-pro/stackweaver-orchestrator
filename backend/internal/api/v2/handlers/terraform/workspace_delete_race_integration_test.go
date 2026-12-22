// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A safe delete decides whether the workspace manages infrastructure in the transaction that deletes
// it (C-01 in docs/internal/analysis/lost-update-race-audit.md). An apply that settles after the
// request arrived and before the delete holds the workspace keeps the workspace and its state.
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/terraform/ -run 'TestWorkspaceDeleteRace'

//go:build integration

package terraform

import (
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

func TestWorkspaceDeleteRace(t *testing.T) {
	for _, tc := range []struct {
		name         string
		method, path string
		member       bool // a member who may delete workspaces but is not owner tier
		want         int
	}{
		{"safe delete", http.MethodPost, "/actions/safe-delete", false, http.StatusConflict},
		{"force delete by a member who may not force", http.MethodDelete, "", true, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupWorkspaceByIDAuthzFixture(t)
			caller := f.owner.ID
			if tc.member {
				caller = f.seedWorkspaceAdmin(t)
			}
			now := time.Now()
			run := &models.Run{WorkspaceID: f.workspaceID, Status: models.RunStatusApplied, Operation: models.RunOperationPlanAndApply, CompletedAt: &now}
			t.Cleanup(func() { f.db.Where("workspace_id = ?", f.workspaceID).Delete(&models.Run{}) })

			// The delete's first statement on the workspace takes its advisory lock, which an apply
			// needs to settle. The apply settles right before it, on another connection.
			var once sync.Once
			name := "test:settle-apply:" + uuid.NewString()
			settle := func(tx *gorm.DB) {
				if !strings.Contains(tx.Statement.SQL.String(), "pg_try_advisory_xact_lock") {
					return
				}
				once.Do(func() {
					if err := f.db.Session(&gorm.Session{NewDB: true}).Create(run).Error; err != nil {
						t.Errorf("settling the apply: %v", err)
					}
				})
			}
			for _, register := range []func(string, func(*gorm.DB)) error{
				f.db.Callback().Query().Before("gorm:query").Register,
				f.db.Callback().Row().Before("gorm:row").Register,
			} {
				if err := register(name, settle); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() {
				_ = f.db.Callback().Query().Remove(name)
				_ = f.db.Callback().Row().Remove(name)
			})

			if code := wsAuthzReq(t, f, tc.method, "/workspaces/"+f.workspaceID+tc.path, "", caller); code != tc.want {
				t.Errorf("delete = %d, want %d", code, tc.want)
			}
			if run.ID == "" {
				t.Fatal("the apply never settled: the delete took no workspace lock")
			}
			for table, model := range map[string]any{"workspace": &models.Workspace{}, "run": &models.Run{}} {
				id := map[string]string{"workspace": f.workspaceID, "run": run.ID}[table]
				var n int64
				if err := f.db.Model(model).Where("id = ?", id).Count(&n).Error; err != nil {
					t.Fatal(err)
				}
				if n != 1 {
					t.Errorf("the %s is gone", table)
				}
			}
		})
	}
}

// seedWorkspaceAdmin adds a member of the workspace's organization with admin access to the
// workspace and no organization permission, and returns the user's id.
func (f *wsAuthzFixture) seedWorkspaceAdmin(t *testing.T) uuid.UUID {
	t.Helper()
	var project models.Project
	if err := f.db.Joins("JOIN workspaces ON workspaces.project_id = projects.id").First(&project, "workspaces.id = ?", f.workspaceID).Error; err != nil {
		t.Fatal(err)
	}
	admin := "admin"
	sfx := uuid.NewString()[:8]
	user := &models.User{ID: uuid.New(), ZitadelSubject: "ws-adm-" + sfx, Email: "ws-adm-" + sfx + "@test.local"}
	team := &models.Team{ID: uuid.New(), OrganizationID: project.OrganizationID, Name: "ws-admins-" + sfx}
	t.Cleanup(func() {
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamWorkspaceAccess{})
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamMember{})
		f.db.Where("id = ?", team.ID).Delete(&models.Team{})
		f.db.Where("user_id = ?", user.ID).Delete(&models.OrganizationMember{})
		f.db.Where("id = ?", user.ID).Delete(&models.User{})
	})
	for _, row := range []any{
		user, team,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: project.OrganizationID, UserID: user.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID},
		&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: team.ID, WorkspaceID: f.workspaceID, Access: &admin},
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	return user.ID
}
