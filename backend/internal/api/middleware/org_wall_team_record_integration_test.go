// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package middleware

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// A user sees a team, its access rows and its notification settings when they belong to the team or the
// team is visible to the organization.
func TestDBOrgResolver_UserSeesTeamRecord(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}

	sfx := uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: "teamrec-" + sfx}
	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "teamrec-" + sfx}
	workspace := &models.Workspace{ID: "ws-tr" + sfx + "00000", ProjectID: project.ID, Name: "teamrec-" + sfx}
	user := func(name string) *models.User {
		return &models.User{ID: uuid.New(), ZitadelSubject: "teamrec-" + name + "-" + sfx, Email: "teamrec-" + name + "-" + sfx + "@test.local"}
	}
	inTeam, other, outsider := user("in"), user("other"), user("out")
	secret := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "secret-" + sfx, Visibility: "secret"}
	visible := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "visible-" + sfx, Visibility: "organization"}
	level := "read"
	records := map[*models.Team]map[teamRecord]string{}
	rows := []any{
		org, project, workspace, inTeam, other, outsider, secret, visible,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: inTeam.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: other.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: secret.ID, UserID: inTeam.ID},
	}
	for i, team := range []*models.Team{secret, visible} {
		onWorkspace := &models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: team.ID, WorkspaceID: workspace.ID, Access: &level}
		onProject := &models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: project.ID, Access: &level}
		config := &models.NotificationConfiguration{ID: "nc-tr" + sfx + string(rune('a'+i)), TeamID: &team.ID, Name: "teamrec"}
		rows = append(rows, onWorkspace, onProject, config)
		records[team] = map[teamRecord]string{
			recordTeam:                team.ID.String(),
			recordTeamWorkspaceAccess: onWorkspace.ID.String(),
			recordTeamProjectAccess:   onProject.ID.String(),
			recordNotificationConfig:  config.ID,
		}
	}
	workspaceConfig := &models.NotificationConfiguration{ID: "nc-tr" + sfx + "w", WorkspaceID: &workspace.ID, Name: "teamrec"}
	projectConfig := &models.NotificationConfiguration{ID: "nc-tr" + sfx + "p", ProjectID: &project.ID, Name: "teamrec"}
	rows = append(rows, workspaceConfig, projectConfig)
	t.Cleanup(func() {
		teams := []uuid.UUID{secret.ID, visible.ID}
		db.Unscoped().Where("team_id IN ? OR workspace_id = ? OR project_id = ?", teams, workspace.ID, project.ID).Delete(&models.NotificationConfiguration{})
		db.Where("team_id IN ?", teams).Delete(&models.TeamWorkspaceAccess{})
		db.Where("team_id IN ?", teams).Delete(&models.TeamProjectAccess{})
		db.Where("team_id IN ?", teams).Delete(&models.TeamMember{})
		db.Where("id IN ?", teams).Delete(&models.Team{})
		db.Unscoped().Where("id = ?", workspace.ID).Delete(&models.Workspace{})
		db.Where("id = ?", project.ID).Delete(&models.Project{})
		db.Where("organization_id = ?", org.ID).Delete(&models.OrganizationMember{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
		db.Where("id IN ?", []uuid.UUID{inTeam.ID, other.ID, outsider.ID}).Delete(&models.User{})
	})
	for _, row := range rows {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}

	resolver := NewDBOrgResolver(db)
	check := func(name string, caller *models.User, record teamRecord, id string, want bool) {
		t.Helper()
		if got, err := resolver.UserSeesTeamRecord(t.Context(), caller.ID, record, id); err != nil || got != want {
			t.Errorf("%s, record %d = %t, %v; want %t", name, record, got, err, want)
		}
	}
	for record, id := range records[secret] {
		check("a member of the secret team", inTeam, record, id, true)
		check("another member of the organization", other, record, id, false)
	}
	for record, id := range records[visible] {
		check("a visible team", other, record, id, true)
		check("a visible team of another organization", outsider, record, id, false)
	}
	// A workspace's or a project's notification configuration is seen by who may read the workspace or
	// the project: the secret team's access gives its members that, membership alone does not.
	for _, config := range []*models.NotificationConfiguration{workspaceConfig, projectConfig} {
		check("a readable parent", inTeam, recordNotificationConfig, config.ID, true)
		check("a parent the member may not read", other, recordNotificationConfig, config.ID, false)
		check("a parent in another organization", outsider, recordNotificationConfig, config.ID, false)
	}
	for record := recordTeam; record <= recordNotificationConfig; record++ {
		if sees, err := resolver.UserSeesTeamRecord(t.Context(), inTeam.ID, record, uuid.NewString()); err == nil || sees {
			t.Errorf("an absent record %d = %t, %v; want an error", record, sees, err)
		}
		if err := resolver.CheckTeamRecordReads(t.Context(), inTeam.ID, record); err != nil {
			t.Errorf("the reads for record %d: %v", record, err)
		}
	}

	// While the organization's token policy cannot be read, a member's token is told to try again about a
	// configuration they may read, and nothing about one they may not.
	gin.SetMode(gin.TestMode)
	answer := func(caller *models.User, id string) string {
		engine := gin.New()
		engine.GET("/api/v2/notification-configurations/:id", func(c *gin.Context) {
			c.Set("token_kind", models.APIKeyKindUser)
			c.Set("user_id", caller.ID)
		}, OrgResolutionWall(policyDownResolver{resolver}), func(c *gin.Context) { c.Status(http.StatusOK) })
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/notification-configurations/"+id, http.NoBody))
		return fmt.Sprintf("%d %s", w.Code, w.Body)
	}
	absent := answer(other, "nc-tr"+sfx+"0")
	if !strings.HasPrefix(absent, "404 ") {
		t.Fatalf("an absent configuration = %s, want 404", absent)
	}
	for _, id := range []string{workspaceConfig.ID, projectConfig.ID, records[secret][recordNotificationConfig]} {
		if got := answer(inTeam, id); !strings.HasPrefix(got, "503 ") {
			t.Errorf("%s to a member who may read it = %s, want 503", id, got)
		}
		if got := answer(other, id); got != absent {
			t.Errorf("%s to a member who may not read it = %s, an absent one = %s", id, got, absent)
		}
	}
}

// policyDownResolver is the production resolver while organizations' token policies cannot be read.
type policyDownResolver struct{ OrgResolver }

func (policyDownResolver) OrgDisallowsUserTokens(uuid.UUID) (bool, error) {
	return false, errors.New("connection refused")
}
