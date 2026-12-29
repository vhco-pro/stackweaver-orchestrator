// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The removal events of SSO team sync in the activity feed (AC-17): members of the organization who
// pass its visibility filter see them with their resource fields, each in its own organization;
// a caller outside the organization, and the removed user once the membership is gone, are refused.
//
// Runs in a copy of the package's migrated audit template (audittest.Run in TestMain).

//go:build integration

package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/activity"
	svcaudit "github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	teamsync "github.com/michielvha/stackweaver/backend/internal/services/team_sync"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestActivities_ListTheTeamSyncRemovals(t *testing.T) {
	af := audittest.New(t)
	db, err := af.Open(af.CloneTemplate(), audittest.App)
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	const provider = "idp-main"
	sfx := uuid.NewString()[:8]
	user := func(name string) *models.User {
		return &models.User{ID: uuid.New(), ZitadelSubject: name + "-" + sfx, Email: name + "-" + sfx + "@test.local"}
	}
	removed, owner, outsider := user("removed"), user("owner"), user("outsider")
	seed := []any{removed, owner, outsider}
	type tenant struct {
		org  *models.Organization
		team *models.Team
	}
	var tenants []tenant
	for _, name := range []string{"a", "b", "elsewhere"} {
		org := &models.Organization{ID: uuid.New(), Name: "tsact-" + name + "-" + sfx}
		group := "grp-" + name + "-" + sfx
		team := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "synced", SSOTeamID: &group}
		owners := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners"}
		seed = append(seed, org, team, owners, &models.TeamSSOProvider{TeamID: team.ID, ProviderID: provider})
		tenants = append(tenants, tenant{org, team})
		if name == "elsewhere" {
			seed = append(seed, &models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: outsider.ID},
				&models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: outsider.ID})
			continue
		}
		// The owner sees the organization's events; the removed user is there through sync alone.
		synced := &models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: removed.ID}
		seed = append(seed,
			&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: owner.ID},
			&models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: owner.ID},
			synced, &models.OrganizationMemberSource{OrganizationMemberID: synced.ID, Source: models.OrganizationMemberSourceSSO, ProviderID: provider},
			&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: removed.ID})
	}
	for _, row := range seed {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}

	// One authoritative empty answer removes the user from both organizations in one batch.
	sync := teamsync.NewService(teamsync.Config{Enabled: true, RemoveFromNonSSOTeams: true}, db, svcaudit.New(db), nil)
	res, err := sync.Apply(context.Background(), teamsync.SignIn{
		UserID: removed.ID, Answer: teamsync.Answer{ProviderID: provider, Authoritative: true},
		ChangeDate: time.Now(), IntentID: "intent-" + sfx,
	})
	if err != nil || res.Removed != 2 || res.OrganizationsLeft != 2 {
		t.Fatalf("apply = %+v, %v; want two teams and two organizations left", res, err)
	}

	orgRepo := repository.NewOrganizationRepository(db)
	h := NewActivityHandlerV2(activity.NewService(repository.NewAuditLogRepository(db)), auth.NewService(repository.NewUserRepository(db)), orgRepo,
		repository.NewWorkspaceRepository(db), repository.NewProjectRepository(db), nil,
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), repository.NewProjectRepository(db)))
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(testUserAuth())
	router.GET("/activities", h.ListActivities)
	list := func(org *models.Organization, as *models.User) (int, []map[string]any) {
		req := newTestRequest(http.MethodGet, "/activities?organization_id="+org.ID.String())
		req.Header.Set("X-Test-User", as.ID.String())
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		var doc struct {
			Data []struct {
				Attributes map[string]any `json:"attributes"`
			} `json:"data"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &doc)
		var events []map[string]any
		for _, d := range doc.Data {
			if action, _ := d.Attributes["action"].(string); len(action) > 10 && action[:10] == "team_sync." {
				events = append(events, d.Attributes)
			}
		}
		return rec.Code, events
	}

	for _, tn := range tenants[:2] {
		code, events := list(tn.org, owner)
		if code != http.StatusOK || len(events) != 2 {
			t.Fatalf("the owner of %s got %d with %d team sync events, want 200 and 2: %v", tn.org.Name, code, len(events), events)
		}
		want := map[string][2]string{
			"team_sync.membership_removed":     {"team", tn.team.ID.String()},
			"team_sync.org_membership_removed": {"organization", tn.org.ID.String()},
		}
		for _, ev := range events {
			action, _ := ev["action"].(string)
			w, ok := want[action]
			if !ok {
				t.Errorf("unexpected or repeated event %q", action)
				continue
			}
			delete(want, action)
			if ev["resource_type"] != w[0] || ev["resource_id"] != w[1] {
				t.Errorf("%s names %v %v, want %s %s", action, ev["resource_type"], ev["resource_id"], w[0], w[1])
			}
			if ev["organization_id"] != tn.org.ID.String() {
				t.Errorf("%s carries organization %v, want %s", action, ev["organization_id"], tn.org.ID)
			}
			details, _ := ev["details"].(map[string]any)
			if details["user_id"] != removed.ID.String() {
				t.Errorf("%s details %v do not name the removed user", action, details)
			}
		}
		if len(want) != 0 {
			t.Errorf("the feed of %s lacks %v", tn.org.Name, want)
		}

		if code, _ := list(tn.org, outsider); code != http.StatusForbidden {
			t.Errorf("a member of another organization got %d for %s, want 403", code, tn.org.Name)
		}
		if code, _ := list(tn.org, removed); code != http.StatusForbidden {
			t.Errorf("the removed user got %d for %s, want 403", code, tn.org.Name)
		}
	}

	// Stored fields and chain attribution, beside what the feed projects (R-13 F-23).
	var rows []models.AuditLog
	if err := db.Where("action LIKE 'team_sync.%'").Find(&rows).Error; err != nil || len(rows) != 4 {
		t.Fatalf("stored team sync rows = %d (%v), want 4", len(rows), err)
	}
	for _, row := range rows {
		if row.OrganizationID == nil || row.ResourceRef == nil || row.ResourceID == nil || *row.ResourceRef != *row.ResourceID ||
			row.Category != "resource" || row.Phase != "event" || row.ActorType == nil || *row.ActorType != "system" || row.Initiator["kind"] != "team_sync" {
			t.Errorf("stored row %s is not a system resource event with its organization and resource: %+v", row.Action, row)
		}
	}
}
