// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

// Assessment results (#1387, AC-07): a finished drift-check run read through
// GET /api/v2/assessment-results/:id and the workspace's current-assessment-result. Runs in a
// throwaway database.
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run TestAssessmentResults

package terraform

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type assessmentDoc struct {
	Data struct {
		ID         string `json:"id"`
		Type       string `json:"type"`
		Attributes struct {
			Drifted   bool    `json:"drifted"`
			Succeeded bool    `json:"succeeded"`
			ErrorMsg  *string `json:"error-msg"`
			CreatedAt string  `json:"created-at"`
		} `json:"attributes"`
		Relationships struct {
			Run struct {
				Data *struct{ ID string } `json:"data"`
			} `json:"run"`
		} `json:"relationships"`
		Links struct {
			Self string `json:"self"`
		} `json:"links"`
	} `json:"data"`
}

type workspaceAssessmentView struct {
	ID         string `json:"id"`
	Attributes struct {
		LastAssessmentResultAt *string `json:"last-assessment-result-at"`
	} `json:"attributes"`
	Relationships struct {
		CurrentAssessmentResult *struct {
			Data *struct{ ID, Type string } `json:"data"`
		} `json:"current-assessment-result"`
	} `json:"relationships"`
}

type includedView struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

func TestAssessmentResults(t *testing.T) {
	db := dbtest.Throwaway(t, "sw_assessment_results_", &gorm.Config{})
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	org := models.Organization{ID: uuid.New(), Name: "assessment-fixture"}
	project := models.Project{ID: uuid.New(), Name: "Fixture", OrganizationID: org.ID}
	assessed := models.Workspace{ProjectID: project.ID, Name: "assessed", ExecutionMode: "remote"}
	fresh := models.Workspace{ProjectID: project.ID, Name: "never-assessed", ExecutionMode: "remote"}
	for _, row := range []any{&org, &project, &assessed, &fresh} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}

	changes := models.PlanOutput{"resource_changes": []any{map[string]any{
		"address": "terraform_data.x", "change": map[string]any{"actions": []any{"create"}},
	}}}
	noChanges := models.PlanOutput{"resource_changes": []any{map[string]any{
		"address": "terraform_data.x", "change": map[string]any{"actions": []any{"no-op"}},
	}}}
	base := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	at := func(minutes int) *time.Time {
		t := base.Add(time.Duration(minutes) * time.Minute)
		return &t
	}
	type expectation struct {
		run       *models.Run
		found     bool
		drifted   bool
		succeeded bool
		errorMsg  string
	}
	failed, canceled := "The assessment plan failed.", "The assessment plan was canceled."
	plan := func(status models.RunStatus, assessment bool, out models.PlanOutput, done *time.Time) *models.Run {
		return &models.Run{
			WorkspaceID: assessed.ID, Operation: models.RunOperationPlanOnly, Status: status,
			Assessment: assessment, PlanOutput: out, CompletedAt: done,
		}
	}
	cases := []expectation{
		{run: plan(models.RunStatusPlannedAndFinished, true, noChanges, at(1)), found: true, succeeded: true},
		{run: plan(models.RunStatusPlannedAndFinished, true, changes, at(2)), found: true, succeeded: true, drifted: true},
		{run: plan(models.RunStatusErrored, true, nil, at(3)), found: true, errorMsg: failed},
		{run: plan(models.RunStatusCancelled, true, nil, at(4)), found: true, errorMsg: canceled},
		{run: plan(models.RunStatusForceCanceled, true, nil, at(5)), found: true, errorMsg: canceled},
		{run: plan(models.RunStatusDiscarded, true, nil, at(6)), found: true, errorMsg: canceled},
		{run: plan(models.RunStatusPlanning, true, nil, nil)},
		{run: plan(models.RunStatusPlannedAndFinished, false, changes, at(9))},
	}
	for _, tc := range cases {
		if err := db.Create(tc.run).Error; err != nil {
			t.Fatal(err)
		}
	}
	latest := cases[5].run // the discarded assessment finished last of the finished assessments

	reader := models.User{ID: uuid.New(), ZitadelSubject: "assessment-reader", Email: "assessment-reader@test.example"}
	member := models.User{ID: uuid.New(), ZitadelSubject: "assessment-member", Email: "assessment-member@test.example"}
	team := models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "assessment-readers"}
	access := "read"
	for _, row := range []any{
		&reader, &member, &team,
		&models.OrganizationMember{OrganizationID: org.ID, UserID: reader.ID},
		&models.OrganizationMember{OrganizationID: org.ID, UserID: member.ID},
		&models.TeamMember{TeamID: team.ID, UserID: reader.ID},
		&models.TeamProjectAccess{TeamID: team.ID, ProjectID: project.ID, Access: &access},
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}

	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	teamRepo := repository.NewTeamRepository(db)
	h := NewWorkspaceHandlerV2(
		repository.NewWorkspaceRepository(db), projectRepo, orgRepo, repository.NewVCSConnectionRepository(db),
		teamRepo, repository.NewAgentPoolRepository(db), repository.NewRunRepository(db),
		auth.NewService(repository.NewUserRepository(db)), nil,
		rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo), nil, db,
	)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		id, _ := uuid.Parse(c.GetHeader("X-Fixture-User"))
		c.Set("user_id", id)
		c.Next()
	})
	router.GET("/api/v2/assessment-results/:id", h.GetAssessmentResult)
	router.GET("/api/v2/organizations/:name/workspaces", h.ListByOrganization)
	router.GET("/api/v2/organizations/:name/workspaces/:workspace_name", h.GetByOrganizationAndName)
	get := func(user models.User, path string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Fixture-User", user.ID.String())
		reply := httptest.NewRecorder()
		router.ServeHTTP(reply, req)
		return reply
	}

	t.Run("each terminal status maps to the stated result", func(t *testing.T) {
		for _, tc := range cases {
			reply := get(reader, "/api/v2/assessment-results/"+tc.run.ID)
			if !tc.found {
				if reply.Code != http.StatusNotFound {
					t.Errorf("run %s (%s, assessment %v) answered %d, want 404", tc.run.ID, tc.run.Status, tc.run.Assessment, reply.Code)
				}
				continue
			}
			if reply.Code != http.StatusOK {
				t.Fatalf("run %s (%s) answered %d: %s", tc.run.ID, tc.run.Status, reply.Code, reply.Body.String())
			}
			var doc assessmentDoc
			if err := json.Unmarshal(reply.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			a := doc.Data.Attributes
			gotMsg := ""
			if a.ErrorMsg != nil {
				gotMsg = *a.ErrorMsg
			}
			if doc.Data.Type != "assessment-results" || doc.Data.ID != tc.run.ID || a.Drifted != tc.drifted ||
				a.Succeeded != tc.succeeded || gotMsg != tc.errorMsg || (tc.errorMsg == "" && a.ErrorMsg != nil) {
				t.Errorf("run %s (%s): got %s/%s drifted=%v succeeded=%v error=%q, want drifted=%v succeeded=%v error=%q",
					tc.run.ID, tc.run.Status, doc.Data.Type, doc.Data.ID, a.Drifted, a.Succeeded, gotMsg, tc.drifted, tc.succeeded, tc.errorMsg)
			}
			if want := tc.run.CompletedAt.UTC().Format(time.RFC3339); a.CreatedAt != want {
				t.Errorf("run %s: created-at %q, want %q", tc.run.ID, a.CreatedAt, want)
			}
			if doc.Data.Relationships.Run.Data == nil || doc.Data.Relationships.Run.Data.ID != tc.run.ID {
				t.Errorf("run %s: the run relationship does not name the run", tc.run.ID)
			}
			if doc.Data.Links.Self == "" {
				t.Errorf("run %s: no self link", tc.run.ID)
			}
		}
	})

	t.Run("workspace read decides access", func(t *testing.T) {
		code := get(member, "/api/v2/assessment-results/"+latest.ID).Code
		if code != http.StatusForbidden {
			t.Errorf("an organization member without workspace read got %d, want 403", code)
		}
	})

	t.Run("the workspace names its latest finished assessment", func(t *testing.T) {
		for _, include := range []string{"", "?include=current_assessment_result", "?include=current-assessment-result"} {
			reply := get(reader, "/api/v2/organizations/"+org.Name+"/workspaces/"+assessed.Name+include)
			if reply.Code != http.StatusOK {
				t.Fatalf("show%s answered %d: %s", include, reply.Code, reply.Body.String())
			}
			var doc struct {
				Data     workspaceAssessmentView `json:"data"`
				Included []includedView          `json:"included"`
			}
			if err := json.Unmarshal(reply.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			rel := doc.Data.Relationships.CurrentAssessmentResult
			if rel == nil || rel.Data == nil || rel.Data.ID != latest.ID || rel.Data.Type != "assessment-results" {
				t.Errorf("show%s: current-assessment-result %+v, want assessment-results %s", include, rel, latest.ID)
			}
			if at := doc.Data.Attributes.LastAssessmentResultAt; at == nil || *at != latest.CompletedAt.UTC().Format(time.RFC3339) {
				t.Errorf("show%s: last-assessment-result-at %v, want %s", include, at, latest.CompletedAt.UTC().Format(time.RFC3339))
			}
			embedded := false
			for _, inc := range doc.Included {
				embedded = embedded || (inc.Type == "assessment-results" && inc.ID == latest.ID)
			}
			if embedded != (include != "") {
				t.Errorf("show%s: assessment embedded %v, want %v", include, embedded, include != "")
			}
		}

		reply := get(reader, "/api/v2/organizations/"+org.Name+"/workspaces/"+fresh.Name)
		var doc struct {
			Data workspaceAssessmentView `json:"data"`
		}
		if err := json.Unmarshal(reply.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if rel := doc.Data.Relationships.CurrentAssessmentResult; rel == nil || rel.Data != nil {
			t.Errorf("a never-assessed workspace's current-assessment-result is %+v, want {\"data\": null}", rel)
		}
		if doc.Data.Attributes.LastAssessmentResultAt != nil {
			t.Errorf("a never-assessed workspace has last-assessment-result-at %q", *doc.Data.Attributes.LastAssessmentResultAt)
		}
	})

	t.Run("the list embeds current assessments on request", func(t *testing.T) {
		reply := get(reader, "/api/v2/organizations/"+org.Name+"/workspaces?include=current_assessment_result")
		if reply.Code != http.StatusOK {
			t.Fatalf("list answered %d: %s", reply.Code, reply.Body.String())
		}
		var doc struct {
			Data     []workspaceAssessmentView `json:"data"`
			Included []includedView            `json:"included"`
		}
		if err := json.Unmarshal(reply.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		named := map[string]string{}
		for _, ws := range doc.Data {
			if rel := ws.Relationships.CurrentAssessmentResult; rel != nil && rel.Data != nil {
				named[ws.ID] = rel.Data.ID
			}
		}
		if named[assessed.ID] != latest.ID || named[fresh.ID] != "" {
			t.Errorf("list current-assessment-result %v, want %s for %s only", named, latest.ID, assessed.ID)
		}
		embedded := 0
		for _, inc := range doc.Included {
			if inc.Type == "assessment-results" {
				embedded++
				if inc.ID != latest.ID {
					t.Errorf("the list embeds assessment %s, want only %s", inc.ID, latest.ID)
				}
			}
		}
		if embedded != 1 {
			t.Errorf("the list embeds %d assessment results, want 1", embedded)
		}
	})
}
