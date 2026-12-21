// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

// GET /api/v2/plans/:id/changes (#1387, AC-06): the value-free change list a run reader gets, the
// same with protected plan delivery on and off. Runs in a throwaway database.
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run TestPlanChanges

package terraform

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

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

// planChangesFixture is a stored plan with every action, a numeric and a string instance key, an
// invalid row, sensitive and plain values and two outputs. Every value holds a canary.
const planChangesFixture = `{
  "format_version": "1.2",
  "variables": {"db_password": {"value": "secret-variable-canary"}},
  "resource_changes": [
    {"address": "aws_instance.web[0]", "name": "web", "type": "aws_instance", "mode": "managed", "index": 0,
     "provider_name": "registry.opentofu.org/hashicorp/aws",
     "change": {"actions": ["create"], "after": {"ami": "plain-value-canary"}}},
    {"address": "aws_s3_bucket.logs", "name": "logs", "type": "aws_s3_bucket", "mode": "managed",
     "provider_name": "registry.opentofu.org/hashicorp/aws",
     "change": {"actions": ["update"], "before": {"acl": "private"}, "after": {"acl": "plain-value-canary"}}},
    {"address": "aws_db_instance.main", "name": "main", "type": "aws_db_instance", "mode": "managed",
     "provider_name": "registry.opentofu.org/hashicorp/aws", "action_reason": "replace_because_cannot_update",
     "change": {"actions": ["delete", "create"], "after": {"password": "secret-value-canary"}, "after_sensitive": {"password": true}}},
    {"address": "aws_iam_role.old", "name": "old", "type": "aws_iam_role", "mode": "managed",
     "change": {"actions": ["delete"], "before": {"name": "plain-value-canary"}}},
    {"address": "data.aws_ami.ubuntu", "name": "ubuntu", "type": "aws_ami", "mode": "data",
     "change": {"actions": ["read"], "after": {"id": "plain-value-canary"}}},
    {"address": "terraform_data.keyed[\"secret-key-canary\"]", "name": "keyed", "type": "terraform_data", "mode": "managed",
     "change": {"actions": ["create"], "after": {"input": "secret-value-canary"}}},
    {"address": "not a valid address", "name": "bad name", "type": "terraform_data", "mode": "managed",
     "change": {"actions": ["create"]}},
    {"address": "terraform_data.forgotten", "name": "forgotten", "type": "terraform_data", "mode": "managed",
     "change": {"actions": ["forget"]}}
  ],
  "output_changes": {
    "zeta": {"actions": ["update"], "after": "secret-output-canary"},
    "alpha": {"actions": ["create"], "after": "plain-output-canary", "after_sensitive": true}
  },
  "AddCount": 3, "ChangeCount": 1, "DestroyCount": 2, "OutputChangeCount": 2
}`

type planChangesBody struct {
	Data struct {
		ID         string `json:"id"`
		Type       string `json:"type"`
		Attributes struct {
			ResourceChanges []map[string]any `json:"resource-changes"`
			OutputChanges   []map[string]any `json:"output-changes"`
			AddCount        *int             `json:"add-count"`
			ChangeCount     *int             `json:"change-count"`
			DestroyCount    *int             `json:"destroy-count"`
			OutputCount     *int             `json:"output-change-count"`
		} `json:"attributes"`
	} `json:"data"`
}

func TestPlanChanges(t *testing.T) {
	db := dbtest.Throwaway(t, "sw_plan_changes_", &gorm.Config{})
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	org := models.Organization{ID: uuid.New(), Name: "plan-changes-fixture"}
	project := models.Project{ID: uuid.New(), Name: "Fixture", OrganizationID: org.ID}
	workspace := models.Workspace{ProjectID: project.ID, Name: "changes"}
	for _, row := range []any{&org, &project, &workspace} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	var plan models.PlanOutput
	if err := json.Unmarshal([]byte(planChangesFixture), &plan); err != nil {
		t.Fatal(err)
	}
	planned := models.Run{WorkspaceID: workspace.ID, Operation: models.RunOperationPlanOnly, Status: models.RunStatusPlannedAndFinished, PlanOutput: plan}
	pending := models.Run{WorkspaceID: workspace.ID, Operation: models.RunOperationPlanOnly, Status: models.RunStatusPending}
	for _, row := range []*models.Run{&planned, &pending} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}

	reader := models.User{ID: uuid.New(), ZitadelSubject: "changes-reader", Email: "changes-reader@test.example"}
	team := models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "changes-readers"}
	access, runs, state := "custom", "read", "none"
	member := models.User{ID: uuid.New(), ZitadelSubject: "changes-member", Email: "changes-member@test.example"}
	for _, row := range []any{
		&reader, &team, &models.OrganizationMember{OrganizationID: org.ID, UserID: reader.ID},
		&models.TeamMember{TeamID: team.ID, UserID: reader.ID},
		&models.TeamProjectAccess{TeamID: team.ID, ProjectID: project.ID, Access: &access, WorkspaceRuns: &runs, WorkspaceStateVersions: &state},
		&member, &models.OrganizationMember{OrganizationID: org.ID, UserID: member.ID},
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}

	orgRepo := repository.NewOrganizationRepository(db)
	h := &RunHandlerV2{
		runRepo: repository.NewRunRepository(db), workspaceRepo: repository.NewWorkspaceRepository(db),
		authService: auth.NewService(repository.NewUserRepository(db)), orgRepo: orgRepo,
		rbacService: rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), repository.NewProjectRepository(db)),
	}
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		id, _ := uuid.Parse(c.GetHeader("X-Fixture-User"))
		c.Set("user_id", id)
		c.Next()
	})
	router.GET("/api/v2/plans/:id/changes", h.GetPlanChanges)
	get := func(user models.User, runID string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v2/plans/"+runID+"/changes", nil)
		req.Header.Set("X-Fixture-User", user.ID.String())
		reply := httptest.NewRecorder()
		router.ServeHTTP(reply, req)
		return reply
	}

	var bodies []string
	for _, protected := range []string{"false", "true"} {
		t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", protected)
		reply := get(reader, planned.ID)
		if reply.Code != http.StatusOK {
			t.Fatalf("protected=%s: reader got %d (%s)", protected, reply.Code, reply.Body.String())
		}
		if reply.Header().Get("Cache-Control") != "private, no-store" {
			t.Errorf("protected=%s: Cache-Control %q", protected, reply.Header().Get("Cache-Control"))
		}
		bodies = append(bodies, reply.Body.String())
	}
	if bodies[0] != bodies[1] {
		t.Fatalf("the change list differs with protected plan delivery:\noff: %s\non:  %s", bodies[0], bodies[1])
	}
	body := bodies[0]
	for _, leak := range []string{"canary", "secret", "password", "replace_because", "after", "before", "variables"} {
		if strings.Contains(body, leak) {
			t.Errorf("the change list carries %q: %s", leak, body)
		}
	}

	var got planChangesBody
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if got.Data.Type != "plan-changes" || got.Data.ID != planned.ID {
		t.Errorf("resource %s/%s, want plan-changes/%s", got.Data.Type, got.Data.ID, planned.ID)
	}
	type row struct {
		Address, Name, Type, Mode, Provider string
		Actions                             []string
	}
	var rows []row
	for _, rc := range got.Data.Attributes.ResourceChanges {
		r := row{Address: str(rc["address"]), Name: str(rc["name"]), Type: str(rc["type"]), Mode: str(rc["mode"]), Provider: str(rc["provider-name"])}
		for _, a := range rc["actions"].([]any) {
			r.Actions = append(r.Actions, a.(string))
		}
		rows = append(rows, r)
	}
	aws := "registry.opentofu.org/hashicorp/aws"
	want := []row{
		{"aws_instance.web[0]", "web", "aws_instance", "managed", aws, []string{"create"}},
		{"aws_s3_bucket.logs", "logs", "aws_s3_bucket", "managed", aws, []string{"update"}},
		{"aws_db_instance.main", "main", "aws_db_instance", "managed", aws, []string{"delete", "create"}},
		{"aws_iam_role.old", "old", "aws_iam_role", "managed", "", []string{"delete"}},
		{"data.aws_ami.ubuntu", "ubuntu", "aws_ami", "data", "", []string{"read"}},
		{"terraform_data.keyed[…]", "keyed", "terraform_data", "managed", "", []string{"create"}},
		{"terraform_data.forgotten", "forgotten", "terraform_data", "managed", "", []string{"forget"}},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Errorf("resource changes:\n got %+v\nwant %+v", rows, want)
	}
	var outputs []string
	for _, oc := range got.Data.Attributes.OutputChanges {
		outputs = append(outputs, str(oc["name"])+":"+str(oc["actions"].([]any)[0]))
	}
	if !reflect.DeepEqual(outputs, []string{"alpha:create", "zeta:update"}) {
		t.Errorf("output changes %v, want alpha:create, zeta:update", outputs)
	}
	a := got.Data.Attributes
	if deref(a.AddCount) != 3 || deref(a.ChangeCount) != 1 || deref(a.DestroyCount) != 2 || deref(a.OutputCount) != 2 {
		t.Errorf("counts add=%v change=%v destroy=%v output=%v, want 3 1 2 2", a.AddCount, a.ChangeCount, a.DestroyCount, a.OutputCount)
	}

	if code := get(member, planned.ID).Code; code != http.StatusForbidden && code != http.StatusNotFound {
		t.Errorf("an organization member without run read got %d, want 403 or 404", code)
	}
	if code := get(reader, pending.ID).Code; code != http.StatusNotFound {
		t.Errorf("a run without plan output answered %d, want 404", code)
	}
}

type planChangesPage struct {
	planChangesBody
	Meta struct {
		Pagination struct {
			CurrentPage int    `json:"current-page"`
			PageSize    int    `json:"page-size"`
			NextPage    *int   `json:"next-page"`
			TotalPages  *int   `json:"total-pages"`
			TotalCount  *int64 `json:"total-count"`
		} `json:"pagination"`
	} `json:"meta"`
}

// TestPlanChangesPages pages a 600-resource plan (#1387, AC-06): resource changes in plan order a
// page at a time, output changes on page 1 only, the counts on every page, page[size] clamped to
// 500 and a page past the end empty.
func TestPlanChangesPages(t *testing.T) {
	db := dbtest.Throwaway(t, "sw_plan_pages_", &gorm.Config{})
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	org := models.Organization{ID: uuid.New(), Name: "plan-pages-fixture"}
	project := models.Project{ID: uuid.New(), Name: "Fixture", OrganizationID: org.ID}
	workspace := models.Workspace{ProjectID: project.ID, Name: "pages"}
	reader := models.User{ID: uuid.New(), ZitadelSubject: "pages-reader", Email: "pages-reader@test.example"}
	team := models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "pages-readers"}
	access, runs, state := "custom", "read", "none"
	for _, row := range []any{
		&org, &project, &workspace, &reader, &team,
		&models.OrganizationMember{OrganizationID: org.ID, UserID: reader.ID},
		&models.TeamMember{TeamID: team.ID, UserID: reader.ID},
		&models.TeamProjectAccess{TeamID: team.ID, ProjectID: project.ID, Access: &access, WorkspaceRuns: &runs, WorkspaceStateVersions: &state},
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	const resources = 600
	changes := make([]map[string]any, resources)
	for i := range changes {
		changes[i] = map[string]any{
			"address": fmt.Sprintf("terraform_data.item[%d]", i), "name": "item", "type": "terraform_data",
			"mode": "managed", "index": i, "change": map[string]any{"actions": []string{"create"}},
		}
	}
	raw, err := json.Marshal(map[string]any{
		"format_version":   "1.2",
		"resource_changes": changes,
		"output_changes":   map[string]any{"b": map[string]any{"actions": []string{"create"}}, "a": map[string]any{"actions": []string{"update"}}},
		"AddCount":         resources, "ChangeCount": 0, "DestroyCount": 0, "OutputChangeCount": 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	var plan models.PlanOutput
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	run := models.Run{WorkspaceID: workspace.ID, Operation: models.RunOperationPlanOnly, Status: models.RunStatusPlannedAndFinished, PlanOutput: plan}
	if err := db.Create(&run).Error; err != nil {
		t.Fatal(err)
	}

	orgRepo := repository.NewOrganizationRepository(db)
	h := &RunHandlerV2{
		runRepo: repository.NewRunRepository(db), workspaceRepo: repository.NewWorkspaceRepository(db),
		authService: auth.NewService(repository.NewUserRepository(db)), orgRepo: orgRepo,
		rbacService: rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), repository.NewProjectRepository(db)),
	}
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", reader.ID); c.Next() })
	router.GET("/api/v2/plans/:id/changes", h.GetPlanChanges)
	page := func(query string) planChangesPage {
		t.Helper()
		reply := httptest.NewRecorder()
		router.ServeHTTP(reply, httptest.NewRequest(http.MethodGet, "/api/v2/plans/"+run.ID+"/changes"+query, nil))
		if reply.Code != http.StatusOK {
			t.Fatalf("%s: got %d (%s)", query, reply.Code, reply.Body.String())
		}
		var got planChangesPage
		if err := json.Unmarshal(reply.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}

	next := 0
	for _, p := range []struct{ number, rows, outputs int }{{1, 250, 2}, {2, 250, 0}, {3, 100, 0}} {
		got := page(fmt.Sprintf("?page[number]=%d&page[size]=250", p.number))
		a, meta := got.Data.Attributes, got.Meta.Pagination
		if len(a.ResourceChanges) != p.rows || len(a.OutputChanges) != p.outputs {
			t.Errorf("page %d: %d resource and %d output changes, want %d and %d", p.number, len(a.ResourceChanges), len(a.OutputChanges), p.rows, p.outputs)
		}
		for _, rc := range a.ResourceChanges {
			if want := fmt.Sprintf("terraform_data.item[%d]", next); str(rc["address"]) != want {
				t.Fatalf("page %d: %s out of plan order, want %s", p.number, str(rc["address"]), want)
			}
			next++
		}
		if meta.CurrentPage != p.number || meta.PageSize != 250 || meta.TotalCount == nil || *meta.TotalCount != resources || meta.TotalPages == nil || *meta.TotalPages != 3 {
			t.Errorf("page %d: pagination %+v, want page %d of 3, size 250, total 600", p.number, meta, p.number)
		}
		if (meta.NextPage == nil) != (p.number == 3) {
			t.Errorf("page %d: next-page %v", p.number, meta.NextPage)
		}
		if deref(a.AddCount) != resources || deref(a.OutputCount) != 2 {
			t.Errorf("page %d: counts add=%v output=%v, want 600 and 2", p.number, a.AddCount, a.OutputCount)
		}
	}
	if next != resources {
		t.Errorf("three pages held %d resource changes, want %d", next, resources)
	}
	if got := page("?page[size]=1000"); got.Meta.Pagination.PageSize != 500 || len(got.Data.Attributes.ResourceChanges) != 500 {
		t.Errorf("page[size]=1000 gave size %d with %d rows, want 500", got.Meta.Pagination.PageSize, len(got.Data.Attributes.ResourceChanges))
	}
	if got := page("?page[number]=4&page[size]=250"); len(got.Data.Attributes.ResourceChanges) != 0 || len(got.Data.Attributes.OutputChanges) != 0 {
		t.Errorf("a page past the end held %d resource and %d output changes", len(got.Data.Attributes.ResourceChanges), len(got.Data.Attributes.OutputChanges))
	}
	if got := page(""); got.Meta.Pagination.PageSize != 100 || len(got.Data.Attributes.ResourceChanges) != 100 {
		t.Errorf("the default page has size %d with %d rows, want 100", got.Meta.Pagination.PageSize, len(got.Data.Attributes.ResourceChanges))
	}
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func deref(p *int) int {
	if p == nil {
		return -1
	}
	return *p
}
