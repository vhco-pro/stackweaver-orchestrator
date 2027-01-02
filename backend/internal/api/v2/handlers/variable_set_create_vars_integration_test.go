// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Inline variables sent with POST /organizations/:name/varsets are validated before anything is
// written: malformed entries, unknown categories, non-boolean flags, and duplicate keys are
// refused with the 1-based variable position (and key when present), leaving no set, variable,
// workspace link, or project link in the database. Empty plain and empty sensitive values are
// stored, and omitted or empty categories default to "terraform".
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is strictly
// row-scoped. Run with:
//
//	go -C backend test -tags integration -count=1 ./internal/api/v2/handlers -run TestCreateVariableSet_InlineVariables

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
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
	"github.com/michielvha/stackweaver/core/services/variable"
	"gorm.io/gorm"
)

func TestCreateVariableSet_InlineVariables(t *testing.T) {
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dbURL, &gorm.Config{})
	if err != nil {
		t.Fatalf("opening test database: %v", err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("ensuring test schema: %v", err)
	}
	sfx := uuid.NewString()[:8]

	org := &models.Organization{ID: uuid.New(), Name: "vsinline-" + sfx}
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "vsinline-own-" + sfx, Email: "vsinline-own-" + sfx + "@test.local"}
	ownersTeam := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners"}
	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "vsinline-proj-" + sfx}
	workspace := &models.Workspace{ID: "ws-vsin" + sfx + "000", ProjectID: project.ID, Name: "vsinline-ws-" + sfx}

	t.Cleanup(func() {
		sets := db.Model(&models.VariableSet{}).Select("id").Where("organization_id = ?", org.ID)
		for _, remove := range []struct {
			what string
			from *gorm.DB
			row  any
		}{
			{"the sets' variables", db.Where("variable_set_id IN (?)", sets), &models.VariableSetVariable{}},
			{"the sets' workspace links", db.Where("variable_set_id IN (?)", sets), &models.VariableSetWorkspace{}},
			{"the sets' project links", db.Where("variable_set_id IN (?)", sets), &models.VariableSetProject{}},
			{"the sets", db.Where("organization_id = ?", org.ID), &models.VariableSet{}},
			{"the workspace", db.Where("id = ?", workspace.ID), &models.Workspace{}},
			{"the project", db.Where("id = ?", project.ID), &models.Project{}},
			{"the team's members", db.Where("team_id = ?", ownersTeam.ID), &models.TeamMember{}},
			{"the team", db.Where("id = ?", ownersTeam.ID), &models.Team{}},
			{"the organization members", db.Where("organization_id = ?", org.ID), &models.OrganizationMember{}},
			{"the organization", db.Where("id = ?", org.ID), &models.Organization{}},
			{"the user", db.Where("id = ?", owner.ID), &models.User{}},
		} {
			if err := remove.from.Delete(remove.row).Error; err != nil {
				t.Errorf("removing %s: %v", remove.what, err)
			}
		}
	})

	for _, obj := range []any{
		org, owner, ownersTeam, project, workspace,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: owner.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: ownersTeam.ID, UserID: owner.ID},
	} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seeding %T: %v", obj, err)
		}
	}

	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	workspaceRepo := repository.NewWorkspaceRepository(db)
	vsvRepo := repository.NewVariableSetVariableRepository(db)
	varSvc := variable.NewServiceWithVariableSetsAndWorkspace(
		repository.NewVariableRepository(db), nil, nil, []byte("0123456789abcdef0123456789abcdef"),
	)
	h := NewVariableSetHandlerV2(
		repository.NewVariableSetRepository(db), vsvRepo, orgRepo, projectRepo, workspaceRepo, nil,
		auth.NewService(repository.NewUserRepository(db)),
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), projectRepo),
		varSvc,
	)

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("user_id", owner.ID)
		c.Next()
	})
	router.POST("/organizations/:name/varsets", h.CreateVariableSet)

	postSet := func(t *testing.T, name string, vars []any) (int, string) {
		t.Helper()
		payload := map[string]any{
			"data": map[string]any{
				"type": "varsets",
				"attributes": map[string]any{
					"name":   name,
					"global": false,
				},
				"relationships": map[string]any{
					"workspaces": map[string]any{
						"data": []any{map[string]any{"type": "workspaces", "id": workspace.ID}},
					},
					"projects": map[string]any{
						"data": []any{map[string]any{"type": "projects", "id": project.ID.String()}},
					},
					"vars": map[string]any{
						"data": vars,
					},
				},
			},
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshaling request: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "/organizations/"+org.Name+"/varsets", strings.NewReader(string(raw)))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	errorDetail := func(t *testing.T, body string) string {
		t.Helper()
		var doc struct {
			Errors []struct {
				Detail string `json:"detail"`
			} `json:"errors"`
		}
		if err := json.Unmarshal([]byte(body), &doc); err != nil {
			t.Fatalf("parsing error response %q: %v", body, err)
		}
		if len(doc.Errors) != 1 {
			t.Fatalf("expected 1 JSON:API error, got %d in %s", len(doc.Errors), body)
		}
		return doc.Errors[0].Detail
	}

	assertNothingStored := func(t *testing.T) {
		t.Helper()
		sets := db.Model(&models.VariableSet{}).Select("id").Where("organization_id = ?", org.ID)
		var setCount, varCount, wsLinkCount, projLinkCount int64
		if err := db.Model(&models.VariableSet{}).Where("organization_id = ?", org.ID).Count(&setCount).Error; err != nil {
			t.Fatalf("counting variable sets: %v", err)
		}
		if err := db.Model(&models.VariableSetVariable{}).Where("variable_set_id IN (?)", sets).Count(&varCount).Error; err != nil {
			t.Fatalf("counting variable set variables: %v", err)
		}
		if err := db.Model(&models.VariableSetWorkspace{}).Where("workspace_id = ?", workspace.ID).Count(&wsLinkCount).Error; err != nil {
			t.Fatalf("counting workspace links: %v", err)
		}
		if err := db.Model(&models.VariableSetProject{}).Where("project_id = ?", project.ID).Count(&projLinkCount).Error; err != nil {
			t.Fatalf("counting project links: %v", err)
		}
		if setCount != 0 || varCount != 0 || wsLinkCount != 0 || projLinkCount != 0 {
			t.Errorf("stored rows after refusal: sets=%d vars=%d workspaces=%d projects=%d, want all 0",
				setCount, varCount, wsLinkCount, projLinkCount)
		}
	}

	const secret = "inline-secret-value-never-echo"
	t.Run("creating an inline sensitive variable requires encryption", func(t *testing.T) {
		h.variableService = nil
		t.Cleanup(func() { h.variableService = varSvc })
		code, body := postSet(t, "requires-encryption", []any{
			map[string]any{"type": "vars", "attributes": map[string]any{"key": "TOKEN", "value": secret, "sensitive": true}},
		})
		if code != http.StatusInternalServerError || !strings.Contains(errorDetail(t, body), "encryption is not configured") || strings.Contains(body, secret) {
			t.Errorf("create = %d %s, want an encryption configuration error", code, body)
		}
		assertNothingStored(t)
	})

	validFirst := map[string]any{
		"type":       "vars",
		"attributes": map[string]any{"key": "FIRST", "value": "ok", "category": "env"},
	}

	t.Run("refusals store nothing and name the variable position", func(t *testing.T) {
		cases := []struct {
			name        string
			vars        []any
			wantCode    int
			wantDetail  []string
			noSecretVal bool
		}{
			{
				name: "wrong type with key",
				vars: []any{
					validFirst,
					map[string]any{"type": "variables", "attributes": map[string]any{"key": "REGION", "value": "eu-west-1"}},
				},
				wantCode:   http.StatusUnprocessableEntity,
				wantDetail: []string{"Variable 2 (REGION):", "vars"},
			},
			{
				name: "missing type with key",
				vars: []any{
					validFirst,
					map[string]any{"attributes": map[string]any{"key": "REGION", "value": "eu-west-1"}},
				},
				wantCode:   http.StatusUnprocessableEntity,
				wantDetail: []string{"Variable 2 (REGION):", "vars"},
			},
			{
				name: "missing attributes",
				vars: []any{
					validFirst,
					map[string]any{"type": "vars"},
				},
				wantCode:   http.StatusUnprocessableEntity,
				wantDetail: []string{"Variable 2:", "attributes"},
			},
			{
				name: "null entry",
				vars: []any{
					validFirst,
					nil,
				},
				wantCode:   http.StatusUnprocessableEntity,
				wantDetail: []string{"Variable 2:", "vars"},
			},
			{
				name: "empty key",
				vars: []any{
					validFirst,
					map[string]any{"type": "vars", "attributes": map[string]any{"key": "", "value": secret, "category": "terraform"}},
				},
				wantCode:    http.StatusUnprocessableEntity,
				wantDetail:  []string{"Variable 2:", "key"},
				noSecretVal: true,
			},
			{
				name: "missing key",
				vars: []any{
					validFirst,
					map[string]any{"type": "vars", "attributes": map[string]any{"value": secret, "category": "terraform"}},
				},
				wantCode:    http.StatusUnprocessableEntity,
				wantDetail:  []string{"Variable 2:", "key"},
				noSecretVal: true,
			},
			{
				name: "non-string value",
				vars: []any{
					validFirst,
					map[string]any{"type": "vars", "attributes": map[string]any{"key": "PORT", "value": 8080}},
				},
				wantCode:   http.StatusUnprocessableEntity,
				wantDetail: []string{"Variable 2 (PORT):", "string"},
			},
			{
				name: "unknown category",
				vars: []any{
					validFirst,
					map[string]any{"type": "vars", "attributes": map[string]any{"key": "REGION", "value": "eu-west-1", "category": "shell"}},
				},
				wantCode:   http.StatusBadRequest,
				wantDetail: []string{"Variable 2 (REGION): category must be 'terraform' or 'env'"},
			},
			{
				name: "non-string category",
				vars: []any{
					validFirst,
					map[string]any{"type": "vars", "attributes": map[string]any{"key": "REGION", "value": "eu-west-1", "category": 42}},
				},
				wantCode:   http.StatusBadRequest,
				wantDetail: []string{"Variable 2 (REGION): category must be 'terraform' or 'env'"},
			},
			{
				name: "sensitive as string",
				vars: []any{
					validFirst,
					map[string]any{"type": "vars", "attributes": map[string]any{"key": "API_SECRET", "value": secret, "category": "env", "sensitive": "true"}},
				},
				wantCode:    http.StatusUnprocessableEntity,
				wantDetail:  []string{"Variable 2 (API_SECRET):", "sensitive", "boolean"},
				noSecretVal: true,
			},
			{
				name: "sensitive as number",
				vars: []any{
					validFirst,
					map[string]any{"type": "vars", "attributes": map[string]any{"key": "API_SECRET", "value": secret, "category": "env", "sensitive": 1}},
				},
				wantCode:    http.StatusUnprocessableEntity,
				wantDetail:  []string{"Variable 2 (API_SECRET):", "sensitive", "boolean"},
				noSecretVal: true,
			},
			{
				name: "hcl as string",
				vars: []any{
					validFirst,
					map[string]any{"type": "vars", "attributes": map[string]any{"key": "TAGS", "value": `{"a":1}`, "category": "terraform", "hcl": "true"}},
				},
				wantCode:   http.StatusUnprocessableEntity,
				wantDetail: []string{"Variable 2 (TAGS):", "hcl", "boolean"},
			},
			{
				name: "empty HCL value",
				vars: []any{
					validFirst,
					map[string]any{"type": "vars", "attributes": map[string]any{"key": "EMPTY_HCL", "value": "", "category": "terraform", "hcl": true}},
				},
				wantCode:   http.StatusUnprocessableEntity,
				wantDetail: []string{"Variable 2 (EMPTY_HCL): An HCL variable cannot have an empty value - it would render as an incomplete assignment in the generated tfvars. Unset hcl, or supply a value."},
			},
			{
				name: "invalid terraform key",
				vars: []any{
					validFirst,
					map[string]any{"type": "vars", "attributes": map[string]any{"key": "bad key", "value": secret, "category": "terraform"}},
				},
				wantCode:    http.StatusUnprocessableEntity,
				wantDetail:  []string{"Variable 2 (bad key):", "identifier"},
				noSecretVal: true,
			},
			{
				name: "duplicate key same category",
				vars: []any{
					map[string]any{"type": "vars", "attributes": map[string]any{"key": "REGION", "value": "eu-west-1", "category": "terraform"}},
					validFirst,
					map[string]any{"type": "vars", "attributes": map[string]any{"key": "REGION", "value": "us-east-1", "category": "terraform"}},
				},
				wantCode:   http.StatusUnprocessableEntity,
				wantDetail: []string{"Variable 3 (REGION):", "1"},
			},
			{
				name: "duplicate key across categories",
				vars: []any{
					map[string]any{"type": "vars", "attributes": map[string]any{"key": "REGION", "value": "eu-west-1", "category": "terraform"}},
					map[string]any{"type": "vars", "attributes": map[string]any{"key": "REGION", "value": "us-east-1", "category": "env"}},
				},
				wantCode:   http.StatusUnprocessableEntity,
				wantDetail: []string{"Variable 2 (REGION):", "1"},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				code, body := postSet(t, "refused-"+uuid.NewString()[:8], tc.vars)
				if code != tc.wantCode {
					t.Errorf("status = %d, want %d (body: %s)", code, tc.wantCode, body)
				}
				if tc.noSecretVal && strings.Contains(body, secret) {
					t.Errorf("response leaked variable value: %s", body)
				}
				if code >= 400 {
					detail := errorDetail(t, body)
					for _, sub := range tc.wantDetail {
						if !strings.Contains(detail, sub) {
							t.Errorf("detail = %q, want substring %q", detail, sub)
						}
					}
				}
				assertNothingStored(t)
			})
		}
	})

	t.Run("empty plain and empty sensitive values are stored, missing and empty categories default to terraform", func(t *testing.T) {
		setName := "empty-inline-" + sfx
		code, body := postSet(t, setName, []any{
			map[string]any{
				"type":       "vars",
				"attributes": map[string]any{"key": "PLAIN_EMPTY", "value": "", "category": "env", "sensitive": nil, "hcl": nil},
			},
			map[string]any{
				"type":       "vars",
				"attributes": map[string]any{"key": "SECRET_EMPTY", "value": "", "category": "env", "sensitive": true},
			},
			map[string]any{
				"type":       "vars",
				"attributes": map[string]any{"key": "DEFAULT_CAT_OMITTED", "value": "v1"},
			},
			map[string]any{
				"type":       "vars",
				"attributes": map[string]any{"key": "DEFAULT_CAT_EMPTY", "value": "v2", "category": ""},
			},
			map[string]any{
				"type":       "vars",
				"attributes": map[string]any{"key": "TOKEN", "value": secret, "sensitive": true},
			},
		})
		if code != http.StatusCreated {
			t.Fatalf("status = %d, want 201 (body: %s)", code, body)
		}

		var doc struct {
			Data struct {
				ID         string `json:"id"`
				Attributes struct {
					VarCount       int `json:"var-count"`
					WorkspaceCount int `json:"workspace-count"`
					ProjectCount   int `json:"project-count"`
				} `json:"attributes"`
				Relationships struct {
					Vars VarsetVarsRelationship `json:"vars"`
				} `json:"relationships"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(body), &doc); err != nil {
			t.Fatalf("unmarshaling response: %v", err)
		}
		if doc.Data.ID == "" {
			t.Fatalf("missing variable set id in %s", body)
		}
		if doc.Data.Attributes.VarCount != 5 || doc.Data.Attributes.WorkspaceCount != 1 || doc.Data.Attributes.ProjectCount != 1 {
			t.Errorf("counts = %+v, want var=5 workspace=1 project=1", doc.Data.Attributes)
		}

		storedVars, err := vsvRepo.ListByVariableSet(doc.Data.ID)
		if err != nil {
			t.Fatalf("loading stored variables: %v", err)
		}
		if len(storedVars) != 5 {
			t.Fatalf("stored %d variables, want 5", len(storedVars))
		}
		byKey := make(map[string]models.VariableSetVariable, len(storedVars))
		for _, v := range storedVars {
			byKey[v.Key] = v
		}
		reported := doc.Data.Relationships.Vars.Data
		if len(reported) != len(storedVars) {
			t.Errorf("create reports %d variable resources, want %d", len(reported), len(storedVars))
		}
		seen := make(map[string]bool)
		for _, v := range reported {
			key := v.Attributes.Key
			stored, ok := byKey[key]
			if !ok || seen[key] || v.Type != "vars" || v.ID != stored.ID {
				t.Errorf("create reports variable %q with type %q and ID %q, want the stored resource", key, v.Type, v.ID)
			}
			seen[key] = true
			wantValue := stored.Value
			if stored.Sensitive {
				wantValue = maskedValue
			}
			if v.Attributes.Value != wantValue || v.Attributes.Sensitive != stored.Sensitive {
				t.Errorf("create reports incorrect value or sensitivity for %q", key)
			}
		}

		plain, ok := byKey["PLAIN_EMPTY"]
		if !ok {
			t.Fatal("PLAIN_EMPTY not stored")
		}
		if plain.Value != "" || plain.Sensitive || plain.Encrypted || plain.Category != "env" {
			t.Errorf("PLAIN_EMPTY = %+v, want empty plain env variable", plain)
		}

		sec, ok := byKey["SECRET_EMPTY"]
		if !ok {
			t.Fatal("SECRET_EMPTY not stored")
		}
		if !sec.Sensitive || !sec.Encrypted || sec.Category != "env" {
			t.Errorf("SECRET_EMPTY = %+v, want encrypted sensitive env variable", sec)
		}
		decrypted, err := varSvc.GetDecryptedVariableSetValue(&sec)
		if err != nil || decrypted != "" {
			t.Errorf("SECRET_EMPTY decrypted = %q (err=%v), want empty string", decrypted, err)
		}

		for _, key := range []string{"DEFAULT_CAT_OMITTED", "DEFAULT_CAT_EMPTY"} {
			v, ok := byKey[key]
			if !ok {
				t.Fatalf("%s not stored", key)
			}
			if v.Category != "terraform" {
				t.Errorf("%s category = %q, want terraform", key, v.Category)
			}
		}

		var wsLinks, projLinks int64
		if err := db.Model(&models.VariableSetWorkspace{}).Where("variable_set_id = ? AND workspace_id = ?", doc.Data.ID, workspace.ID).Count(&wsLinks).Error; err != nil {
			t.Fatalf("counting workspace link: %v", err)
		}
		if err := db.Model(&models.VariableSetProject{}).Where("variable_set_id = ? AND project_id = ?", doc.Data.ID, project.ID).Count(&projLinks).Error; err != nil {
			t.Fatalf("counting project link: %v", err)
		}
		if wsLinks != 1 || projLinks != 1 {
			t.Errorf("links = workspace:%d project:%d, want 1 and 1", wsLinks, projLinks)
		}
	})
}
