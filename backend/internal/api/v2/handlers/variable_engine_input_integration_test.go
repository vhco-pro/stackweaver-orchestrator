// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A variable is written into a run's variable file or environment beside its key, so a write is
// held to what each part is: a Terraform key is an identifier, an environment name holds no equals
// sign, and a value marked HCL is one complete expression. A variable stored before the check can
// still be given another value or a valid key.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestVariableEngineInput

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

func TestVariableEngineInput_VariableSet(t *testing.T) {
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dbURL, &gorm.Config{})
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	sfx := uuid.NewString()[:8]

	org := &models.Organization{ID: uuid.New(), Name: "engineinput-" + sfx}
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "engineinput-own-" + sfx, Email: "engineinput-own-" + sfx + "@test.local"}
	ownersTeam := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners"}
	varset := &models.VariableSet{ID: "varset-eng" + sfx + "0000", OrganizationID: org.ID, Name: "vs-" + sfx, Scope: "organization", CreatedBy: owner.ID}
	t.Cleanup(func() {
		sets := db.Model(&models.VariableSet{}).Select("id").Where("organization_id = ?", org.ID)
		for _, remove := range []struct {
			what string
			from *gorm.DB
			row  any
		}{
			{"the sets' variables", db.Where("variable_set_id IN (?)", sets), &models.VariableSetVariable{}},
			{"the sets", db.Where("organization_id = ?", org.ID), &models.VariableSet{}},
			{"the team's members", db.Where("team_id = ?", ownersTeam.ID), &models.TeamMember{}},
			{"the team", db.Where("id = ?", ownersTeam.ID), &models.Team{}},
			{"the members", db.Where("organization_id = ?", org.ID), &models.OrganizationMember{}},
			{"the organization", db.Where("id = ?", org.ID), &models.Organization{}},
			{"the user", db.Where("id = ?", owner.ID), &models.User{}},
		} {
			if err := remove.from.Delete(remove.row).Error; err != nil {
				t.Errorf("removing %s: %v", remove.what, err)
			}
		}
	})
	for _, obj := range []any{
		org, owner, ownersTeam, varset,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: owner.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: ownersTeam.ID, UserID: owner.ID},
	} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seed %T: %v", obj, err)
		}
	}

	orgRepo := repository.NewOrganizationRepository(db)
	vsvRepo := repository.NewVariableSetVariableRepository(db)
	h := NewVariableSetHandlerV2(
		repository.NewVariableSetRepository(db), vsvRepo, orgRepo, repository.NewProjectRepository(db), nil, nil,
		auth.NewService(repository.NewUserRepository(db)),
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), repository.NewProjectRepository(db)),
		variable.NewServiceWithVariableSetsAndWorkspace(repository.NewVariableRepository(db), nil, nil, []byte("0123456789abcdef0123456789abcdef")),
	)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("user_id", owner.ID)
		c.Next()
	})
	router.POST("/organizations/:name/varsets", h.CreateVariableSet)
	router.POST("/varsets/:id/relationships/vars", h.CreateVariableSetVariable)
	router.PATCH("/varsets/:id/relationships/vars/:variable_id", h.UpdateVariableSetVariable)

	do := func(t *testing.T, method, path string, document any) (int, string) {
		t.Helper()
		body, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(method, path, strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	vars := func(attrs map[string]any) map[string]any {
		return map[string]any{"data": map[string]any{"type": "vars", "attributes": attrs}}
	}
	base := "/varsets/" + varset.ID + "/relationships/vars"
	stored := func(t *testing.T, id string) models.VariableSetVariable {
		t.Helper()
		var v models.VariableSetVariable
		if err := db.First(&v, "id = ?", id).Error; err != nil {
			t.Fatal(err)
		}
		return v
	}
	count := func(t *testing.T) int64 {
		t.Helper()
		var n int64
		if err := db.Model(&models.VariableSetVariable{}).Where("variable_set_id = ?", varset.ID).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}

	const secret = "hunter2-secret"
	// Each with a key of its own, so that none is refused for a key an earlier one took.
	refused := map[string]struct {
		attrs map[string]any
		says  string
	}{
		"a Terraform key with a second assignment": {map[string]any{"key": "region = \"eu\"\nadmin", "value": secret, "category": "terraform"}, "identifier"},
		"a Terraform key with a space":             {map[string]any{"key": "a b", "value": secret, "category": "terraform"}, "identifier"},
		"a Terraform key that starts with a digit": {map[string]any{"key": "1st", "value": secret, "category": "terraform"}, "identifier"},
		"an environment name with an equals sign":  {map[string]any{"key": "TF_CLI_ARGS=x", "value": secret, "category": "env"}, "equals sign"},
		"an HCL value with a second assignment":    {map[string]any{"key": "refused_1", "value": "1\nadmin = \"" + secret + "\"", "category": "terraform", "hcl": true}, "one complete expression"},
		"an HCL value that is not finished":        {map[string]any{"key": "refused_2", "value": `["` + secret, "category": "terraform", "hcl": true}, "one complete expression"},
		"an HCL value with a reference":            {map[string]any{"key": "refused_3", "value": "var." + secret, "category": "terraform", "hcl": true}, "one complete expression"},
		"an HCL value with a call not taken":       {map[string]any{"key": "refused_4", "value": `true ? 1 : file("` + secret + `")`, "category": "terraform", "hcl": true}, "one complete expression"},
		"an HCL value nested too deep":             {map[string]any{"key": "refused_5", "value": strings.Repeat("[", 3000) + `"` + secret + `"` + strings.Repeat("]", 3000), "category": "terraform", "hcl": true}, "levels deep"},
		"an HCL value that is too long":            {map[string]any{"key": "refused_6", "value": `"` + strings.Repeat("a", 70<<10) + secret + `"`, "category": "terraform", "hcl": true}, "64 KiB"},
	}
	for name, refusal := range refused {
		t.Run("create refused: "+name, func(t *testing.T) {
			before := count(t)
			code, body := do(t, http.MethodPost, base, vars(refusal.attrs))
			if code != http.StatusUnprocessableEntity || strings.Contains(body, secret) || !strings.Contains(body, refusal.says) {
				t.Errorf("the create = %d %.300s, want 422 that says %q, without the value", code, body, refusal.says)
			}
			if after := count(t); after != before {
				t.Errorf("the refused create stored %d variable(s)", after-before)
			}
		})
	}

	inlineSet := func(t *testing.T, name string, variables ...map[string]any) (int, string) {
		t.Helper()
		data := make([]any, 0, len(variables))
		for _, attrs := range variables {
			data = append(data, map[string]any{"type": "vars", "attributes": attrs})
		}
		return do(t, http.MethodPost, "/organizations/"+org.Name+"/varsets", map[string]any{"data": map[string]any{
			"type": "varsets", "attributes": map[string]any{"name": name, "global": false},
			"relationships": map[string]any{"vars": map[string]any{"data": data}},
		}})
	}
	setsNamed := func(t *testing.T, name string) []models.VariableSet {
		t.Helper()
		var sets []models.VariableSet
		if err := db.Where("organization_id = ? AND name = ?", org.ID, name).Find(&sets).Error; err != nil {
			t.Fatal(err)
		}
		return sets
	}
	t.Run("a set created with its variables keeps every one or is refused", func(t *testing.T) {
		for reason, bad := range map[string]map[string]any{
			"no key":             {"key": "", "value": secret, "category": "terraform"},
			"a key left out":     {"value": secret, "category": "terraform"},
			"an empty HCL value": {"key": "empty_hcl", "value": "", "category": "terraform", "hcl": true},
			"a value of no text": {"key": "number", "value": 3, "category": "terraform"},
		} {
			name := "inline-" + strings.ReplaceAll(reason, " ", "-") + "-" + sfx
			code, body := inlineSet(t, name, map[string]any{"key": "fine", "value": "x", "category": "terraform"}, bad)
			if code != http.StatusUnprocessableEntity || strings.Contains(body, secret) {
				t.Errorf("a set with a variable with %s = %d %s, want 422 without the value", reason, code, body)
			}
			if len(setsNamed(t, name)) != 0 {
				t.Errorf("a set with a variable with %s was created", reason)
			}
		}

		// An empty text value is a value: `KEY=` is ordinary content.
		name := "inline-empty-text-" + sfx
		code, body := inlineSet(t, name,
			map[string]any{"key": "fine", "value": "x", "category": "terraform"},
			map[string]any{"key": "EMPTY", "value": "", "category": "env"},
			map[string]any{"key": "unset", "category": "terraform"},
		)
		if code != http.StatusCreated && code != http.StatusOK {
			t.Fatalf("a set with empty text values = %d %s, want it created", code, body)
		}
		sets := setsNamed(t, name)
		if len(sets) != 1 {
			t.Fatalf("%d sets named %s", len(sets), name)
		}
		var keys []string
		if err := db.Model(&models.VariableSetVariable{}).Where("variable_set_id = ?", sets[0].ID).Order("key").Pluck("key", &keys).Error; err != nil {
			t.Fatal(err)
		}
		if strings.Join(keys, ",") != "EMPTY,fine,unset" {
			t.Errorf("the set holds %v, want every variable it was created with", keys)
		}
	})

	t.Run("a set is not created with one of its variables left out", func(t *testing.T) {
		name := "inline-" + sfx
		code, body := do(t, http.MethodPost, "/organizations/"+org.Name+"/varsets", map[string]any{"data": map[string]any{
			"type": "varsets", "attributes": map[string]any{"name": name, "global": false},
			"relationships": map[string]any{"vars": map[string]any{"data": []any{
				map[string]any{"type": "vars", "attributes": map[string]any{"key": "fine", "value": "x", "category": "terraform"}},
				map[string]any{"type": "vars", "attributes": map[string]any{"key": "a b", "value": secret, "category": "terraform"}},
			}}},
		}})
		if code != http.StatusUnprocessableEntity || strings.Contains(body, secret) {
			t.Errorf("the create = %d %s, want 422 without the value", code, body)
		}
		var n int64
		if err := db.Model(&models.VariableSet{}).Where("organization_id = ? AND name = ?", org.ID, name).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Error("the set was created")
		}
	})

	t.Run("accepted: what each part may hold", func(t *testing.T) {
		for _, attrs := range []map[string]any{
			{"key": "db-password_2", "value": "text with = and # and ${x}\nsecond line", "category": "terraform"},
			{"key": "tags", "value": "{\n  team = \"core\"\n}", "category": "terraform", "hcl": true},
			{"key": "lower.case-name", "value": "a=b", "category": "env"},
			// An environment variable's value is text whatever its flag says.
			{"key": "NOT_PARSED", "value": "[unfinished", "category": "env", "hcl": true},
		} {
			if code, body := do(t, http.MethodPost, base, vars(attrs)); code != http.StatusCreated && code != http.StatusOK {
				t.Errorf("creating %v = %d %s, want it stored", attrs["key"], code, body)
			}
		}
	})

	t.Run("an edit is held to what it changes", func(t *testing.T) {
		// Stored before the check, with a key and an HCL value a write no longer accepts.
		old := &models.VariableSetVariable{ID: "var-" + uuid.NewString()[:16], VariableSetID: varset.ID, Key: "old key", Value: "[unfinished", Category: "terraform", HCL: true}
		if err := db.Create(old).Error; err != nil {
			t.Fatal(err)
		}
		path := base + "/" + old.ID
		if code, body := do(t, http.MethodPatch, path, vars(map[string]any{"description": "still editable"})); code != http.StatusOK {
			t.Errorf("an edit of the description = %d %s, want 200", code, body)
		}
		if code, body := do(t, http.MethodPatch, path, vars(map[string]any{"key": "still bad"})); code != http.StatusUnprocessableEntity {
			t.Errorf("an edit to another key that is no identifier = %d %s, want 422", code, body)
		}
		if code, body := do(t, http.MethodPatch, path, vars(map[string]any{"value": `["` + secret})); code != http.StatusUnprocessableEntity || strings.Contains(body, secret) {
			t.Errorf("an edit to another value that is no expression = %d %s, want 422 without the value", code, body)
		}
		if v := stored(t, old.ID); v.Key != "old key" || v.Value != "[unfinished" || v.Description != "still editable" {
			t.Errorf("after the refused edits: key %q, value %q, description %q", v.Key, v.Value, v.Description)
		}
		if code, body := do(t, http.MethodPatch, path, vars(map[string]any{"value": `["a"]`})); code != http.StatusOK {
			t.Errorf("an edit to a value that is an expression = %d %s, want 200", code, body)
		}
		if code, body := do(t, http.MethodPatch, path, vars(map[string]any{"key": "new_key"})); code != http.StatusOK {
			t.Errorf("an edit to a key that is an identifier = %d %s, want 200", code, body)
		}
		if v := stored(t, old.ID); v.Key != "new_key" || v.Value != `["a"]` {
			t.Errorf("after the accepted edits: key %q, value %q", v.Key, v.Value)
		}

		// Marking a text value HCL checks the value it then is.
		text := &models.VariableSetVariable{ID: "var-" + uuid.NewString()[:16], VariableSetID: varset.ID, Key: "text_" + sfx, Value: "not an expression =", Category: "terraform"}
		if err := db.Create(text).Error; err != nil {
			t.Fatal(err)
		}
		if code, body := do(t, http.MethodPatch, base+"/"+text.ID, vars(map[string]any{"hcl": true})); code != http.StatusUnprocessableEntity {
			t.Errorf("marking a text value HCL = %d %s, want 422", code, body)
		}
		if v := stored(t, text.ID); v.HCL {
			t.Error("the refused edit marked the variable HCL")
		}
		// And a move to the other category checks the key for where it goes.
		env := &models.VariableSetVariable{ID: "var-" + uuid.NewString()[:16], VariableSetID: varset.ID, Key: "A.B", Value: "x", Category: "env"}
		if err := db.Create(env).Error; err != nil {
			t.Fatal(err)
		}
		if code, body := do(t, http.MethodPatch, base+"/"+env.ID, vars(map[string]any{"category": "terraform"})); code != http.StatusUnprocessableEntity {
			t.Errorf("moving an environment name that is no identifier to terraform = %d %s, want 422", code, body)
		}
	})

	// A sensitive value is write-only. An edit that would have the stored one read as an expression
	// for the first time is answered the same whatever that value holds, and needs a new value.
	t.Run("a stored sensitive value is not read to check an edit", func(t *testing.T) {
		create := func(t *testing.T, attrs map[string]any) string {
			t.Helper()
			code, body := do(t, http.MethodPost, base, vars(attrs))
			if code != http.StatusCreated && code != http.StatusOK {
				t.Fatalf("creating %v = %d %s", attrs["key"], code, body)
			}
			var doc struct {
				Data struct {
					ID string `json:"id"`
				} `json:"data"`
			}
			if err := json.Unmarshal([]byte(body), &doc); err != nil || doc.Data.ID == "" {
				t.Fatalf("no id in %s", body)
			}
			return doc.Data.ID
		}
		answers := map[string]string{}
		for kind, value := range map[string]string{"an expression": `["a"]`, "no expression": `["` + secret, "empty": ""} {
			for transition, c := range map[string]struct{ stored, edit map[string]any }{
				"marked HCL":                     {map[string]any{"category": "terraform"}, map[string]any{"hcl": true}},
				"marked HCL, the mask sent back": {map[string]any{"category": "terraform"}, map[string]any{"hcl": true, "value": maskedValue}},
				"moved to terraform":             {map[string]any{"category": "env", "hcl": true}, map[string]any{"category": "terraform"}},
				"moved and marked":               {map[string]any{"category": "env"}, map[string]any{"category": "terraform", "hcl": true}},
			} {
				if kind == "empty" && c.stored["hcl"] == true {
					continue // an empty HCL value cannot be stored
				}
				attrs := map[string]any{"key": "s_" + uuid.NewString()[:8], "value": value, "sensitive": true}
				for k, v := range c.stored {
					attrs[k] = v
				}
				id := create(t, attrs)
				before := stored(t, id)
				code, body := do(t, http.MethodPatch, base+"/"+id, vars(c.edit))
				if code != http.StatusUnprocessableEntity || strings.Contains(body, secret) || !strings.Contains(body, "Enter a new value") {
					t.Errorf("%s holding %s = %d %s, want 422 that asks for a new value", transition, kind, code, body)
				}
				if after := stored(t, id); after.HCL != before.HCL || after.Category != before.Category || after.Value != before.Value {
					t.Errorf("%s holding %s: the refused edit changed the variable", transition, kind)
				}
				if first, seen := answers[transition]; seen && first != body {
					t.Errorf("%s: the answer differs with the stored value:\n%s\n%s", transition, first, body)
				}
				answers[transition] = body
			}
		}

		// With the value entered again the edit is checked like any other.
		id := create(t, map[string]any{"key": "s_new_" + sfx, "value": "text", "category": "terraform", "sensitive": true})
		if code, body := do(t, http.MethodPatch, base+"/"+id, vars(map[string]any{"hcl": true, "value": `["` + secret})); code != http.StatusUnprocessableEntity || strings.Contains(body, secret) {
			t.Errorf("marking HCL with a new value that is no expression = %d %s, want 422", code, body)
		}
		if code, body := do(t, http.MethodPatch, base+"/"+id, vars(map[string]any{"hcl": true, "value": `["a"]`})); code != http.StatusOK {
			t.Errorf("marking HCL with a new value that is an expression = %d %s, want 200", code, body)
		}
		// From then on a client that sends the whole variable back, mask and all, changes the one
		// field it changed.
		if code, body := do(t, http.MethodPatch, base+"/"+id, vars(map[string]any{"key": "s_new_" + sfx, "category": "terraform", "hcl": true, "sensitive": true, "value": maskedValue, "description": "edited"})); code != http.StatusOK {
			t.Errorf("sending a sensitive expression back whole = %d %s, want 200", code, body)
		}
		if v := stored(t, id); !v.HCL || !v.Sensitive || v.Description != "edited" {
			t.Errorf("after the whole-variable edit: %+v", v)
		}
		// A sensitive value that is given is checked whether or not it is the stored one.
		legacy := &models.VariableSetVariable{ID: "var-" + uuid.NewString()[:16], VariableSetID: varset.ID, Key: "s_old_" + sfx, Value: "[unfinished", Category: "terraform", HCL: true, Sensitive: true}
		if err := db.Create(legacy).Error; err != nil {
			t.Fatal(err)
		}
		if code, body := do(t, http.MethodPatch, base+"/"+legacy.ID, vars(map[string]any{"value": "[unfinished"})); code != http.StatusUnprocessableEntity {
			t.Errorf("giving a sensitive variable the value it holds, which is no expression = %d %s, want 422 as for any other", code, body)
		}
		if code, body := do(t, http.MethodPatch, base+"/"+legacy.ID, vars(map[string]any{"key": "s_old_renamed_" + sfx})); code != http.StatusOK {
			t.Errorf("renaming it = %d %s, want 200", code, body)
		}
	})

	t.Run("a variable sent back whole changes the field that changed", func(t *testing.T) {
		old := &models.VariableSetVariable{ID: "var-" + uuid.NewString()[:16], VariableSetID: varset.ID, Key: "whole key", Value: "[unfinished", Category: "terraform", HCL: true}
		if err := db.Create(old).Error; err != nil {
			t.Fatal(err)
		}
		if code, body := do(t, http.MethodPatch, base+"/"+old.ID, vars(map[string]any{"key": "whole key", "value": "[unfinished", "category": "terraform", "hcl": true, "sensitive": false, "description": "edited"})); code != http.StatusOK {
			t.Errorf("the edit = %d %s, want 200", code, body)
		}
		if v := stored(t, old.ID); v.Description != "edited" {
			t.Errorf("description = %q, want the edit applied", v.Description)
		}
	})
}
