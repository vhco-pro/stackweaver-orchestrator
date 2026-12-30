// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A variable set variable PATCH writes only what it names, under the row's lock, and decides the
// encryption from the locked row (E-01 in docs/internal/analysis/lost-update-race-audit.md).
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/ -run 'TestVarsetVariableUpdateRace'

//go:build integration

package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/variable"
)

func TestVarsetVariableUpdateRace(t *testing.T) {
	f := setupVarsetAuthz(t)
	db := f.db
	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	varRepo := repository.NewVariableSetVariableRepository(db)
	vars := variable.NewServiceWithVariableSetsAndWorkspace(nil, nil, nil, []byte("0123456789abcdef0123456789abcdef"))
	h := NewVariableSetHandlerV2(repository.NewVariableSetRepository(db), varRepo, orgRepo, projectRepo, nil, nil,
		auth.NewService(repository.NewUserRepository(db)),
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), projectRepo), vars)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", f.owner.ID) })
	router.POST("/varsets/:id/relationships/vars", h.CreateVariableSetVariable)
	router.PATCH("/varsets/:id/relationships/vars/:variable_id", h.UpdateVariableSetVariable)

	seed := func(t *testing.T) *models.VariableSetVariable {
		t.Helper()
		v := &models.VariableSetVariable{VariableSetID: f.orgVarset, Key: "race_" + uuid.NewString()[:8], Value: "old-value", Category: "terraform"}
		if err := varRepo.Create(v); err != nil {
			t.Fatalf("seeding the variable: %v", err)
		}
		return v
	}
	patch := func(id, attrs string) (int, string) {
		req := httptest.NewRequest(http.MethodPatch, "/varsets/"+f.orgVarset+"/relationships/vars/"+id,
			strings.NewReader(`{"data":{"type":"vars","attributes":`+attrs+`}}`))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	want := func(t *testing.T, id, plain string) {
		t.Helper()
		row, err := varRepo.GetByID(id)
		if err != nil {
			t.Fatal(err)
		}
		if !row.Sensitive || !row.Encrypted || row.Value == plain {
			t.Errorf("sensitive %v encrypted %v plain text %v, want a sensitive, encrypted value", row.Sensitive, row.Encrypted, row.Value == plain)
		}
		if !crypto.IsSealedEnvelope(row.Value) {
			t.Error("the sensitive variable does not carry the encryption envelope")
		}
		if got, err := vars.GetDecryptedVariableSetValue(row); err != nil || got != plain {
			t.Errorf("value reads back as %q (%v), want %q", got, err, plain)
		}
	}
	encrypted, err := vars.Encrypt("rotated")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ name, attrs, want string }{
		{"a description edit keeps the rotated, sensitive value", `{"description":"edited"}`, "rotated"},
		{"a new value is stored encrypted", `{"value":"new-secret"}`, "new-secret"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := seed(t)
			holder := dbtest.HoldRow(t, db, "variable_set_variables", v.ID, "sensitive = true, encrypted = true, value = ?", encrypted)
			var code int
			var body string
			holder.CommitBehind(t, db, func() { code, body = patch(v.ID, tc.attrs) })
			if code != http.StatusOK {
				t.Fatalf("PATCH = %d (%s)", code, body)
			}
			want(t, v.ID, tc.want)
		})
	}

	t.Run("an edit encrypts a sensitive value an old row holds in plain text", func(t *testing.T) {
		v := seed(t)
		if err := db.Model(&models.VariableSetVariable{}).Where("id = ?", v.ID).Updates(map[string]any{"sensitive": true, "encrypted": false}).Error; err != nil {
			t.Fatal(err)
		}
		if code, body := patch(v.ID, `{"description":"edited"}`); code != http.StatusOK || strings.Contains(body, "old-value") {
			t.Fatalf("PATCH = %d (%s), want 200 without the value", code, body)
		}
		want(t, v.ID, "old-value")
	})

	t.Run("a rename to a taken key answers 409", func(t *testing.T) {
		taken, v := seed(t), seed(t)
		if code, body := patch(v.ID, `{"key":"`+taken.Key+`"}`); code != http.StatusConflict {
			t.Errorf("PATCH = %d (%s), want 409", code, body)
		}
	})

	t.Run("turning sensitive on encrypts the stored value", func(t *testing.T) {
		v := seed(t)
		if code, body := patch(v.ID, `{"sensitive":true}`); code != http.StatusOK {
			t.Fatalf("PATCH = %d (%s)", code, body)
		}
		want(t, v.ID, "old-value")
	})

	t.Run("editing a sensitive variable requires encryption", func(t *testing.T) {
		v := seed(t)
		h.variableService = nil
		t.Cleanup(func() { h.variableService = vars })
		code, body := patch(v.ID, `{"sensitive":true}`)
		if code != http.StatusInternalServerError || !strings.Contains(body, "encryption is not configured") {
			t.Errorf("update = %d %s, want an encryption configuration error", code, body)
		}
		row, err := varRepo.GetByID(v.ID)
		if err != nil {
			t.Fatal(err)
		}
		if row.Value != v.Value || row.Sensitive || row.Encrypted {
			t.Error("the refused update changed the stored value or its protection")
		}
	})

	t.Run("creating a sensitive variable requires encryption", func(t *testing.T) {
		h.variableService = nil
		t.Cleanup(func() { h.variableService = vars })
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/varsets/"+f.orgVarset+"/relationships/vars",
			strings.NewReader(`{"data":{"type":"vars","attributes":{"key":"encrypted_create","value":"sample","sensitive":true}}}`))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "encryption is not configured") {
			t.Errorf("create = %d %s, want an encryption configuration error", rec.Code, rec.Body.String())
		}
		var count int64
		if err := db.Model(&models.VariableSetVariable{}).Where("variable_set_id = ? AND key = ?", f.orgVarset, "encrypted_create").Count(&count).Error; err != nil || count != 0 {
			t.Errorf("variable count = %d, error %v, want zero variables", count, err)
		}
	})
}

// A variable set PATCH writes only what it names, so an edit of the description never makes a set
// global again that another edit just withdrew from the organization's workspaces (E-04).
func TestVarsetUpdateRace_KeepsGlobalOff(t *testing.T) {
	f := setupVarsetAuthz(t)
	if err := f.db.Model(&models.VariableSet{}).Where("id = ?", f.orgVarset).Updates(map[string]any{"global": true, "priority": true}).Error; err != nil {
		t.Fatal(err)
	}
	holder := dbtest.HoldRow(t, f.db, "variable_sets", f.orgVarset, "global = false, priority = false")
	var code int
	holder.CommitBehind(t, f.db, func() {
		code = varsetReq(t, f, http.MethodPatch, "/varsets/"+f.orgVarset, `{"data":{"type":"varsets","attributes":{"description":"edited"}}}`, f.owner.ID)
	})
	if code != http.StatusOK {
		t.Fatalf("PATCH = %d", code)
	}
	var set models.VariableSet
	if err := f.db.First(&set, "id = ?", f.orgVarset).Error; err != nil {
		t.Fatal(err)
	}
	if set.Global || set.Priority || set.Description != "edited" {
		t.Errorf("global %v priority %v description %q, want false, false, edited", set.Global, set.Priority, set.Description)
	}
}
