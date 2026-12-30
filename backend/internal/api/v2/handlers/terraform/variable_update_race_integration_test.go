// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A workspace variable PATCH writes only what it names, under the row's lock, and decides the
// encryption from the locked row. Before, it read the variable, changed the named fields and wrote
// every column back, so an edit of the description that overlapped another edit stored a secret in
// plain text again or put a rotated value back (E-01 in
// docs/internal/analysis/lost-update-race-audit.md).
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/terraform/ -run 'TestWorkspaceVariableUpdateRace'

//go:build integration

package terraform

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	varsvc "github.com/michielvha/stackweaver/core/services/variable"
	"gorm.io/gorm"
)

func TestWorkspaceVariableUpdateRace(t *testing.T) {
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
	org := &models.Organization{ID: uuid.New(), Name: "varrace-" + sfx}
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "varrace-" + sfx, Email: "varrace-" + sfx + "@test.local"}
	owners := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners"}
	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "proj-" + sfx}
	workspace := &models.Workspace{ID: "ws-vr" + sfx + "00000", ProjectID: project.ID, Name: "ws-" + sfx}
	t.Cleanup(func() {
		db.Where("workspace_id = ?", workspace.ID).Delete(&models.Variable{})
		db.Where("id = ?", workspace.ID).Delete(&models.Workspace{})
		db.Where("id = ?", project.ID).Delete(&models.Project{})
		db.Where("team_id = ?", owners.ID).Delete(&models.TeamMember{})
		db.Where("id = ?", owners.ID).Delete(&models.Team{})
		db.Where("organization_id = ?", org.ID).Delete(&models.OrganizationMember{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
		db.Where("id = ?", owner.ID).Delete(&models.User{})
	})
	for _, obj := range []any{
		org, owner, owners, project, workspace,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: owner.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: owner.ID},
	} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seed %T: %v", obj, err)
		}
	}

	varRepo := repository.NewVariableRepository(db)
	orgRepo := repository.NewOrganizationRepository(db)
	vars := varsvc.NewServiceWithVariableSetsAndWorkspace(varRepo, nil, nil, []byte("0123456789abcdef0123456789abcdef"))
	h := NewVariableHandlerV2(varRepo, repository.NewWorkspaceRepository(db), auth.NewService(repository.NewUserRepository(db)),
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), repository.NewProjectRepository(db)), vars)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", owner.ID) })
	router.PATCH("/workspaces/:id/vars/:variable_id", h.Update)

	seed := func(t *testing.T) *models.Variable {
		t.Helper()
		v := &models.Variable{WorkspaceID: workspace.ID, Key: "race_" + uuid.NewString()[:8], Value: "old-value", Category: "terraform"}
		if err := varRepo.Create(v); err != nil {
			t.Fatalf("seeding the variable: %v", err)
		}
		return v
	}
	patch := func(id, attrs string) (int, string) {
		req := httptest.NewRequest(http.MethodPatch, "/workspaces/"+workspace.ID+"/vars/"+id,
			strings.NewReader(`{"data":{"type":"vars","attributes":`+attrs+`}}`))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	encrypt := func(t *testing.T, plain string) string {
		t.Helper()
		out, err := vars.Encrypt(plain)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	// want checks that the variable is sensitive and encrypted, and holds plain.
	want := func(t *testing.T, id, plain, description string) {
		t.Helper()
		row, err := varRepo.GetByID(id)
		if err != nil {
			t.Fatal(err)
		}
		if !row.Sensitive || !row.Encrypted {
			t.Errorf("sensitive %v encrypted %v, want both true", row.Sensitive, row.Encrypted)
		}
		if row.Value == plain {
			t.Error("the value is stored in plain text")
		}
		if !crypto.IsSealedEnvelope(row.Value) {
			t.Error("the sensitive variable does not carry the encryption envelope")
		}
		if got, err := vars.GetDecryptedValue(row); err != nil || got != plain {
			t.Errorf("value reads back as %q (%v), want %q", got, err, plain)
		}
		if row.Description != description {
			t.Errorf("description %q, want %q", row.Description, description)
		}
	}

	t.Run("a description edit behind a switch to sensitive keeps the secret encrypted", func(t *testing.T) {
		v := seed(t)
		holder := dbtest.HoldRow(t, db, "variables", v.ID, "sensitive = true, encrypted = true, value = ?", encrypt(t, "old-value"))
		var code int
		var body string
		holder.CommitBehind(t, db, func() { code, body = patch(v.ID, `{"description":"edited"}`) })
		if code != http.StatusOK {
			t.Fatalf("PATCH = %d (%s)", code, body)
		}
		if strings.Contains(body, "old-value") {
			t.Errorf("the response shows the secret: %s", body)
		}
		want(t, v.ID, "old-value", "edited")
	})

	t.Run("a description edit behind a rotation keeps the new value", func(t *testing.T) {
		v := seed(t)
		if err := db.Model(&models.Variable{}).Where("id = ?", v.ID).
			Updates(map[string]any{"sensitive": true, "encrypted": true, "value": encrypt(t, "old-value")}).Error; err != nil {
			t.Fatal(err)
		}
		holder := dbtest.HoldRow(t, db, "variables", v.ID, "value = ?", encrypt(t, "rotated"))
		var code int
		var body string
		holder.CommitBehind(t, db, func() { code, body = patch(v.ID, `{"description":"edited"}`) })
		if code != http.StatusOK {
			t.Fatalf("PATCH = %d (%s)", code, body)
		}
		want(t, v.ID, "rotated", "edited")
	})

	t.Run("a new value behind a switch to sensitive is stored encrypted", func(t *testing.T) {
		v := seed(t)
		holder := dbtest.HoldRow(t, db, "variables", v.ID, "sensitive = true, encrypted = true, value = ?", encrypt(t, "old-value"))
		var code int
		var body string
		holder.CommitBehind(t, db, func() { code, body = patch(v.ID, `{"value":"new-secret"}`) })
		if code != http.StatusOK {
			t.Fatalf("PATCH = %d (%s)", code, body)
		}
		want(t, v.ID, "new-secret", "")
	})

	t.Run("an edit encrypts a sensitive value an old row holds in plain text", func(t *testing.T) {
		v := seed(t)
		if err := db.Model(&models.Variable{}).Where("id = ?", v.ID).Updates(map[string]any{"sensitive": true, "encrypted": false}).Error; err != nil {
			t.Fatal(err)
		}
		if code, body := patch(v.ID, `{"description":"edited"}`); code != http.StatusOK || strings.Contains(body, "old-value") {
			t.Fatalf("PATCH = %d (%s), want 200 without the value", code, body)
		}
		want(t, v.ID, "old-value", "edited")
	})

	t.Run("a rename to a taken key answers 409 and changes nothing", func(t *testing.T) {
		taken, v := seed(t), seed(t)
		if code, body := patch(v.ID, `{"key":"`+taken.Key+`","description":"edited"}`); code != http.StatusConflict {
			t.Fatalf("PATCH = %d (%s), want 409", code, body)
		}
		row, err := varRepo.GetByID(v.ID)
		if err != nil {
			t.Fatal(err)
		}
		if row.Key != v.Key || row.Description != "" {
			t.Errorf("key %q description %q, want the variable unchanged", row.Key, row.Description)
		}
	})
}
