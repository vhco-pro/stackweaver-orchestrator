// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Which real API tokens may create an OIDC configuration, through the router the server mounts: a
// token acts as its own principal, never as the owner who minted it.

//go:build integration

package routes_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm/schema"
)

func TestOIDCConfiguration_TokensActAsTheirOwnPrincipal(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	databaseURL, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parsing TEST_DATABASE_URL: %v", err)
	}
	// Set the session default for every connection to the harness's throwaway database.
	query := databaseURL.Query()
	query.Set("default_transaction_isolation", "repeatable read")
	databaseURL.RawQuery = query.Encode()
	t.Setenv("TEST_DATABASE_URL", databaseURL.String())
	// These routes use PostgreSQL. Skip storage initialization in the shared router fixture.
	t.Setenv("STORAGE_BACKEND", "disabled")
	h := setupGoldenHarnessWithGitHub(t, nil)
	sfx := uuid.NewString()[:8]
	org := models.Organization{ID: uuid.New(), Name: "oidc-tokens-" + sfx}
	other := models.Organization{ID: uuid.New(), Name: "oidc-tokens-other-" + sfx}
	owner := models.User{ID: uuid.New(), ZitadelSubject: "oidc-tokens-" + sfx, Email: "oidc-tokens-" + sfx + "@test.local"}
	outsider := models.User{ID: uuid.New(), ZitadelSubject: "oidc-tokens-out-" + sfx, Email: "oidc-tokens-out-" + sfx + "@test.local"}
	owners := models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners"}
	otherOwners := models.Team{ID: uuid.New(), OrganizationID: other.ID, Name: "owners"}
	vcs := models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "vcs"}
	for _, row := range []any{
		&org, &other, &owner, &outsider, &owners, &otherOwners, &vcs,
		&models.TeamOrganizationAccess{TeamID: vcs.ID, ManageVCSSettings: true},
		&models.TeamMember{TeamID: owners.ID, UserID: owner.ID},
		&models.TeamMember{TeamID: otherOwners.ID, UserID: outsider.ID},
	} {
		if err := h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	keys := apikey.NewService(repository.NewAPIKeyRepository(h.db), repository.NewOrganizationRepository(h.db), repository.NewProjectRepository(h.db), repository.NewTeamRepository(h.db))
	token := func(_ *models.APIKey, raw string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	// Every token is minted by the owner, except the outsider's own.
	for _, tt := range []struct {
		name, token string
		create      int
		list        int
	}{
		{"an owner's user token", token(keys.CreateUserToken(owner.ID, "owner-"+sfx, nil)), http.StatusCreated, http.StatusOK},
		{"an owner's organization write key", token(keys.CreateAPIKey(owner.ID, "owner-write-"+sfx, []string{"org:" + org.ID.String() + ":write"}, nil)), http.StatusForbidden, http.StatusOK},
		{"an owner's organization admin key", token(keys.CreateAPIKey(owner.ID, "owner-admin-"+sfx, []string{"org:" + org.ID.String() + ":admin"}, nil)), http.StatusCreated, http.StatusOK},
		{"the owners team's token", token(keys.CreateTeamToken(owner.ID, owners.ID, org.ID, nil)), http.StatusCreated, http.StatusOK},
		{"another team's token", token(keys.CreateTeamToken(owner.ID, vcs.ID, org.ID, nil)), http.StatusForbidden, http.StatusOK},
		// The org wall answers for an organization the caller is not in as for one that does not exist.
		{"an owner of another organization", token(keys.CreateUserToken(outsider.ID, "outsider-"+sfx, nil)), http.StatusNotFound, http.StatusNotFound},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := "/api/v2/organizations/" + org.Name + "/oidc-configurations"
			do := func(method, path, body string) *httptest.ResponseRecorder {
				req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+tt.token)
				rec := httptest.NewRecorder()
				h.router.ServeHTTP(rec, req)
				return rec
			}
			const initialRole = "arn:aws:iam::123456789012:role/a"
			created := do(http.MethodPost, path, `{"data":{"type":"aws-oidc-configurations","attributes":{"role-arn":"`+initialRole+`"}}}`)
			if created.Code != tt.create {
				t.Fatalf("create = %d, want %d: %s", created.Code, tt.create, created.Body)
			}
			if rec := do(http.MethodGet, path, ""); rec.Code != tt.list {
				t.Errorf("list = %d, want %d: %s", rec.Code, tt.list, rec.Body)
			}
			if created.Code == http.StatusCreated {
				var doc map[string]any
				if err := json.Unmarshal(created.Body.Bytes(), &doc); err != nil {
					t.Fatal(err)
				}
				id := dataID(t, doc)
				events := oidcAuditEvents(t, h, org.ID, id)
				if len(events) != 1 || events[0].Action != "create" ||
					events[0].Details["provider"] != "aws-oidc-configurations" || events[0].Details["role_arn"] != initialRole {
					t.Fatalf("stored audit events = %+v, want one create with the provider and role ARN", events)
				}
				if tt.name == "an owner's user token" {
					assertOIDCPatchAudit(t, h, org.ID, id, do)
				}
				if rec := do(http.MethodDelete, "/api/v2/oidc-configurations/"+id, ""); rec.Code != http.StatusNoContent {
					t.Fatalf("delete = %d, want 204: %s", rec.Code, rec.Body)
				}
				events = oidcAuditEvents(t, h, org.ID, id)
				if events[len(events)-1].Action != "delete" {
					t.Fatalf("stored audit events = %+v, want a delete after the other changes", events)
				}
			}
		})
	}
}

func assertOIDCPatchAudit(t *testing.T, h *goldenHarness, orgID uuid.UUID, id string, send func(method, path, body string) *httptest.ResponseRecorder) {
	t.Helper()
	path := "/api/v2/oidc-configurations/" + id
	const savedRole = "arn:aws:iam::123456789012:role/b"
	if rec := send(http.MethodPatch, path, `{"data":{"type":"aws-oidc-configurations","attributes":{"role-arn":"`+savedRole+`"}}}`); rec.Code != http.StatusOK {
		t.Fatalf("patch = %d, want 200: %s", rec.Code, rec.Body)
	}
	events := oidcAuditEvents(t, h, orgID, id)
	if len(events) != 2 || events[1].Action != "update" || events[1].Details["role_arn"] != savedRole {
		t.Fatalf("stored audit events = %+v, want the create and update", events)
	}

	// The constraint fires at commit, after the real recorder has written the event.
	// An event written in its own transaction would survive the configuration rollback.
	if err := h.db.Exec(`
		CREATE FUNCTION refuse_oidc_update() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			RAISE EXCEPTION 'test refuses OIDC update at commit';
		END;
		$$`).Error; err != nil {
		t.Fatal(err)
	}
	table := schema.NamingStrategy{}.TableName("AWSOIDCConfiguration")
	if err := h.db.Exec(fmt.Sprintf(`
		CREATE CONSTRAINT TRIGGER refuse_oidc_update AFTER UPDATE ON %s
		DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse_oidc_update()`, table)).Error; err != nil {
		t.Fatal(err)
	}

	if rec := send(http.MethodPatch, path, `{"data":{"type":"aws-oidc-configurations","attributes":{"role-arn":"arn:aws:iam::123456789012:role/c"}}}`); rec.Code != http.StatusInternalServerError {
		t.Errorf("patch = %d, want 500: %s", rec.Code, rec.Body)
	}
	config, err := repository.NewAWSOIDCConfigurationRepository(h.db).GetByID(id)
	if err != nil || config.RoleARN != savedRole {
		t.Errorf("configuration after rejected commit = %+v (%v), want the last committed role", config, err)
	}
	if after := oidcAuditEvents(t, h, orgID, id); len(after) != len(events) {
		t.Errorf("stored audit events after rejected commit = %d, want %d", len(after), len(events))
	}
}

func oidcAuditEvents(t *testing.T, h *goldenHarness, orgID uuid.UUID, id string) []models.AuditLog {
	t.Helper()
	var events []models.AuditLog
	if err := h.db.Where("organization_id = ? AND resource_type = ? AND resource_ref = ?", orgID, "oidc_configuration", id).
		Order("seq").Find(&events).Error; err != nil {
		t.Fatalf("reading OIDC audit events: %v", err)
	}
	return events
}
