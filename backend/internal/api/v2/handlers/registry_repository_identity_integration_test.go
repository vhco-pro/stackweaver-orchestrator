// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/stretchr/testify/require"
)

func TestModuleRepositoryIdentityAPI(t *testing.T) {
	db := setupTestDB(t)
	require.NoError(t, testschema.Ensure(db))
	org := setupTestOrg(t, db)
	other := setupTestOrg(t, db)
	owner := createRegistryTestUser(t, db)
	require.NoError(t, db.Create(&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: owner.ID}).Error)
	makeUserOrgOwner(t, db, org, owner)
	member := createRegistryTestUser(t, db)
	require.NoError(t, db.Create(&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: member.ID}).Error)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ids := map[string]int{"/repos/acme/old": 43, "/repos/acme/new": 42, "/repos/acme/switch": 44, "/repos/other/shared": 45}
		id, ok := ids[r.URL.Path]
		if !ok || r.Header.Get("Authorization") != "Bearer fixture" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":%d,"full_name":%q}`, id, r.URL.Path[len("/repos/"):])
	}))
	t.Cleanup(server.Close)
	manager := &vcs.GitHubAppManager{}
	manager.SetEndpoints(server.URL, server.URL)
	conn := models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderGitHub, AccountName: "acme", AccessToken: "fixture"}
	foreign := models.VCSConnection{ID: uuid.New(), OrganizationID: other.ID, Provider: models.VCSProviderGitHub, AccountName: "acme"}
	for _, row := range []*models.VCSConnection{&conn, &foreign} {
		require.NoError(t, db.Create(row).Error)
		t.Cleanup(func() { require.NoError(t, db.Delete(row).Error) })
	}
	module := models.Module{ID: uuid.New(), OrganizationID: org.ID, Name: "identity", Provider: "aws", PublishedBy: owner.ID}
	require.NoError(t, db.Create(&module).Error)
	t.Cleanup(func() { require.NoError(t, db.Delete(&module).Error) })
	seed := func(t *testing.T) {
		t.Helper()
		require.NoError(t, db.Model(&module).Updates(map[string]any{
			"vcs_connection_id": conn.ID, "vcs_repository": "acme/old", "vcs_repository_id": "42", "vcs_repository_current": "acme/new",
		}).Error)
	}
	h := NewRegistryPublishingHandler(
		repository.NewModuleRepository(db), repository.NewModuleVersionRepository(db), repository.NewOrganizationRepository(db),
		repository.NewVCSConnectionRepository(db), auth.NewService(repository.NewUserRepository(db)), newProviderRBAC(db), manager, nil,
	)
	h.providers = vcs.NewProviderRegistry(manager, nil, nil, nil)
	router := storedAsSentRouter()
	const route = "/api/v2/organizations/:name/registry/modules/:module_name/:provider"
	router.GET(route, h.GetModule)
	router.PATCH(route, h.UpdateModule)
	path := "/api/v2/organizations/" + org.Name + "/registry/modules/identity/aws"

	seed(t)
	t.Run("read renamed binding", func(t *testing.T) {
		status, raw := storedAsSentCall(t, router, http.MethodGet, path, owner.ID, "")
		require.Equal(t, http.StatusOK, status, "%s", raw)
		_, attrs := storedAsSentResource(t, raw)
		require.Equal(t, "acme/old", attrs["vcs_repository"])
		require.Equal(t, "acme/new", attrs["vcs-repository-current"])
		require.Equal(t, "42", attrs["vcs-repository-id"])
		require.Equal(t, "connected", attrs["vcs-status"])
	})
	for _, step := range []struct {
		label, sentName, sentID, name, id, current string
		status                                     int
		actor                                      uuid.UUID
		connection                                 *uuid.UUID
	}{
		{"repeat the configured name", "acme/old", "", "acme/old", "42", "acme/new", 200, owner.ID, nil},
		{"pick the replacement explicitly", "acme/old", "43", "acme/old", "43", "", 200, owner.ID, nil},
		{"switch by name", "acme/switch", "", "acme/switch", "44", "", 200, owner.ID, nil},
		{"switch to another owner the token can read", "other/shared", "", "other/shared", "45", "", 200, owner.ID, nil},
		{"reject the wrong ID", "acme/old", "42", "acme/old", "42", "acme/new", 422, owner.ID, nil},
		{"reject a missing repository", "acme/missing", "", "acme/old", "42", "acme/new", 422, owner.ID, nil},
		{"reject a foreign connection", "acme/old", "", "acme/old", "42", "acme/new", 422, owner.ID, &foreign.ID},
		{"reject without manage modules", "acme/new", "", "acme/old", "42", "acme/new", 403, member.ID, nil},
	} {
		t.Run(step.label, func(t *testing.T) {
			seed(t)
			attrs := map[string]any{"vcs_repository": step.sentName}
			if step.sentID != "" {
				attrs["vcs-repository-id"] = step.sentID
			}
			if step.connection != nil {
				attrs["vcs_connection_id"] = step.connection.String()
			}
			status, raw := storedAsSentCall(t, router, http.MethodPatch, path, step.actor, storedAsSentDocument(t, "registry-modules", attrs))
			var stored models.Module
			require.NoError(t, db.Take(&stored, "id = ?", module.ID).Error)
			require.Equal(t, step.status, status, "%s", raw)
			require.Equal(t, &conn.ID, stored.VCSConnectionID)
			require.Equal(t, step.name, stored.VCSRepository)
			require.NotNil(t, stored.VCSRepositoryID)
			require.Equal(t, step.id, *stored.VCSRepositoryID)
			if step.current == "" {
				require.Nil(t, stored.VCSRepositoryCurrent)
			} else {
				require.NotNil(t, stored.VCSRepositoryCurrent)
				require.Equal(t, step.current, *stored.VCSRepositoryCurrent)
			}
		})
	}
}
