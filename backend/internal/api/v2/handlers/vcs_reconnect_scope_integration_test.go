// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestVCSReconnectPreservesScope(t *testing.T) {
	db := setupTestDB(t)
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	org := setupTestOrg(t, db)
	project := &models.Project{OrganizationID: org.ID, Name: "reconnect"}
	if err := db.Create(project).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Delete(project, "id = ?", project.ID) })
	repo := repository.NewVCSConnectionRepository(db)
	for _, provider := range []models.VCSProvider{models.VCSProviderGitHub, models.VCSProviderAzureDevOps} {
		t.Run(string(provider), func(t *testing.T) {
			conn := &models.VCSConnection{OrganizationID: org.ID, Provider: provider, AccountName: "first"}
			if provider == models.VCSProviderGitHub {
				conn.InstallationID = "901"
			}
			if err := repo.Create(conn); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Delete(conn, "id = ?", conn.ID) })

			// A reconnect has read the connection when a scope edit commits.
			stale, err := repo.GetByID(conn.ID)
			if err != nil || !stale.IsOrganizationScoped() {
				t.Fatalf("reading the organization-scoped connection: %v", err)
			}
			if err := db.Model(conn).Update("organization_scoped", false).Error; err != nil {
				t.Fatal(err)
			}
			if err := db.Exec("INSERT INTO vcs_connection_allowed_projects (vcs_connection_id, project_id) VALUES (?, ?)", conn.ID, project.ID).Error; err != nil {
				t.Fatal(err)
			}
			if provider == models.VCSProviderGitHub {
				stale.AccountName = "reattached"
				if err := repo.UpdateAccount(stale); err != nil {
					t.Fatal(err)
				}
			} else {
				stale.AccessToken = "new-token"
				stale.RefreshToken = "new-refresh"
				now := time.Now()
				stale.TokenExpiresAt, stale.AccountVerifiedAt = &now, &now
				if err := repo.Reconnect(stale); err != nil {
					t.Fatal(err)
				}
			}
			got, err := repo.GetInOrganization(t.Context(), conn.ID, org.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.IsOrganizationScoped() || len(got.AllowedProjects) != 1 || got.AllowedProjects[0].ID != project.ID {
				t.Errorf("reconnect changed scope for %s or its allowed projects", conn.ID)
			}
			if provider == models.VCSProviderGitHub && got.AccountName != stale.AccountName {
				t.Errorf("reattach left account %q, want %q", got.AccountName, stale.AccountName)
			}
			if provider == models.VCSProviderAzureDevOps && (got.AccessToken != stale.AccessToken || got.AccountVerifiedAt == nil || got.TokenExpiresAt == nil) {
				t.Error("reconnect did not update the token, expiry and verification")
			}
			if got.ID == uuid.Nil {
				t.Error("reconnect did not keep its connection")
			}
		})
	}
}
