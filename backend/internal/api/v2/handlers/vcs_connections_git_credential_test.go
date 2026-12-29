// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestVCSConnectionDeleteRefusedWhileAGitCredentialUsesIt(t *testing.T) {
	f := setupGitCredFixture(t)
	body := map[string]any{"data": map[string]any{
		"type":       "git-credentials",
		"attributes": map[string]any{"name": "app-cred", "kind": "github-app"},
		"relationships": map[string]any{"vcs-connection": map[string]any{
			"data": map[string]string{"type": "vcs-connections", "id": f.appConn.ID.String()},
		}},
	}}
	f.createAs(t, f.owner.ID, body)

	orgRepo := repository.NewOrganizationRepository(f.db)
	authService := auth.NewService(repository.NewUserRepository(f.db))
	rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db))
	h := NewVCSConnectionHandlerV2(repository.NewVCSConnectionRepository(f.db), orgRepo, authService, nil, rbacService)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(testUserAuth())
	r.DELETE("/vcs-connections/:id", h.Delete)

	rec := authzRequest(t, r, http.MethodDelete, "/vcs-connections/"+f.appConn.ID.String(), f.owner.ID, nil)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), "app-cred")
	var count int64
	require.NoError(t, f.db.Model(&models.VCSConnection{}).Where("id = ?", f.appConn.ID).Count(&count).Error)
	require.EqualValues(t, 1, count, "the refused delete keeps the connection")
	if rec := authzRequest(t, r, http.MethodDelete, "/vcs-connections/"+f.patConn.ID.String(), f.owner.ID, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete of an unused connection = %d %s", rec.Code, rec.Body.String())
	}
}

func TestInstallationDeletedWebhookDetachesGitCredential(t *testing.T) {
	f := setupInstallationWebhook(t)
	org := f.organization(t)
	installation := f.installation(t)
	conn := models.VCSConnection{
		OrganizationID: org.ID, Provider: models.VCSProviderGitHub,
		InstallationID: strconv.FormatInt(installation, 10), AccountName: "acme", AccountID: new("17"),
	}
	require.NoError(t, f.db.Create(&conn).Error)
	credential := models.GitCredential{
		OrganizationID: org.ID, Name: "app-cred", Kind: models.GitCredentialKindGitHubApp,
		Host: "github.com", VCSConnectionID: &conn.ID,
	}
	require.NoError(t, f.db.Create(&credential).Error)
	t.Cleanup(func() { require.NoError(t, f.db.Delete(&credential).Error) })

	rec := f.deliver(t, "deleted", "acme", installation)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assertDetachedGitCredential(t, f.db, conn.ID, credential.Name, org.ID)
}

func assertDetachedGitCredential(t *testing.T, db *gorm.DB, connectionID uuid.UUID, name string, orgID uuid.UUID) {
	t.Helper()
	var n int64
	require.NoError(t, db.Model(&models.VCSConnection{}).Where("id = ?", connectionID).Count(&n).Error)
	require.Zero(t, n)
	var credential models.GitCredential
	require.NoError(t, db.Take(&credential, "organization_id = ? AND name = ?", orgID, name).Error)
	require.Nil(t, credential.VCSConnectionID)
	require.Equal(t, new(models.VCSProviderGitHub), credential.VCSDetachedProvider)
}
