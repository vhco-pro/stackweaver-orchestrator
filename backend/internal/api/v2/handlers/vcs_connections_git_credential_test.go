// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// Design, Model: a VCS connection a github-app credential mints from cannot be deleted under it; the
// refusal names the credential. An unreferenced connection still deletes.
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
	h.SetGitCredentialRepository(repository.NewGitCredentialRepository(f.db))
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(testUserAuth())
	r.DELETE("/vcs-connections/:id", h.Delete)

	rec := authzRequest(t, r, http.MethodDelete, "/vcs-connections/"+f.appConn.ID.String(), f.owner.ID, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "app-cred") {
		t.Fatalf("delete of a used connection = %d %s, want 409 naming the credential", rec.Code, rec.Body.String())
	}
	var n int64
	f.db.Model(&models.VCSConnection{}).Where("id = ?", f.appConn.ID).Count(&n)
	if n != 1 {
		t.Fatal("the refused delete removed the connection")
	}
	if rec := authzRequest(t, r, http.MethodDelete, "/vcs-connections/"+f.patConn.ID.String(), f.owner.ID, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete of an unused connection = %d %s", rec.Code, rec.Body.String())
	}
}
