// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	tfe "github.com/hashicorp/go-tfe"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestScopedVariableSetLists(t *testing.T) {
	f := setupVarsetAuthz(t)
	orgID := f.projA.OrganizationID
	otherProject := &models.Project{OrganizationID: orgID, Name: "other"}
	seedTFEReadRow(t, f.db, otherProject)
	workspace := &models.Workspace{ID: "ws-" + uuid.NewString()[:16], ProjectID: f.projA.ID, Name: "target"}
	sibling := &models.Workspace{ID: "ws-" + uuid.NewString()[:16], ProjectID: f.projA.ID, Name: "sibling"}
	unreadable := &models.Workspace{ID: "ws-" + uuid.NewString()[:16], ProjectID: otherProject.ID, Name: "unreadable"}
	for _, ws := range []*models.Workspace{workspace, sibling, unreadable} {
		seedTFEReadRow(t, f.db, ws)
	}

	member := &models.User{ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@test.local"}
	seedTFEReadRow(t, f.db, member)
	seedTFEReadRow(t, f.db, &models.OrganizationMember{OrganizationID: orgID, UserID: member.ID})
	team := &models.Team{OrganizationID: orgID, Name: "partial"}
	seedTFEReadRow(t, f.db, team)
	seedTFEReadRow(t, f.db, &models.TeamMember{TeamID: team.ID, UserID: member.ID})
	read := "read"
	seedTFEReadRow(t, f.db, &models.TeamWorkspaceAccess{TeamID: team.ID, WorkspaceID: workspace.ID, Access: &read})

	repo := repository.NewVariableSetRepository(f.db)
	newSet := func(name string, owner *uuid.UUID, global bool, projects []uuid.UUID, workspaces []string) string {
		t.Helper()
		set := &models.VariableSet{
			ID: "varset-" + uuid.NewString()[:16], OrganizationID: orgID, ProjectID: owner,
			Name: name, Scope: "workspace", Global: global, CreatedBy: f.owner.ID,
		}
		require.NoError(t, repo.CreateWithRelations(set, nil, workspaces, projects))
		t.Cleanup(func() { require.NoError(t, repo.Delete(set.ID)) })
		return set.ID
	}
	global := newSet("a-global", nil, true, nil, nil)
	project := newSet("b-project", nil, false, []uuid.UUID{f.projA.ID, otherProject.ID}, []string{workspace.ID, unreadable.ID})
	private := newSet("c-private", &f.projA.ID, false, []uuid.UUID{f.projA.ID}, nil)
	direct := newSet("d-target", nil, false, nil, []string{workspace.ID})
	newSet("e-sibling", nil, false, nil, []string{sibling.ID})
	// setupVarsetAuthz also seeds an unattached project-owned set.

	ownerClient := tfeReadClient(t, f.router, f.owner.ID)
	key := &models.APIKey{
		Kind: models.APIKeyKindOrg, OrganizationID: &orgID, UserID: &f.projAdmin.ID,
		Scopes: models.StringArray{"project:" + f.projA.ID.String() + ":read"},
	}
	subject, scoped, err := rbac.SubjectForAPIKey(key, nil)
	require.NoError(t, err)
	require.True(t, scoped)
	memberClient := tfeReadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.router.ServeHTTP(w, r.WithContext(rbac.WithSubject(r.Context(), subject)))
	}), f.projAdmin.ID)
	workspaceReader := tfeReadClient(t, f.router, member.ID)
	projectAdmin := tfeReadClient(t, f.router, f.projAdmin.ID)
	for _, scope := range []struct {
		name, parent           string
		list                   func(tfe.VariableSets, context.Context, string, *tfe.VariableSetListOptions) (*tfe.VariableSetList, error)
		ownerSecond, memberIDs []string
	}{
		{"project", f.projA.ID.String(), tfe.VariableSets.ListForProject, []string{private}, []string{private}},
		{"workspace", workspace.ID, tfe.VariableSets.ListForWorkspace, []string{private, direct}, []string{private}},
	} {
		t.Run(scope.name, func(t *testing.T) {
			check := func(client *tfe.Client, query string, page, size, total int, ids []string) *tfe.VariableSetList {
				t.Helper()
				got, err := scope.list(client.VariableSets, t.Context(), scope.parent, &tfe.VariableSetListOptions{
					Query: query, ListOptions: tfe.ListOptions{PageNumber: page, PageSize: size},
				})
				require.NoError(t, err)
				var gotIDs []string
				for _, set := range got.Items {
					gotIDs = append(gotIDs, set.ID)
				}
				require.Equal(t, ids, gotIDs)
				require.Equal(t, total, got.TotalCount)
				require.Equal(t, page, got.CurrentPage)
				require.Equal(t, max(1, (total+size-1)/size), got.TotalPages)
				return got
			}
			first := check(ownerClient, "", 1, 2, 2+len(scope.ownerSecond), []string{global, project})
			require.Equal(t, 2, first.NextPage)
			second := check(ownerClient, "", first.NextPage, 2, 2+len(scope.ownerSecond), scope.ownerSecond)
			require.Zero(t, second.NextPage)
			require.Equal(t, 1, second.PreviousPage)
			check(ownerClient, "PRIVATE", 1, 20, 1, []string{private})
			check(memberClient, "", 1, 20, len(scope.memberIDs), scope.memberIDs)
			check(memberClient, "GLOBAL", 1, 20, 0, nil)
			projectPage := check(projectAdmin, "b-project", 1, 20, 1, []string{project})
			require.Len(t, projectPage.Items[0].Projects, 1)
			require.Equal(t, f.projA.ID.String(), projectPage.Items[0].Projects[0].ID)
			if scope.name == "workspace" {
				page := check(workspaceReader, "", 1, 20, 3, []string{global, project, direct})
				require.Empty(t, page.Items[1].Projects)
				require.Len(t, page.Items[1].Workspaces, 1)
				require.Equal(t, workspace.ID, page.Items[1].Workspaces[0].ID)
			}
		})
	}
	t.Run("workspace list keeps the authorized project during a move", func(t *testing.T) {
		newSet("destination-only", &otherProject.ID, false, []uuid.UUID{otherProject.ID}, nil)
		workspaceRepo := repository.NewWorkspaceRepository(f.db)
		t.Cleanup(func() {
			require.NoError(t, workspaceRepo.MoveProject(workspace.ID, otherProject.ID, f.projA.ID))
		})
		readDB, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), &gorm.Config{})
		require.NoError(t, err)
		var once sync.Once
		moved := false
		require.NoError(t, readDB.Callback().Query().Before("gorm:query").Register("move_before_listing_sets", func(tx *gorm.DB) {
			if tx.Statement.Table == "workspaces" || tx.Statement.Table == "variable_sets" {
				once.Do(func() {
					err := workspaceRepo.MoveProject(workspace.ID, f.projA.ID, otherProject.ID)
					if err != nil {
						t.Error(err)
						return
					}
					moved = true
				})
			}
		}))
		h := &VariableSetHandlerV2{
			variableSetRepo: repository.NewVariableSetRepository(readDB),
			workspaceRepo:   workspaceRepo,
			projectRepo:     repository.NewProjectRepository(f.db),
			authService:     auth.NewService(repository.NewUserRepository(f.db)),
			rbacService:     rbac.NewServiceWithTeams(repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
		}
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/v2/workspaces/"+workspace.ID+"/varsets", nil)
		c.Params = gin.Params{{Key: "id", Value: workspace.ID}}
		c.Set("user_id", f.owner.ID)
		h.ListWorkspaceVariableSets(c)
		require.True(t, moved)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Contains(t, rec.Body.String(), "c-private")
		require.NotContains(t, rec.Body.String(), "destination-only")
	})
}
