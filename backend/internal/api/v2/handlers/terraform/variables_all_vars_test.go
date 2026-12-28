// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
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
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	varsvc "github.com/michielvha/stackweaver/core/services/variable"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestAllWorkspaceVariables(t *testing.T) {
	require.NotEmpty(t, os.Getenv("TEST_DATABASE_URL"))
	db, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, testschema.Ensure(db))
	seed := func(row any) {
		t.Helper()
		require.NoError(t, db.Create(row).Error)
		t.Cleanup(func() { require.NoError(t, db.Delete(row).Error) })
	}
	org := &models.Organization{Name: "all-vars-" + uuid.NewString()[:8]}
	seed(org)
	owner := &models.User{ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@test.local"}
	seed(owner)
	seed(&models.OrganizationMember{OrganizationID: org.ID, UserID: owner.ID})
	team := &models.Team{OrganizationID: org.ID, Name: "owners"}
	seed(team)
	seed(&models.TeamMember{TeamID: team.ID, UserID: owner.ID})
	project := &models.Project{OrganizationID: org.ID, Name: "inputs"}
	seed(project)
	workspace := &models.Workspace{ID: "ws-" + uuid.NewString()[:16], ProjectID: project.ID, Name: "inputs"}
	seed(workspace)

	varRepo := repository.NewVariableRepository(db)
	setRepo := repository.NewVariableSetRepository(db)
	workspaceRepo := repository.NewWorkspaceRepository(db)
	svc := varsvc.NewServiceWithVariableSetsAndWorkspace(varRepo, setRepo, workspaceRepo, []byte("0123456789abcdef0123456789abcdef"))
	base := &models.VariableSet{OrganizationID: org.ID, Name: "ordinary-set", Global: true, Scope: "organization", CreatedBy: owner.ID}
	priority := &models.VariableSet{OrganizationID: org.ID, Name: "winning-set", Priority: true, Global: true, Scope: "organization", CreatedBy: owner.ID}
	seed(base)
	seed(priority)
	secret := "sensitive-winner"
	ciphertext, err := svc.Encrypt(secret)
	require.NoError(t, err)

	seed(&models.VariableSetVariable{VariableSetID: base.ID, Key: "overlap", Value: "ordinary"})
	seed(&models.VariableSetVariable{VariableSetID: base.ID, Key: "inherited", Value: "from-set"})
	seed(&models.VariableSetVariable{VariableSetID: base.ID, Key: "ENV", Value: "from-env", Category: "env"})
	seed(&models.VariableSetVariable{VariableSetID: priority.ID, Key: "overlap", Value: "[42]", HCL: true})
	seed(&models.VariableSetVariable{VariableSetID: priority.ID, Key: "token", Value: ciphertext, Sensitive: true, Encrypted: true})
	seed(&models.Variable{WorkspaceID: workspace.ID, Key: "overlap", Value: "workspace"})
	seed(&models.Variable{WorkspaceID: workspace.ID, Key: "token", Value: "lower-value"})
	seed(&models.Variable{WorkspaceID: workspace.ID, Key: "local_secret", Value: "legacy-secret", Sensitive: true})

	orgRepo := repository.NewOrganizationRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), repository.NewProjectRepository(db))
	h := NewVariableHandlerV2(varRepo, workspaceRepo, authService, rbacService, svc)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", owner.ID) })
	router.GET("/api/v2/workspaces/:id/all-vars", h.ListAllByWorkspace)

	path := "/api/v2/workspaces/" + workspace.ID + "/all-vars"
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path+"?page[size]=1", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	for _, hidden := range []string{base.ID, base.Name, priority.ID, priority.Name, secret, ciphertext, "legacy-secret"} {
		require.NotContains(t, rec.Body.String(), hidden)
	}

	var raw struct {
		Data []struct {
			Type       string
			Attributes struct {
				Key, Category  string
				Value          json.RawMessage
				HCL, Sensitive bool
			}
			Relationships struct {
				Configurable struct {
					Data struct{ ID, Type string }
				}
			}
		}
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
	require.Len(t, raw.Data, 8)
	for _, item := range raw.Data {
		require.Equal(t, "vars", item.Type)
		require.Equal(t, workspace.ID, item.Relationships.Configurable.Data.ID)
		require.Equal(t, "workspaces", item.Relationships.Configurable.Data.Type)
		if item.Attributes.Sensitive {
			require.JSONEq(t, "null", string(item.Attributes.Value))
		}
	}

	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	client, err := tfe.NewClient(&tfe.Config{Address: server.URL, Token: "test", HTTPClient: server.Client()})
	require.NoError(t, err)
	got, err := client.Variables.ListAll(t.Context(), workspace.ID, nil)
	require.NoError(t, err)
	require.Len(t, got.Items, 8)
	winners := map[string]*tfe.Variable{}
	var overlap, token []string
	for _, v := range got.Items {
		require.NotNil(t, v.Workspace)
		require.Equal(t, workspace.ID, v.Workspace.ID)
		winners[v.Key] = v
		switch v.Key {
		case "overlap":
			overlap = append(overlap, v.Value)
		case "token":
			token = append(token, v.Value)
		}
	}
	require.Equal(t, []string{"ordinary", "workspace", "[42]"}, overlap)
	require.Equal(t, []string{"lower-value", ""}, token)
	require.True(t, winners["token"].Sensitive)
	require.True(t, winners["local_secret"].Sensitive)
	require.Equal(t, "from-set", winners["inherited"].Value)
	require.Equal(t, tfe.CategoryEnv, winners["ENV"].Category)
	require.Equal(t, "from-env", winners["ENV"].Value)
	require.True(t, winners["overlap"].HCL)
	run, err := svc.GetVariablesWithMetaForRun(t.Context(), workspace.ID)
	require.NoError(t, err)
	require.Equal(t, run["overlap"], varsvc.RunVariable{Value: winners["overlap"].Value, HCL: winners["overlap"].HCL})
	t.Run("reads inheritance for the project it authorized", func(t *testing.T) {
		destination := &models.Project{OrganizationID: org.ID, Name: "destination"}
		seed(destination)
		t.Cleanup(func() {
			require.NoError(t, workspaceRepo.MoveProject(workspace.ID, destination.ID, project.ID))
		})
		set := &models.VariableSet{OrganizationID: org.ID, Name: "destination-only", ProjectID: &destination.ID, CreatedBy: owner.ID}
		seed(set)
		seed(&models.VariableSetProject{VariableSetID: set.ID, ProjectID: destination.ID})
		seed(&models.VariableSetVariable{VariableSetID: set.ID, Key: "destination-input", Value: "destination-value"})

		readDB, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), &gorm.Config{})
		require.NoError(t, err)
		var once sync.Once
		moved := false
		require.NoError(t, readDB.Callback().Query().Before("gorm:query").Register("move_before_resolving_inputs", func(tx *gorm.DB) {
			if tx.Statement.Table == "workspaces" || tx.Statement.Table == "variable_sets" {
				once.Do(func() {
					err := workspaceRepo.MoveProject(workspace.ID, project.ID, destination.ID)
					if err != nil {
						t.Error(err)
						return
					}
					moved = true
				})
			}
		}))
		svc := varsvc.NewServiceWithVariableSetsAndWorkspace(varRepo, repository.NewVariableSetRepository(readDB), workspaceRepo, nil)
		handler := NewVariableHandlerV2(varRepo, workspaceRepo, authService, rbacService, svc)
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodGet, path, nil)
		c.Params = gin.Params{{Key: "id", Value: workspace.ID}}
		c.Set("user_id", owner.ID)
		handler.ListAllByWorkspace(c)
		require.True(t, moved)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.NotContains(t, rec.Body.String(), "destination-value")
	})
}
