// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	tfe "github.com/hashicorp/go-tfe"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func seedTFEReadRow(t *testing.T, db *gorm.DB, row any) {
	t.Helper()
	require.NoError(t, db.Create(row).Error)
	t.Cleanup(func() { require.NoError(t, db.Delete(row).Error) })
}

func tfeReadClient(t *testing.T, router http.Handler, userID uuid.UUID) *tfe.Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Test-User", userID.String())
		router.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	client, err := tfe.NewClient(&tfe.Config{Address: server.URL, Token: "test", HTTPClient: server.Client()})
	require.NoError(t, err)
	return client
}

func TestProjectListFilters(t *testing.T) {
	require.NotEmpty(t, os.Getenv("TEST_DATABASE_URL"))
	db, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, testschema.Ensure(db))

	org := &models.Organization{Name: "project-filters-" + uuid.NewString()[:8]}
	seedTFEReadRow(t, db, org)
	member := &models.User{ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@test.local"}
	seedTFEReadRow(t, db, member)
	seedTFEReadRow(t, db, &models.OrganizationMember{OrganizationID: org.ID, UserID: member.ID})
	team := &models.Team{OrganizationID: org.ID, Name: "readers"}
	seedTFEReadRow(t, db, team)
	seedTFEReadRow(t, db, &models.TeamMember{TeamID: team.ID, UserID: member.ID})

	names := map[int]string{0: "search%token", 1: "search_token", 2: `search\token`, 3: "searchXtoken", 4: "searchtoken", 42: "Payments, EU", 43: "search-hidden", 44: "target-last"}
	var ids [45]string
	read := "read"
	for i := range ids {
		name, ok := names[i]
		if !ok {
			name = fmt.Sprintf("project-%02d", i)
		}
		project := &models.Project{
			OrganizationID: org.ID, Name: name, CreatedAt: time.Unix(int64(i)+1, 0).UTC(),
		}
		seedTFEReadRow(t, db, project)
		ids[i] = project.ID.String()
		if i != 43 {
			seedTFEReadRow(t, db, &models.TeamProjectAccess{TeamID: team.ID, ProjectID: project.ID, Access: &read})
		}
	}

	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	teamRepo := repository.NewTeamRepository(db)
	h := NewProjectHandlerV2(projectRepo, orgRepo, teamRepo, nil, nil, auth.NewService(repository.NewUserRepository(db)), nil,
		rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo))
	router := gin.New()
	router.GET("/api/v2/organizations/:name/projects", func(c *gin.Context) {
		c.Set("user_id", member.ID)
		h.List(c)
	})
	client := tfeReadClient(t, router, member.ID)

	unfiltered, err := client.Projects.List(t.Context(), org.Name, nil)
	require.NoError(t, err)
	require.Len(t, unfiltered.Items, 20)
	require.Equal(t, 44, unfiltered.TotalCount)

	for _, tc := range []struct {
		name, filter, query                  string
		page, size, total, pages, prev, next int
		ids                                  []string
	}{
		{name: "third page by name", filter: "target-last", total: 1, pages: 1, ids: []string{ids[44]}},
		{name: "case insensitive exact", filter: "TARGET-LAST", total: 1, pages: 1, ids: []string{ids[44]}},
		{name: "multiple names", filter: "SEARCH%TOKEN,target-last", total: 2, pages: 1, ids: []string{ids[0], ids[44]}},
		{name: "literal name with comma", filter: "payments, EU", total: 1, pages: 1, ids: []string{ids[42]}},
		{name: "hidden name", filter: "search-hidden", pages: 1},
		{name: "substring", query: "SEARCH", total: 5, pages: 1, ids: ids[:5]},
		{name: "percent", query: "%", total: 1, pages: 1, ids: []string{ids[0]}},
		{name: "underscore", query: "_", total: 1, pages: 1, ids: []string{ids[1]}},
		{name: "backslash", query: `\`, total: 1, pages: 1, ids: []string{ids[2]}},
		{name: "first page", query: "search", page: 1, size: 3, total: 5, pages: 2, next: 2, ids: ids[:3]},
		{name: "second page", query: "search", page: 2, size: 3, total: 5, pages: 2, prev: 1, ids: ids[3:5]},
		{name: "exact filter takes precedence", filter: "target-last", query: "search", total: 1, pages: 1, ids: []string{ids[44]}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := client.Projects.List(t.Context(), org.Name, &tfe.ProjectListOptions{
				Name: tc.filter, Query: tc.query,
				ListOptions: tfe.ListOptions{PageNumber: tc.page, PageSize: tc.size},
			})
			require.NoError(t, err)
			var gotIDs []string
			for _, project := range got.Items {
				gotIDs = append(gotIDs, project.ID)
			}
			require.Equal(t, tc.ids, gotIDs)
			require.Equal(t, &tfe.Pagination{
				CurrentPage: max(tc.page, 1), TotalCount: tc.total, TotalPages: tc.pages, PreviousPage: tc.prev, NextPage: tc.next,
			}, got.Pagination)
		})
	}

	t.Run("empty name filter falls back to substring", func(t *testing.T) {
		// go-tfe omits empty name filters, so send the explicit empty value over HTTP.
		query := url.Values{"filter[names]": {""}, "q": {"target-last"}}
		request := httptest.NewRequest(http.MethodGet, "/api/v2/organizations/"+org.Name+"/projects?"+query.Encode(), nil)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		require.Equal(t, http.StatusOK, response.Code)
		var result struct {
			Data []struct{ ID string }
			Meta struct{ Pagination tfe.Pagination }
		}
		require.NoError(t, json.Unmarshal(response.Body.Bytes(), &result))
		require.Equal(t, 1, result.Meta.Pagination.TotalCount)
		require.Len(t, result.Data, 1)
		require.Equal(t, ids[44], result.Data[0].ID)
	})
}
