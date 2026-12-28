// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
)

type fleetStatement struct {
	query string
	args  []any
}

func captureFleetStatements(t *testing.T, db *gorm.DB) func(func() *httptest.ResponseRecorder) (*httptest.ResponseRecorder, []fleetStatement) {
	t.Helper()
	var current *[]fleetStatement
	record := func(tx *gorm.DB) {
		if current != nil && tx.Statement.SQL.Len() != 0 {
			*current = append(*current, fleetStatement{tx.Statement.SQL.String(), append([]any(nil), tx.Statement.Vars...)})
		}
	}
	const name = "workspace_search_test:record_statements"
	if err := db.Callback().Query().After("gorm:query").Register(name, record); err != nil {
		t.Fatal(err)
	}
	if err := db.Callback().Raw().After("gorm:raw").Register(name, record); err != nil {
		t.Fatal(err)
	}
	if err := db.Callback().Row().After("gorm:row").Register(name, record); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, err := range []error{db.Callback().Query().Remove(name), db.Callback().Raw().Remove(name), db.Callback().Row().Remove(name)} {
			if err != nil {
				t.Errorf("removing statement recorder: %v", err)
			}
		}
	})
	return func(get func() *httptest.ResponseRecorder) (*httptest.ResponseRecorder, []fleetStatement) {
		var statements []fleetStatement
		current = &statements
		defer func() { current = nil }()
		response := get()
		return response, statements
	}
}

func createFleetBatch[T any](t *testing.T, db *gorm.DB, scoped *gorm.DB, rows []T) {
	t.Helper()
	t.Cleanup(func() {
		if err := scoped.Session(&gorm.Session{}).Delete(new(T)).Error; err != nil {
			t.Errorf("removing %T fixture rows: %v", new(T), err)
		}
	})
	if err := db.CreateInBatches(&rows, 250).Error; err != nil {
		t.Fatalf("creating %T fixture rows: %v", new(T), err)
	}
}

func TestWorkspaceSearch_Work(t *testing.T) {
	t.Run("statement counts", func(t *testing.T) {
		f := newWorkspaceListFixture(t)
		conn := &models.VCSConnection{OrganizationID: f.org.ID, Provider: models.VCSProviderGitLab, AccountName: "fleet"}
		pool := &models.AgentPool{OrganizationID: f.org.ID, Name: "fleet", OrganizationScoped: true}
		project := &models.Project{OrganizationID: f.org.ID, Name: "fleet"}
		createWorkspaceSearchRow(t, f.db, conn)
		createWorkspaceSearchRow(t, f.db, pool)
		createWorkspaceSearchRow(t, f.db, project)
		createWorkspaceSearchRow(t, f.db, &models.TagBinding{ProjectID: &project.ID, Key: "env", Value: "prod"})
		scoped := f.db.Where("project_id = ?", project.ID)
		addWorkspaces := func(start, end int) []models.Workspace {
			t.Helper()
			rows := make([]models.Workspace, end-start)
			for i := range rows {
				rows[i] = models.Workspace{
					ProjectID: project.ID, Name: fmt.Sprintf("fleet-%04d", start+i),
					VCSConnectionID: &conn.ID, VCSRepository: "org/fleet",
					AgentPoolID: &pool.ID,
				}
			}
			return rows
		}
		initial := addWorkspaces(0, 150)
		createFleetBatch(t, f.db, scoped, initial)
		keys := apikey.NewService(repository.NewAPIKeyRepository(f.db), repository.NewOrganizationRepository(f.db),
			repository.NewProjectRepository(f.db), repository.NewTeamRepository(f.db))
		makeMember := func(name string) (*models.Team, string) {
			t.Helper()
			user := &models.User{ZitadelSubject: f.org.Name + "-" + name, Email: f.org.Name + "-" + name + "@test.local"}
			team := &models.Team{OrganizationID: f.org.ID, Name: name}
			createWorkspaceSearchRow(t, f.db, user)
			createWorkspaceSearchRow(t, f.db, team)
			createWorkspaceSearchRow(t, f.db, &models.OrganizationMember{OrganizationID: f.org.ID, UserID: user.ID})
			createWorkspaceSearchRow(t, f.db, &models.TeamMember{TeamID: team.ID, UserID: user.ID})
			key, secret, err := keys.CreateUserToken(user.ID, name, nil)
			return team, workspaceSearchToken(t, f.db, key, secret, err)
		}
		projectTeam, projectToken := makeMember("project-reader")
		directTeam, directToken := makeMember("direct-reader")
		read := "read"
		createWorkspaceSearchRow(t, f.db, &models.TeamProjectAccess{TeamID: projectTeam.ID, ProjectID: project.ID, Access: &read})
		var grants []models.TeamWorkspaceAccess
		for _, ws := range initial[:120] {
			grants = append(grants, models.TeamWorkspaceAccess{TeamID: directTeam.ID, WorkspaceID: ws.ID, Access: &read})
		}
		createFleetBatch(t, f.db, f.db.Where("team_id = ?", directTeam.ID), grants)

		capture := captureFleetStatements(t, f.db)
		prefix := "/api/v2/organizations/" + f.org.Name
		counts := make(map[string]int)
		for _, fleetSize := range []int{150, 1500} {
			if fleetSize == 1500 {
				// The first batch's scoped cleanup also removes this batch.
				rows := addWorkspaces(150, fleetSize)
				if err := f.db.CreateInBatches(&rows, 250).Error; err != nil {
					t.Fatal(err)
				}
			}
			for _, caller := range []struct {
				name, token string
				want        int
			}{{"owner", f.token, fleetSize}, {"project", projectToken, fleetSize}, {"direct", directToken, 120}} {
				for _, route := range []string{
					"/workspaces?", "/workspaces?q=fleet&", "/workspaces?q=fleet&status-group-counts=true&search[tags]=env&",
					"/workspace-tag-values?q=prod&",
				} {
					for _, pageSize := range []int{20, 100} {
						label := caller.name + route
						t.Run(fmt.Sprintf("%d-%d-%s", fleetSize, pageSize, label), func(t *testing.T) {
							rec, statements := capture(func() *httptest.ResponseRecorder {
								path := fmt.Sprintf("%s%spage[size]=%d", prefix, route, pageSize)
								return workspaceSearchGet(t, f.router, path, caller.token)
							})
							if strings.HasPrefix(route, "/workspace-tag-values") {
								items, total, _ := readEffectiveTagValues(t, rec)
								if total != 1 || len(items) != 1 || items[0].Attributes.Count != caller.want {
									t.Errorf("tag values = %+v, want the inherited value on %d workspaces", items, caller.want)
								}
							} else {
								doc := readWorkspaceSearch(t, rec)
								if len(doc.Data) != pageSize || doc.Meta.Pagination.Total != caller.want {
									t.Errorf("page size = %d and total = %d, want %d and %d", len(doc.Data), doc.Meta.Pagination.Total, pageSize, caller.want)
								}
							}
							if len(statements) == 0 {
								t.Fatal("no database statements recorded")
							}
							if previous, ok := counts[label]; ok && len(statements) != previous {
								t.Errorf("%d statements, want %d from the same route at 150 workspaces and page size 20", len(statements), previous)
							} else {
								counts[label] = len(statements)
							}
						})
					}
				}
			}
		}
	})
	t.Run("10,000 workspace plans", testWorkspaceSearchPlans)
	t.Run("statement timeout and cancellation", testWorkspaceSearchCancellation)
}

func testWorkspaceSearchPlans(t *testing.T) {
	f := newWorkspaceListFixture(t)
	project := &models.Project{OrganizationID: f.org.ID, Name: "large fleet"}
	createWorkspaceSearchRow(t, f.db, project)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const size = 10000
	workspaces := make([]models.Workspace, size)
	for i := range workspaces {
		workspaces[i] = models.Workspace{ProjectID: project.ID, Name: fmt.Sprintf("fleet-%05d", i), CreatedAt: start.Add(time.Duration(i) * time.Second)}
	}
	createFleetBatch(t, f.db, f.db.Where("project_id = ?", project.ID), workspaces)
	inFleet := f.db.Model(&models.Workspace{}).Select("id").Where("project_id = ?", project.ID)
	children := f.db.Where("workspace_id IN (?)", inFleet)
	runs := make([]models.Run, 0, 6*size)
	tags := make([]models.TagBinding, 0, 2*size)
	states := make([]models.StateVersion, 0, size)
	for i := range workspaces {
		ws := &workspaces[i]
		for step := range 6 {
			runs = append(runs, models.Run{
				WorkspaceID: ws.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply,
				CreatedAt: ws.CreatedAt.Add(time.Duration(step) * time.Minute),
			})
		}
		tags = append(tags, models.TagBinding{WorkspaceID: &ws.ID, Key: "env", Value: "prod"},
			models.TagBinding{WorkspaceID: &ws.ID, Key: "tier", Value: "app"})
		states = append(states, models.StateVersion{WorkspaceID: ws.ID, Version: 1, CreatedAt: ws.CreatedAt.Add(time.Hour)})
	}
	createFleetBatch(t, f.db, children, runs)
	createFleetBatch(t, f.db, children, tags)
	createFleetBatch(t, f.db, children, states)
	// Refresh the planner's statistics after the bulk insert. Autovacuum may
	// still have statistics from the empty tables when the requests run.
	if err := f.db.Exec("ANALYZE projects, workspaces, runs, state_versions, tag_bindings").Error; err != nil {
		t.Fatalf("analyzing the fleet fixture: %v", err)
	}

	capture := captureFleetStatements(t, f.db)
	sqlDB, err := f.db.DB()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path string
		want       []string
		index      bool
	}{
		{"page and facets", "/workspaces?filter[status-group]=on_hold&status-group-counts=true", []string{"AS latest_change_at", "AS grouped_workspaces"}, true},
		{"text search", "/workspaces?q=fleet-09999", []string{"AS latest_change_at"}, false},
		{"last page", "/workspaces?sort=latest-change-at&page[size]=20&page[number]=500", []string{"AS latest_change_at"}, false},
		{"tag values", "/workspace-tag-values", []string{"WITH readable AS"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec, statements := capture(func() *httptest.ResponseRecorder {
				return workspaceSearchGet(t, f.router, "/api/v2/organizations/"+f.org.Name+tc.path, f.token)
			})
			if rec.Code != http.StatusOK {
				t.Fatalf("query returned %d: %s", rec.Code, rec.Body)
			}
			for _, marker := range tc.want {
				var matched bool
				for _, stmt := range statements {
					if !strings.Contains(stmt.query, marker) {
						continue
					}
					matched = true
					var raw []byte
					if err := sqlDB.QueryRowContext(t.Context(), "EXPLAIN (ANALYZE, FORMAT JSON) "+stmt.query, stmt.args...).Scan(&raw); err != nil {
						t.Fatalf("explaining %q: %v", marker, err)
					}
					checkWorkspaceSearchPlan(t, raw, tc.index)
				}
				if !matched {
					t.Errorf("no SQL statement matched %q", marker)
				}
			}
		})
	}
}

type workspacePlanNode struct {
	NodeType string              `json:"Node Type"`
	Relation string              `json:"Relation Name"`
	Index    string              `json:"Index Name"`
	Plans    []workspacePlanNode `json:"Plans"`
}

func checkWorkspaceSearchPlan(t *testing.T, raw []byte, wantLatestIndex bool) {
	t.Helper()
	var plan []struct{ Plan workspacePlanNode }
	if err := json.Unmarshal(raw, &plan); err != nil || len(plan) != 1 {
		t.Fatalf("decoding EXPLAIN: %v, plan %s", err, raw)
	}
	found := false
	var visit func(workspacePlanNode)
	visit = func(node workspacePlanNode) {
		if node.NodeType == "Seq Scan" && (node.Relation == "runs" || node.Relation == "state_versions") {
			t.Errorf("plan scans %s sequentially: %s", node.Relation, raw)
		}
		found = found || node.Index == "idx_runs_workspace_latest"
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(plan[0].Plan)
	if wantLatestIndex && !found {
		t.Errorf("plan misses the latest-run index: %s", raw)
	}
}

func testWorkspaceSearchCancellation(t *testing.T) {
	f := newWorkspaceListFixture(t)
	project := &models.Project{OrganizationID: f.org.ID, Name: "cancellation"}
	createWorkspaceSearchRow(t, f.db, project)
	createWorkspaceSearchRow(t, f.db, &models.Workspace{ProjectID: project.ID, Name: "cancellation"})
	const hook = "workspace_search_test:slow_statement"
	var cancel context.CancelFunc
	var queryError error
	slowTable := "workspaces"
	if err := f.db.Callback().Query().Before("gorm:query").Register(hook, func(tx *gorm.DB) {
		if tx.Statement.Table != slowTable {
			return
		}
		if cancel == nil {
			var timeout string
			if err := tx.Session(&gorm.Session{NewDB: true}).Raw("SELECT current_setting('statement_timeout')").Scan(&timeout).Error; err != nil {
				t.Errorf("reading workspace search statement timeout: %v", err)
			} else if timeout != "10s" {
				t.Errorf("workspace search statement timeout = %q, want 10s", timeout)
			}
			if _, err := tx.Statement.ConnPool.ExecContext(tx.Statement.Context, "SET LOCAL statement_timeout = '20ms'"); err != nil {
				_ = tx.AddError(err)
				return
			}
		} else {
			time.AfterFunc(100*time.Millisecond, cancel)
		}
		tx.Where("(SELECT 1 FROM pg_sleep(5)) = 1")
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Callback().Query().After("gorm:query").Register(hook+":error", func(tx *gorm.DB) {
		if tx.Statement.Table == slowTable {
			queryError = tx.Error
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, name := range []string{hook, hook + ":error"} {
			if err := f.db.Callback().Query().Remove(name); err != nil {
				t.Errorf("removing workspace search callback: %v", err)
			}
		}
	})
	if rec := f.get(t, ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("statement timeout returned %d, want 503: %s", rec.Code, rec.Body)
	}
	t.Run("version catalogue timeout", func(t *testing.T) {
		t.Setenv(settings.EnvTofuDefaultVersion, settings.TofuDefaultLatest)
		slowTable = "tofu_versions"
		rec := f.get(t, "")
		slowTable = "workspaces"
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("version catalogue statement timeout returned %d, want 503: %s", rec.Code, rec.Body)
		}
	})
	queryError = nil
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	cancel = stop
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v2/organizations/"+f.org.Name+"/workspaces", nil)
	req.Header.Set("Authorization", "Bearer "+f.token)
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if ctx.Err() != context.Canceled || queryError == nil {
		t.Errorf("request context = %v, workspace query error = %v, want canceled query", ctx.Err(), queryError)
	}
}
