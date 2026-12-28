// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"crypto/md5" //nolint:gosec // The state API requires an MD5 checksum.
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/require"
)

func TestTeamAccessLevels_GrantOnlyActions(t *testing.T) {
	scopes := readTeamAccessLevels(t)
	f := setupTeamAccessRoutes(t)
	store := storagetest.NewMemory()
	// Use the state upload test's router for the two state requests that need object storage.
	// All other requests use the production router with real user tokens and the organization wall.
	stateAPI := scopedTokensFixture{h: &goldenHarness{router: stateStorageRouter(f.db, f.keys, store)}}
	for _, scopeName := range []string{"workspaces", "projects"} {
		t.Run(scopeName, func(t *testing.T) {
			scope := scopes[scopeName]
			check := func(t *testing.T, entry accessLevelEntry, group, field string) {
				t.Helper()
				f.checkAccessLevel(t, scopeName, group, field, entry, &stateAPI, store)
			}
			for _, entry := range scope.Levels {
				t.Run(fmt.Sprint(entry.Value), func(t *testing.T) { check(t, entry, "", "") })
			}
			for group, fields := range scope.Custom {
				for field, entries := range fields {
					for _, entry := range entries {
						t.Run(fmt.Sprintf("%s/%s/%v", group, field, entry.Value), func(t *testing.T) {
							check(t, entry, group, field)
						})
					}
				}
			}
		})
	}
}

func (f *teamAccessRoutes) checkAccessLevel(t *testing.T, scope, group, field string, entry accessLevelEntry, stateAPI *scopedTokensFixture, store *storagetest.Memory) {
	t.Helper()
	name := "level-" + uuid.NewString()[:8]
	project := &models.Project{OrganizationID: f.org.ID, Name: name}
	workspace := &models.Workspace{ID: "ws-" + uuid.NewString()[:16], Name: name, ExecutionMode: "remote"}
	member := &models.User{ZitadelSubject: uuid.NewString(), Email: name + "@test.local"}
	team := &models.Team{OrganizationID: f.org.ID, Name: name}
	seed := func(row any) { seedTFEReadRow(t, f.db, row) }
	seed(project)
	workspace.ProjectID = project.ID
	seed(workspace)
	seed(member)
	seed(team)
	seed(&models.OrganizationMember{UserID: member.ID, OrganizationID: f.org.ID})
	seed(&models.TeamMember{UserID: member.ID, TeamID: team.ID})
	key, token, err := f.keys.CreateUserToken(member.ID, name, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.db.Delete(key).Error) })

	// Seed only the value under test. The create routes require other custom fields,
	// including a runs value, which would add permissions to these isolated cases.
	level := "custom"
	if field == "" {
		level = entry.Value.(string)
	}
	stringValue, _ := entry.Value.(string)
	boolValue, _ := entry.Value.(bool)
	switch scope {
	case "workspaces":
		grant := &models.TeamWorkspaceAccess{TeamID: team.ID, WorkspaceID: workspace.ID, Access: &level}
		switch field {
		case "":
		case "runs":
			grant.Runs = &stringValue
		case "variables":
			grant.Variables = &stringValue
		case "state-versions":
			grant.StateVersions = &stringValue
		case "workspace-locking":
			grant.WorkspaceLocking = &boolValue
		case "run-tasks":
			grant.RunTasks = &boolValue
		default:
			t.Fatalf("no workspace grant fixture for %s/%s", group, field)
		}
		seed(grant)
	case "projects":
		grant := &models.TeamProjectAccess{TeamID: team.ID, ProjectID: project.ID, Access: &level}
		switch group + "/" + field {
		case "/":
		case "workspace-access/runs":
			grant.WorkspaceRuns = &stringValue
		case "workspace-access/variables":
			grant.WorkspaceVariables = &stringValue
		case "workspace-access/state-versions":
			grant.WorkspaceStateVersions = &stringValue
		case "workspace-access/locking":
			grant.WorkspaceLocking = &boolValue
		case "workspace-access/run-tasks":
			grant.WorkspaceRunTasks = &boolValue
		case "project-access/variable-sets":
			grant.ProjectVariableSets = &stringValue
		default:
			t.Fatalf("no project grant fixture for %s/%s", group, field)
		}
		seed(grant)
	}

	configuration := &models.ConfigurationVersion{WorkspaceID: workspace.ID, Status: models.ConfigurationVersionStatusUploaded}
	run := &models.Run{
		WorkspaceID: workspace.ID, Status: models.RunStatusPlanned,
		Operation: models.RunOperationPlanAndApply, PlanCompletedAt: new(time.Now()), PlanExpiresAt: new(time.Now().Add(time.Hour)),
	}
	variable := &models.Variable{WorkspaceID: workspace.ID, Key: "example", Value: "initial"}
	varset := &models.VariableSet{OrganizationID: f.org.ID, ProjectID: &project.ID, Name: name, Scope: "project", CreatedBy: f.owner.ID}
	inventory := &models.AnsibleInventory{OrganizationID: f.org.ID, ProjectID: &project.ID, Name: name}
	task := &models.RunTask{OrganizationID: f.org.ID, Name: name, URL: "http://127.0.0.1:1"}
	version := &models.StateVersion{WorkspaceID: workspace.ID, Version: 1, Serial: new(1), Lineage: "levels", ResourcesProcessed: new(true)}
	targetTeam := &models.Team{OrganizationID: f.org.ID, Name: name + "-target"}
	for _, row := range []any{configuration, run, variable, varset, inventory, task, version, targetTeam} {
		seed(row)
	}
	output := &models.StateVersionOutput{StateVersionID: version.ID, Name: "endpoint", Type: `"string"`, Value: `"example.test"`}
	seed(output)
	const originalState = `{"version":4,"serial":1,"lineage":"levels","outputs":{"endpoint":{"value":"example.test","type":"string"}},"resources":[]}`
	require.NoError(t, store.Put(t.Context(), version.ObjectKey(), []byte(originalState)))

	const newState = `{"version":4,"serial":2,"lineage":"levels","outputs":{},"resources":[]}`
	sum := md5.Sum([]byte(newState)) //nolint:gosec // TFE state checksum.
	stateBody := document("state-versions", map[string]any{
		"serial": 2, "md5": fmt.Sprintf("%x", sum), "state": base64.StdEncoding.EncodeToString([]byte(newState)),
	})
	workspacePath := "/api/v2/workspaces/" + workspace.ID
	projectPath := "/api/v2/projects/" + project.ID.String()
	runPath := "/api/v2/runs/" + run.ID
	variablePath := workspacePath + "/vars/" + variable.ID
	varsetPath := "/api/v2/organizations/" + f.org.Name + "/varsets/" + varset.ID
	statePath := "/api/v2/state-versions/" + version.ID
	inventoryPath := "/api/v2/ansible/inventories/" + inventory.ID.String()
	workspaces := repository.NewWorkspaceRepository(f.db)
	jsonValue := func(key string, value any) map[string]any { return map[string]any{key: value} }
	assertID := func(want string) func(*testing.T, *httptest.ResponseRecorder) {
		return func(t *testing.T, resp *httptest.ResponseRecorder) {
			t.Helper()
			require.Equal(t, want, accessResourceID(t, resp))
		}
	}
	type routeAction struct {
		name, method, path string
		body               any
		status             int
		check              func(*testing.T, *httptest.ResponseRecorder)
	}
	actions := []routeAction{
		{"read workspace", http.MethodGet, workspacePath, nil, 200, assertID(workspace.ID)},
		{"read project", http.MethodGet, projectPath, nil, 200, assertID(project.ID.String())},
		{"read run", http.MethodGet, runPath, nil, 200, assertID(run.ID)},
		{"read variable", http.MethodGet, variablePath, nil, 200, assertID(variable.ID)},
		{"read state outputs", http.MethodGet, statePath + "/outputs", nil, 200, func(t *testing.T, resp *httptest.ResponseRecorder) {
			var doc struct {
				Data []struct {
					ID         string
					Attributes struct{ Name, Value string }
				}
			}
			require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &doc))
			require.Len(t, doc.Data, 1)
			require.Equal(t, output.ID, doc.Data[0].ID)
			require.Equal(t, "endpoint", doc.Data[0].Attributes.Name)
			require.Equal(t, "example.test", doc.Data[0].Attributes.Value)
		}},
		{"download full state", http.MethodGet, statePath + "/download", nil, 200, func(t *testing.T, resp *httptest.ResponseRecorder) {
			require.JSONEq(t, originalState, resp.Body.String())
		}},
		{"read project variable set", http.MethodGet, varsetPath, nil, 200, assertID(varset.ID)},
		{"read Ansible inventory", http.MethodGet, inventoryPath, nil, 200, assertID(inventory.ID.String())},
		{"queue plan", http.MethodPost, "/api/v2/runs", related(document("runs", map[string]any{
			"plan-only": true, "message": "access matrix",
		}), "workspace", "workspaces", workspace.ID), 201, func(t *testing.T, resp *httptest.ResponseRecorder) {
			stored := models.Run{ID: accessResourceID(t, resp)}
			t.Cleanup(func() { require.NoError(t, f.db.Delete(&stored).Error) })
			require.NoError(t, f.db.First(&stored).Error)
			require.Equal(t, workspace.ID, stored.WorkspaceID)
			require.Equal(t, models.RunStatusPending, stored.Status)
			require.Equal(t, models.RunOperationPlanOnly, stored.Operation)
		}},
		{"confirm apply", http.MethodPost, runPath + "/actions/apply", nil, 202, func(t *testing.T, _ *httptest.ResponseRecorder) {
			var stored models.Run
			require.NoError(t, f.db.Take(&stored, "id = ?", run.ID).Error)
			require.Equal(t, models.RunStatusApplying, stored.Status)
		}},
		{
			"change variable", http.MethodPatch, variablePath, document("vars", jsonValue("value", "updated")), 200,
			func(t *testing.T, _ *httptest.ResponseRecorder) {
				var stored models.Variable
				require.NoError(t, f.db.Take(&stored, "id = ?", variable.ID).Error)
				require.Equal(t, "updated", stored.Value)
			},
		},
		{
			"change project variable set", http.MethodPatch, varsetPath, document("varsets", jsonValue("description", "updated")), 200,
			func(t *testing.T, _ *httptest.ResponseRecorder) {
				var stored models.VariableSet
				require.NoError(t, f.db.Take(&stored, "id = ?", varset.ID).Error)
				require.Equal(t, "updated", stored.Description)
			},
		},
		{
			"change Ansible inventory", http.MethodPatch, inventoryPath, document("ansible-inventories", jsonValue("description", "updated")), 200,
			func(t *testing.T, _ *httptest.ResponseRecorder) {
				var stored models.AnsibleInventory
				require.NoError(t, f.db.Take(&stored, "id = ?", inventory.ID).Error)
				require.Equal(t, "updated", stored.Description)
			},
		},
		{
			"change workspace settings", http.MethodPatch, workspacePath, document("workspaces", jsonValue("description", "updated")), 200,
			func(t *testing.T, _ *httptest.ResponseRecorder) {
				stored, err := workspaces.GetByID(workspace.ID)
				require.NoError(t, err)
				require.Equal(t, "updated", stored.Description)
			},
		},
		{
			"attach run task", http.MethodPost, workspacePath + "/tasks", related(
				document("workspace-tasks", jsonValue("enforcement-level", "advisory")), "task", "tasks", task.ID), 201,
			func(t *testing.T, resp *httptest.ResponseRecorder) {
				stored := models.WorkspaceTask{ID: accessResourceID(t, resp)}
				t.Cleanup(func() { require.NoError(t, f.db.Delete(&stored).Error) })
				require.NoError(t, f.db.First(&stored).Error)
				require.Equal(t, task.ID, stored.TaskID)
				require.Equal(t, workspace.ID, stored.WorkspaceID)
			},
		},
		{
			"manage workspace team access", http.MethodPost, "/api/v2/team-workspaces",
			teamAccessTarget{kind: "team-workspaces", relationship: "workspace", targetID: workspace.ID}.createBody(targetTeam.ID), 201,
			func(t *testing.T, resp *httptest.ResponseRecorder) {
				stored := models.TeamWorkspaceAccess{ID: uuid.MustParse(accessResourceID(t, resp))}
				t.Cleanup(func() { require.NoError(t, f.db.Delete(&stored).Error) })
				require.NoError(t, f.db.First(&stored).Error)
				require.Equal(t, targetTeam.ID, stored.TeamID)
				require.Equal(t, workspace.ID, stored.WorkspaceID)
			},
		},
		{
			"manage project team access", http.MethodPost, "/api/v2/team-projects",
			teamAccessTarget{kind: "team-projects", relationship: "project", targetID: project.ID.String()}.createBody(targetTeam.ID), 201,
			func(t *testing.T, resp *httptest.ResponseRecorder) {
				stored := models.TeamProjectAccess{ID: uuid.MustParse(accessResourceID(t, resp))}
				t.Cleanup(func() { require.NoError(t, f.db.Delete(&stored).Error) })
				require.NoError(t, f.db.First(&stored).Error)
				require.Equal(t, targetTeam.ID, stored.TeamID)
				require.Equal(t, project.ID, stored.ProjectID)
			},
		},
		{
			"lock workspace", http.MethodPost, workspacePath + "/actions/lock", nil, 200,
			func(t *testing.T, _ *httptest.ResponseRecorder) {
				stored, err := workspaces.GetByID(workspace.ID)
				require.NoError(t, err)
				require.True(t, stored.Locked)
				t.Cleanup(func() {
					unlocked, err := workspaces.Unlock(workspace.ID, nil)
					require.NoError(t, err)
					require.True(t, unlocked)
				})
			},
		},
		{
			"upload state", http.MethodPost, workspacePath + "/state-versions", stateBody, 201,
			func(t *testing.T, resp *httptest.ResponseRecorder) {
				stored := models.StateVersion{ID: accessResourceID(t, resp)}
				t.Cleanup(func() {
					require.NoError(t, f.db.Where("state_version_id = ?", stored.ID).Delete(&models.StateVersionOutput{}).Error)
					require.NoError(t, f.db.Where("state_version_id = ?", stored.ID).Delete(&models.StateVersionResource{}).Error)
					require.NoError(t, f.db.Delete(&stored).Error)
				})
				require.NoError(t, f.db.First(&stored).Error)
				require.Equal(t, workspace.ID, stored.WorkspaceID)
				require.Equal(t, 2, stored.Version)
				read := stateAPI.do(t, f.token, http.MethodGet, "/api/v2/state-versions/"+stored.ID+"/download", nil)
				require.Equal(t, 200, read.Code, read.Body.String())
				require.JSONEq(t, newState, read.Body.String())
			},
		},
	}

	var actionNames []string
	for _, action := range actions {
		actionNames = append(actionNames, action.name)
	}
	require.ElementsMatch(t, actionNames, slices.Concat(entry.Allows, entry.Refuses), "classify every action exactly once")
	for _, action := range actions {
		t.Run(action.name, func(t *testing.T) {
			api := &f.harness
			switch action.name {
			case "download full state":
				api = stateAPI
			case "upload state":
				api = stateAPI
				// State upload requires the caller's own lock. Prepare it without granting
				// locking permission so the state-versions value is the only permission tested.
				locked, err := workspaces.Lock(workspace.ID, repository.LockHolder{UserID: member.ID}, "state upload fixture", time.Now())
				require.NoError(t, err)
				require.True(t, locked)
			}
			resp := api.do(t, token, action.method, action.path, action.body)
			if slices.Contains(entry.Refuses, action.name) {
				require.Contains(t, []int{http.StatusForbidden, http.StatusNotFound}, resp.Code, resp.Body.String())
				if action.name == "upload state" {
					require.NoError(t, f.db.Model(workspace).Update("locked_by", f.owner.ID).Error)
				}
				resp = api.do(t, f.token, action.method, action.path, action.body)
			}
			require.Equal(t, action.status, resp.Code, resp.Body.String())
			action.check(t, resp)
		})
	}
}

func accessResourceID(t *testing.T, resp *httptest.ResponseRecorder) string {
	t.Helper()
	var doc struct {
		Data struct{ ID string }
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &doc))
	require.NotEmpty(t, doc.Data.ID)
	return doc.Data.ID
}
