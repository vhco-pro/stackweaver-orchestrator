// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The outputs of a workspace as the tfe provider's tfe_outputs reads them: go-tfe with real tokens,
// through the router the server mounts.

//go:build integration

package routes_test

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/hashicorp/go-tfe"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// stateToken mints the token of a team whose only access is the given state-versions level on wsInP.
func (f *scopedTokensFixture) stateToken(t *testing.T, level string) string {
	t.Helper()
	custom := "custom"
	team := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "state-" + uuid.NewString()[:8]}
	for _, row := range []any{
		&team,
		&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: team.ID, WorkspaceID: f.wsInP.ID, Access: &custom, StateVersions: &level},
	} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	_, token, err := f.keys.CreateTeamToken(f.owner.ID, team.ID, f.org.ID, nil)
	if err != nil {
		t.Fatalf("mint a team token: %v", err)
	}
	return token
}

func TestWorkspaceOutputsThroughTheWall(t *testing.T) {
	f := setupScopedTokens(t)
	srv := httptest.NewServer(f.h.router)
	t.Cleanup(srv.Close)
	clientFor := func(token string) *tfe.Client {
		t.Helper()
		client, err := tfe.NewClient(&tfe.Config{Address: srv.URL, Token: token, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	readWorkspace := func(token string) (*tfe.Workspace, error) {
		return clientFor(token).Workspaces.ReadWithOptions(t.Context(), f.org.Name, f.wsInP.Name,
			&tfe.WorkspaceReadOptions{Include: []tfe.WSIncludeOpt{tfe.WSOutputs}})
	}
	workspacePath := "/api/v2/organizations/" + f.org.Name + "/workspaces/" + f.wsInP.Name

	reader, outputsOnly, noState := f.teamToken(t, "read"), f.stateToken(t, "read-outputs"), f.stateToken(t, "none")
	current := &models.Run{WorkspaceID: f.wsInP.ID, Status: models.RunStatusPlanned, Operation: models.RunOperationPlanAndApply}
	if err := f.h.db.Create(current).Error; err != nil {
		t.Fatal(err)
	}
	if ws, err := readWorkspace(reader); err != nil || len(ws.Outputs) != 0 {
		t.Fatalf("a workspace without state: %+v, %v; want no outputs and no error", ws, err)
	}

	version := &models.StateVersion{WorkspaceID: f.wsInP.ID, Version: 1}
	if err := f.h.db.Create(version).Error; err != nil {
		t.Fatal(err)
	}
	if err := repository.NewStateVersionOutputRepository(f.h.db).ReplaceForStateVersion(version.ID, []models.StateVersionOutput{
		{Name: "zones", Type: `["list","string"]`, Value: `["a","b"]`},
		{Name: "accounts", Type: `["object",{"key-canary":"string"}]`, Value: `{"key-canary":"value-canary"}`, Sensitive: true},
		{Name: "sealed", Type: `"string"`, Value: "ciphertext-canary", Sensitive: true, ValueEncrypted: true},
	}); err != nil {
		t.Fatal(err)
	}

	ids := map[string]string{}
	for name, token := range map[string]string{"read": reader, "outputs-only": outputsOnly} {
		ws, err := readWorkspace(token)
		if err != nil {
			t.Fatalf("%s: reading the workspace with its outputs: %v", name, err)
		}
		if ws.ID != f.wsInP.ID || ws.Name != f.wsInP.Name || ws.Organization == nil || ws.Organization.Name != f.org.Name {
			t.Errorf("%s: workspace = %+v, want its ID, name and organization", name, ws)
		}
		byName := map[string]*tfe.WorkspaceOutputs{}
		for _, output := range ws.Outputs {
			byName[output.Name] = output
			ids[output.Name] = output.ID
		}
		if len(byName) != 3 {
			t.Fatalf("%s: %d outputs, want 3", name, len(byName))
		}
		if zones := byName["zones"]; zones.Type != "array" || !reflect.DeepEqual(zones.Value, []any{"a", "b"}) {
			t.Errorf("%s: zones = %+v, want its two values and type array", name, zones)
		}
		if accounts := byName["accounts"]; !accounts.Sensitive || accounts.Value != nil {
			t.Errorf("%s: accounts = %+v, want it sensitive and without its value", name, accounts)
		}
		if output, err := clientFor(token).StateVersionOutputs.Read(t.Context(), ids["zones"]); err != nil || output.Name != "zones" {
			t.Errorf("%s: reading zones by ID = %+v, %v", name, output, err)
		}
	}

	// Outputs-only access shows the workspace's identity and its outputs, not its settings.
	if rec := f.do(t, outputsOnly, http.MethodGet, workspacePath, nil); rec.Code != http.StatusForbidden {
		t.Errorf("outputs-only access read the workspace itself: %d", rec.Code)
	}
	body := f.do(t, outputsOnly, http.MethodGet, workspacePath+"?include=outputs", nil).Body.String()
	for _, setting := range []string{"current-run", "execution-mode", "working-directory", "projects"} {
		if strings.Contains(body, `"`+setting+`"`) {
			t.Errorf("outputs-only access read the workspace's %s: %s", setting, body)
		}
	}

	// A sensitive output's keys and value take full-state access, wherever its outputs are listed.
	for _, path := range []string{
		workspacePath + "?include=outputs",
		"/api/v2/workspaces/" + f.wsInP.ID + "/current-state-version-outputs",
		"/api/v2/state-versions/" + version.ID + "/outputs",
		"/api/v2/state-version-outputs/" + ids["accounts"],
	} {
		if rec := f.do(t, outputsOnly, http.MethodGet, path, nil); strings.Contains(rec.Body.String(), "canary") {
			t.Errorf("GET %s with outputs-only access leaked a sensitive output: %s", path, rec.Body.String())
		}
	}
	accountsPath := "/api/v2/state-version-outputs/" + ids["accounts"]
	if rec := f.do(t, outputsOnly, http.MethodGet, accountsPath, nil); rec.Code != http.StatusForbidden {
		t.Errorf("GET a sensitive output with outputs-only access: %d, want 403", rec.Code)
	}
	accounts, err := clientFor(reader).StateVersionOutputs.Read(t.Context(), ids["accounts"])
	if err != nil || !reflect.DeepEqual(accounts.Value, map[string]any{"key-canary": "value-canary"}) {
		t.Errorf("a reader of the full state got %+v, %v; want the sensitive value", accounts, err)
	}
	// The CLI decodes a sensitive value with the type from the list, so a full-state reader gets it.
	list, err := clientFor(reader).StateVersionOutputs.ReadCurrent(t.Context(), f.wsInP.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, output := range list.Items {
		if output.Name == "accounts" && !reflect.DeepEqual(output.DetailedType, []any{"object", map[string]any{"key-canary": "string"}}) {
			t.Errorf("a reader of the full state got detailed-type %v", output.DetailedType)
		}
	}

	// A value that cannot be decrypted is an error, never a null that reads as the output's value.
	if rec := f.do(t, reader, http.MethodGet, "/api/v2/state-version-outputs/"+ids["sealed"], nil); rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), "ENCRYPTION_KEY") || strings.Contains(rec.Body.String(), "canary") {
		t.Errorf("an output that cannot be decrypted: %d %s, want 409 with key guidance and without the ciphertext", rec.Code, rec.Body.String())
	}

	// Without access to the outputs the read is refused, not answered as a workspace with none.
	otherOrg := models.Organization{ID: uuid.New(), Name: "outputs-other-" + uuid.NewString()[:8]}
	otherTeam := models.Team{ID: uuid.New(), OrganizationID: otherOrg.ID, Name: "owners"}
	for _, row := range []any{&otherOrg, &otherTeam} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	_, otherToken, err := f.keys.CreateTeamToken(f.owner.ID, otherTeam.ID, otherOrg.ID, nil)
	if err != nil {
		t.Fatalf("mint the other organization's team token: %v", err)
	}
	// The refusal is the outputs permission's: the wall lets this team's token reach the workspace.
	for _, path := range []string{workspacePath + "?include=outputs", "/api/v2/state-version-outputs/" + ids["zones"]} {
		if rec := f.do(t, noState, http.MethodGet, path, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "permissions to view") {
			t.Errorf("GET %s without state access: %d %s, want 403 for the outputs", path, rec.Code, rec.Body.String())
		}
	}
	for name, token := range map[string]string{"another organization": otherToken} {
		for _, path := range []string{workspacePath + "?include=outputs", "/api/v2/state-version-outputs/" + ids["zones"]} {
			if rec := f.do(t, token, http.MethodGet, path, nil); rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
				t.Errorf("GET %s with %s: %d, want 403 or 404", path, name, rec.Code)
			}
		}
	}
	if rec := f.do(t, reader, http.MethodGet, "/api/v2/state-version-outputs/wsout-missing", nil); rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Errorf("GET a missing output: %d, want 403 or 404", rec.Code)
	}
}

// A state version can name a run of another workspace: whoever writes it chooses the run. The run's
// outputs are then not that state's, whose own workspace the caller may not read in full.
func TestRunOutputsStayInTheRunsWorkspace(t *testing.T) {
	f := setupScopedTokens(t)
	token := f.stateToken(t, "read-outputs") // on wsInP
	var access models.TeamWorkspaceAccess    // stateToken's team
	if err := f.h.db.Order("created_at DESC").Take(&access, "workspace_id = ? AND access = 'custom'", f.wsInP.ID).Error; err != nil {
		t.Fatal(err)
	}
	read := "read"
	run := &models.Run{WorkspaceID: f.wsInQ.ID, Status: models.RunStatusApplied, Operation: models.RunOperationPlanAndApply}
	for _, row := range []any{&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: access.TeamID, WorkspaceID: f.wsInQ.ID, Access: &read}, run} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	seed := func(workspaceID, key string) {
		t.Helper()
		version := &models.StateVersion{WorkspaceID: workspaceID, Version: 1, RunID: &run.ID}
		if err := f.h.db.Create(version).Error; err != nil {
			t.Fatal(err)
		}
		if err := repository.NewStateVersionOutputRepository(f.h.db).ReplaceForStateVersion(version.ID, []models.StateVersionOutput{
			{Name: "accounts", Type: `["object",{"` + key + `":"string"}]`, Value: `{}`, Sensitive: true},
		}); err != nil {
			t.Fatal(err)
		}
	}
	path := "/api/v2/runs/" + run.ID + "/outputs"
	seed(f.wsInP.ID, "key-canary")
	if rec := f.do(t, token, http.MethodGet, path, nil); rec.Code != http.StatusNotFound {
		t.Errorf("a run without a state version of its own workspace: %d %s, want 404", rec.Code, rec.Body.String())
	}
	seed(f.wsInQ.ID, "own-key")
	if rec := f.do(t, token, http.MethodGet, path, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "own-key") || strings.Contains(rec.Body.String(), "canary") {
		t.Errorf("the run's own state version: %d %s", rec.Code, rec.Body.String())
	}
}
