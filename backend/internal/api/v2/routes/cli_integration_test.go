// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/apiclient/catalogue"
	"github.com/michielvha/stackweaver/backend/internal/cli"
	"github.com/michielvha/stackweaver/core/models"
)

// The stackweaver CLI's proofs against the real router (#951): the CLI runs in process against the
// golden harness's router, through the org wall and the real handlers, on its throwaway database.
// Command words come from the catalogue the router serves, looked up by operation key, so the test
// names no word the generator decides.

type cliRun struct {
	code           int
	stdout, stderr string
}

type cliTarget struct {
	t     *testing.T
	url   string
	org   string
	cat   catalogue.Catalogue
	sleep func(context.Context, time.Duration) error
}

func newCLITarget(t *testing.T, url, org string) *cliTarget {
	t.Helper()
	c := catalogueClient(t, url, "tfe-unused")
	return &cliTarget{t: t, url: url, org: org, cat: c.Catalogue()}
}

// words are the command words of an operation, from the served catalogue.
func (c *cliTarget) words(key string) []string {
	c.t.Helper()
	op, ok := c.cat.Operation(key)
	if !ok || op.CLI == nil {
		c.t.Fatalf("the catalogue has no command for %s", key)
	}
	return op.CLI.Command
}

// flag is the flag name of an operation's input or body field (by JSON pointer).
func (c *cliTarget) flag(key, inputOrPointer string) string {
	c.t.Helper()
	op, ok := c.cat.Operation(key)
	if !ok || op.CLI == nil {
		c.t.Fatalf("the catalogue has no command for %s", key)
	}
	if f, ok := op.CLI.Flags[inputOrPointer]; ok {
		return "--" + f
	}
	if op.Request != nil {
		for _, f := range op.Request.Fields {
			if f.Pointer == inputOrPointer {
				return "--" + f.Flag
			}
		}
	}
	c.t.Fatalf("%s has no flag for %s", key, inputOrPointer)
	return ""
}

func (c *cliTarget) run(token string, args ...string) cliRun {
	c.t.Helper()
	return c.runCtx(context.Background(), token, args...)
}

func (c *cliTarget) runCtx(ctx context.Context, token string, args ...string) cliRun {
	c.t.Helper()
	dir := c.t.TempDir()
	vars := map[string]string{"STACKWEAVER_ADDRESS": c.url, "STACKWEAVER_TOKEN": token, "STACKWEAVER_ORG": c.org}
	var out, errOut bytes.Buffer
	env := cli.Env{
		Version: "integration", Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut,
		Getenv: func(k string) string { return vars[k] }, IsTerminal: func(any) bool { return false },
		ProfilePath: filepath.Join(dir, "config.yaml"), CacheDir: filepath.Join(dir, "cache"),
		Sleep: c.sleep,
	}
	code := cli.Main(ctx, env, append([]string{"stackweaver"}, args...))
	return cliRun{code, out.String(), errOut.String()}
}

func (c *cliTarget) cmd(key string, rest ...string) []string {
	return append(append([]string(nil), c.words(key)...), rest...)
}

func dataIDs(t *testing.T, out string) []string {
	t.Helper()
	var doc struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, out)
	}
	var many []struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(doc.Data, &many) != nil {
		var one struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(doc.Data, &one)
		return []string{one.ID}
	}
	ids := make([]string, 0, len(many))
	for _, d := range many {
		ids = append(ids, d.ID)
	}
	sort.Strings(ids)
	return ids
}

func count(t *testing.T, f *scopedTokensFixture, query string, args ...any) int64 {
	t.Helper()
	var n int64
	if err := f.h.db.Raw(query, args...).Scan(&n).Error; err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

const (
	keyWSList      = "get-api-v2-organizations-name-workspaces"
	keyWSByName    = "get-api-v2-organizations-name-workspaces-workspace_name"
	keyWSByID      = "get-api-v2-workspaces-id"
	keyWSCreate    = "post-api-v2-organizations-name-workspaces"
	keyWSDelete    = "delete-api-v2-workspaces-id"
	keyVarCreate   = "post-api-v2-workspaces-id-vars"
	keyLaunch      = "post-api-v2-ansible-job-templates-id-launch"
	keySourceSync  = "post-api-v2-ansible-inventory-sources-source_id-actions-sync"
	keyRunCreate   = "post-api-v2-runs"
	keyRunApply    = "post-api-v2-runs-id-actions-apply"
	keyRunLogs     = "get-api-v2-runs-id-logs"
	keyRunShow     = "get-api-v2-runs-id"
	attrName       = "/data/attributes/name"
	relWorkspaceID = "/data/relationships/workspace/data/id"
)

// AC-07: the CLI reads and writes through the real router, and the database holds what each
// command describes.
func TestCLIAgainstTheRealRouter(t *testing.T) {
	f := setupScopedTokens(t)
	h := f.h
	seedGoldenRunLogs(t, h)
	srv := httptest.NewServer(h.router)
	t.Cleanup(srv.Close)
	c := newCLITarget(t, srv.URL, f.org.Name)
	s := uuid.NewString()[:8]

	// Every page of a tag-filtered workspace list.
	project := models.Project{ID: uuid.New(), OrganizationID: f.org.ID, Name: "cli-" + s}
	if err := h.db.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	var want []string
	for i := range 8 {
		ws := models.Workspace{ID: fmt.Sprintf("ws-cli%s%04d", s, i), ProjectID: project.ID, Name: fmt.Sprintf("cli-%s-%d", s, i)}
		if err := h.db.Create(&ws).Error; err != nil {
			t.Fatal(err)
		}
		env := "dev"
		if i%2 == 0 {
			env = "prod"
			want = append(want, ws.ID)
		}
		id := ws.ID
		if err := h.db.Create(&models.TagBinding{ID: fmt.Sprintf("tb-cli%s%d", s, i), Key: "env", Value: env, WorkspaceID: &id}).Error; err != nil {
			t.Fatal(err)
		}
	}
	r := c.run(h.token, c.cmd(keyWSList, c.flag(keyWSList, "page[size]"), "3", c.flag(keyWSList, "filter[tagged][{i}][key]"), "key=env,value=prod", "-o", "json")...)
	if r.code != 0 {
		t.Fatalf("workspace list: %+v", r)
	}
	if got := dataIDs(t, r.stdout); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("filtered list %v, want %v", got, want)
	}

	// Show by name and by ID.
	byName := c.run(h.token, c.cmd(keyWSByName, c.flag(keyWSByName, "workspace_name"), "cli-"+s+"-0", "-o", "json")...)
	byID := c.run(h.token, c.cmd(keyWSByID, c.flag(keyWSByID, "id"), want[0], "-o", "json")...)
	if byName.code != 0 || byID.code != 0 || dataIDs(t, byName.stdout)[0] != want[0] || dataIDs(t, byID.stdout)[0] != want[0] {
		t.Errorf("show by name %+v by ID %+v", byName, byID)
	}

	// Create a workspace and a variable from body flags.
	newName := "cli-created-" + s
	r = c.run(h.token, c.cmd(keyWSCreate, c.flag(keyWSCreate, attrName), newName, "-o", "json")...)
	if r.code != 0 {
		t.Fatalf("workspace create: %+v", r)
	}
	created := dataIDs(t, r.stdout)[0]
	if count(t, f, `SELECT count(*) FROM workspaces WHERE id = ? AND name = ?`, created, newName) != 1 {
		t.Errorf("the created workspace %s is not in the database", created)
	}
	r = c.run(h.token, c.cmd(keyVarCreate, c.flag(keyVarCreate, "id"), created,
		c.flag(keyVarCreate, "/data/attributes/key"), "CLI_VAR", c.flag(keyVarCreate, "/data/attributes/value"), "one",
		c.flag(keyVarCreate, "/data/attributes/category"), "env", "-o", "json")...)
	if r.code != 0 || count(t, f, `SELECT count(*) FROM variables WHERE workspace_id = ? AND key = 'CLI_VAR'`, created) != 1 {
		t.Errorf("variable create: %+v", r)
	}

	// Launch a job template with extra variables and a limit.
	template := h.families["job-templates"]
	if err := h.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", template).Updates(map[string]any{
		"ask_variables_on_launch": true,
		"ask_limit_on_launch":     true,
	}).Error; err != nil {
		t.Fatalf("enabling job template launch prompts: %v", err)
	}
	const storedJob = `SELECT count(*) FROM ansible_jobs WHERE template_id = ? AND "limit" = 'web'
		AND extra_vars->>'sequence' = '9007199254740993'`
	before := count(t, f, storedJob, template)
	r = c.run(h.token, c.cmd(keyLaunch, c.flag(keyLaunch, "id"), template,
		c.flag(keyLaunch, "/data/attributes/extra-vars"), `{"sequence":9007199254740993}`, c.flag(keyLaunch, "/data/attributes/limit"), "web", "-o", "json")...)
	if r.code != 0 || count(t, f, storedJob, template) != before+1 {
		t.Errorf("job template launch: %+v", r)
	}

	// Sync an inventory source.
	source := h.families["inventory-sources"]
	r = c.run(h.token, c.cmd(keySourceSync, c.flag(keySourceSync, "source_id"), source, "-o", "json")...)
	if r.code != 0 || count(t, f, `SELECT count(*) FROM ansible_inventory_sources WHERE id = ? AND status = 'syncing'`, source) != 1 {
		t.Errorf("inventory source sync: %+v", r)
	}

	// Create a run, then apply a run that waits for confirmation.
	cv := models.ConfigurationVersion{WorkspaceID: created, Status: models.ConfigurationVersionStatusUploaded}
	if err := h.db.Create(&cv).Error; err != nil {
		t.Fatalf("seeding a configuration version: %v", err)
	}
	r = c.run(h.token, c.cmd(keyRunCreate, c.flag(keyRunCreate, relWorkspaceID), created, "-o", "json")...)
	if r.code != 0 || count(t, f, `SELECT count(*) FROM runs WHERE workspace_id = ?`, created) != 1 {
		t.Errorf("run create: %+v", r)
	}
	planned := plannedRun(t, f, f.wsInP.ID, s)
	r = c.run(h.token, c.cmd(keyRunApply, c.flag(keyRunApply, "id"), planned, "-o", "json")...)
	if r.code != 0 || count(t, f, `SELECT count(*) FROM runs WHERE id = ? AND status <> 'planned'`, planned) != 1 {
		t.Errorf("run apply: %+v", r)
	}

	// Delete the created workspace.
	r = c.run(h.token, c.cmd(keyWSDelete, c.flag(keyWSDelete, "id"), created, "--yes")...)
	if r.code != 0 || count(t, f, `SELECT count(*) FROM workspaces WHERE id = ? AND deleted_at IS NOT NULL`, created) != 1 {
		t.Errorf("workspace delete: %+v", r)
	}
}

// AC-07: a live run log reads through the real router. At the end of the live buffer,
// the router checks object storage before reporting the end of the log.
func TestCLIReadsARunLog(t *testing.T) {
	_, store := runPermissionsObjectStore(t)
	f := setupScopedTokens(t, v2routes.WithStorage(store))
	h := f.h
	seedGoldenRunLogs(t, h)
	srv := httptest.NewServer(h.router)
	t.Cleanup(srv.Close)
	c := newCLITarget(t, srv.URL, f.org.Name)
	r := c.run(h.token, c.cmd(keyRunLogs, c.flag(keyRunLogs, "id"), h.families["runs"])...)
	if r.code != 0 || !strings.Contains(r.stdout, "No changes. Your infrastructure matches the configuration.") {
		t.Errorf("run log: %+v", r)
	}
}

// plannedRun seeds a run of the workspace that waits for its apply to be confirmed.
func plannedRun(t *testing.T, f *scopedTokensFixture, workspace, s string) string {
	t.Helper()
	run := models.Run{
		ID: "run-cli" + s + uuid.NewString()[:4], WorkspaceID: workspace, Status: models.RunStatusPlanned,
		Operation: models.RunOperationPlanAndApply, Message: "cli integration",
	}
	if err := f.h.db.Create(&run).Error; err != nil {
		t.Fatalf("seed a planned run: %v", err)
	}
	return run.ID
}

// AC-08: a wait follows the real router's answers; the test moves the run along as a launcher would.
func TestCLIWaitAgainstTheRealRouter(t *testing.T) {
	f := setupScopedTokens(t)
	h := f.h
	srv := httptest.NewServer(h.router)
	t.Cleanup(srv.Close)
	c := newCLITarget(t, srv.URL, f.org.Name)
	s := uuid.NewString()[:8]
	run := plannedRun(t, f, f.wsInP.ID, s)

	var polls atomic.Int32
	c.sleep = func(ctx context.Context, _ time.Duration) error {
		// After the second poll the run has applied.
		if polls.Add(1) == 2 {
			f.h.db.Model(&models.Run{}).Where("id = ?", run).Update("status", models.RunStatusApplied)
		}
		return ctx.Err()
	}
	r := c.run(h.token, c.cmd(keyRunApply, c.flag(keyRunApply, "id"), run, "--wait", "-o", "json")...)
	if r.code != 0 || !strings.Contains(r.stdout, `"applied"`) {
		t.Fatalf("run apply --wait: %+v", r)
	}

	// A run that errors ends the wait with 5.
	failing := plannedRun(t, f, f.wsInP.ID, s+"f")
	polls.Store(0)
	c.sleep = func(ctx context.Context, _ time.Duration) error {
		if polls.Add(1) == 1 {
			f.h.db.Model(&models.Run{}).Where("id = ?", failing).Update("status", models.RunStatusErrored)
		}
		return ctx.Err()
	}
	if r := c.run(h.token, c.cmd(keyRunApply, c.flag(keyRunApply, "id"), failing, "--wait")...); r.code != 5 {
		t.Errorf("an errored run: %+v", r)
	}
}

// AC-10: another organization's token and a token without grants change nothing; a token
// revoked during a wait stops the next poll with 3; a missing resource is 4.
func TestCLIIsolationAndRevocation(t *testing.T) {
	f := setupScopedTokens(t)
	h := f.h
	s := uuid.NewString()[:8]
	planned := plannedRun(t, f, f.wsInP.ID, s)
	var workspaceDeletes, runApplies atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v2/workspaces/"+f.wsInP.ID:
			workspaceDeletes.Add(1)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/runs/"+planned+"/actions/apply":
			runApplies.Add(1)
		}
		h.router.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	c := newCLITarget(t, srv.URL, f.org.Name)

	other := models.Organization{ID: uuid.New(), Name: "cli-other-" + s, Email: "other-" + s + "@example.invalid"}
	if err := h.db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	otherTeam := models.Team{ID: uuid.New(), OrganizationID: other.ID, Name: "readers-" + s}
	noGrantTeam := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "no-grants-" + s}
	for _, team := range []*models.Team{&otherTeam, &noGrantTeam} {
		if err := h.db.Create(team).Error; err != nil {
			t.Fatal(err)
		}
	}
	_, otherToken, err := f.keys.CreateTeamToken(f.owner.ID, otherTeam.ID, other.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, noGrantToken, err := f.keys.CreateTeamToken(f.owner.ID, noGrantTeam.ID, f.org.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	template := h.families["job-templates"]

	state := func() string {
		return fmt.Sprintf("workspaces=%d variables=%d jobs=%d planned=%d ws=%d",
			count(t, f, `SELECT count(*) FROM workspaces w JOIN projects p ON p.id = w.project_id WHERE p.organization_id = ?`, f.org.ID),
			count(t, f, `SELECT count(*) FROM variables WHERE workspace_id = ?`, f.wsInP.ID),
			count(t, f, `SELECT count(*) FROM ansible_jobs WHERE template_id = ?`, template),
			count(t, f, `SELECT count(*) FROM runs WHERE id = ? AND status = 'planned'`, planned),
			count(t, f, `SELECT count(*) FROM workspaces WHERE id = ? AND deleted_at IS NULL`, f.wsInP.ID))
	}
	before := state()
	apply := c.cmd(keyRunApply, c.flag(keyRunApply, "id"), planned)
	deleteWorkspace := c.cmd(keyWSDelete, c.flag(keyWSDelete, "id"), f.wsInP.ID, "--yes")
	commands := [][]string{
		c.cmd(keyWSCreate, c.flag(keyWSCreate, attrName), "cli-intruder-"+s),
		c.cmd(keyVarCreate, c.flag(keyVarCreate, "id"), f.wsInP.ID, c.flag(keyVarCreate, "/data/attributes/key"), "X",
			c.flag(keyVarCreate, "/data/attributes/value"), "y", c.flag(keyVarCreate, "/data/attributes/category"), "env"),
		c.cmd(keyLaunch, c.flag(keyLaunch, "id"), template),
		apply,
		deleteWorkspace,
	}
	for name, token := range map[string]string{"other organization": otherToken, "no grants": noGrantToken} {
		for _, args := range commands {
			r := c.run(token, args...)
			if r.code != 3 && r.code != 4 {
				t.Errorf("%s: %v exited %d, want 3 or 4: %s", name, args, r.code, r.stderr)
			}
		}
	}
	if after := state(); after != before {
		t.Errorf("refused commands changed the organization:\nbefore %s\nafter  %s", before, after)
	}

	// A planner can get past the preliminary reads and reach the protected writes.
	planner := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "planner-" + s}
	if err := h.db.Create(&planner).Error; err != nil {
		t.Fatal(err)
	}
	grant := models.TeamWorkspaceAccess{TeamID: planner.ID, WorkspaceID: f.wsInP.ID, Access: new("custom"), Runs: new("plan")}
	if err := h.db.Create(&grant).Error; err != nil {
		t.Fatal(err)
	}
	_, plannerToken, err := f.keys.CreateTeamToken(f.owner.ID, planner.ID, f.org.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := c.run(plannerToken, c.cmd(keyRunCreate, c.flag(keyRunCreate, relWorkspaceID), f.wsInP.ID,
		c.flag(keyRunCreate, "/data/attributes/plan-only"), "true", "-o", "json")...)
	if r.code != 0 {
		t.Fatalf("the planner could not queue a plan: %+v", r)
	}
	if r := c.run(plannerToken, c.cmd(keyRunShow, c.flag(keyRunShow, "id"), planned)...); r.code != 0 {
		t.Fatalf("the planner could not read the planned run: %+v", r)
	}
	for _, attempt := range []struct {
		args     []string
		requests *atomic.Int32
	}{
		{apply, &runApplies},
		{deleteWorkspace, &workspaceDeletes},
	} {
		before := attempt.requests.Load()
		r := c.run(plannerToken, attempt.args...)
		if r.code != 3 && r.code != 4 {
			t.Errorf("planner: %v exited %d, want 3 or 4: %s", attempt.args, r.code, r.stderr)
		}
		if attempt.requests.Load() != before+1 {
			t.Errorf("planner: the write for %v did not reach the router exactly once", attempt.args)
		}
	}
	if after := state(); after != before {
		t.Errorf("refused planner writes changed the organization:\nbefore %s\nafter  %s", before, after)
	}

	// Revoked during a wait: the owners' team token starts the wait; the first sleep revokes it.
	var owners models.Team
	if err := h.db.Where("organization_id = ? AND name = 'owners'", f.org.ID).Take(&owners).Error; err != nil {
		t.Fatal(err)
	}
	_, ownerToken, err := f.keys.CreateTeamToken(f.owner.ID, owners.ID, f.org.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	waiting := plannedRun(t, f, f.wsInP.ID, s+"w")
	c.sleep = func(ctx context.Context, _ time.Duration) error {
		if err := f.keys.DeleteTeamToken(owners.ID); err != nil {
			t.Errorf("revoke: %v", err)
		}
		return ctx.Err()
	}
	if r := c.run(ownerToken, c.cmd(keyRunApply, c.flag(keyRunApply, "id"), waiting, "--wait")...); r.code != 3 {
		t.Errorf("a token revoked during the wait: %+v", r)
	}
	c.sleep = nil

	if r := c.run(h.token, c.cmd(keyWSByID, c.flag(keyWSByID, "id"), "ws-doesnotexist00")...); r.code != 4 {
		t.Errorf("a missing workspace: %+v", r)
	}
}

// AC-18: against the real router a destructive command reads its target, names the organization
// it found (a run's comes from its workspace), and refuses an explicit --org of another
// organization or a target it could not check, leaving the rows in place.
func TestCLIResolvesDestructiveTargets(t *testing.T) {
	f := setupScopedTokens(t)
	h := f.h
	srv := httptest.NewServer(h.router)
	t.Cleanup(srv.Close)
	c := newCLITarget(t, srv.URL, f.org.Name)
	s := uuid.NewString()[:8]
	elsewhere := "other-org-" + s

	const (
		keyDiscard     = "post-api-v2-runs-id-actions-discard"
		keyTokenDelete = "delete-api-v2-authentication-tokens-id"
		keyDeny        = "post-api-v2-ansible-workflow-node-jobs-id-deny"
	)
	run := plannedRun(t, f, f.wsInP.ID, s)
	r := c.run(h.token, c.cmd(keyDiscard, c.flag(keyDiscard, "id"), run, "--org", elsewhere, "--yes")...)
	if r.code != 2 || !strings.Contains(r.stderr, f.org.Name) ||
		count(t, f, `SELECT count(*) FROM runs WHERE id = ? AND status = ?`, run, models.RunStatusPlanned) != 1 {
		t.Errorf("run discard with another organization: %+v", r)
	}
	r = c.run(h.token, c.cmd(keyDiscard, c.flag(keyDiscard, "id"), run, "--org", f.org.Name, "--yes")...)
	if r.code != 0 || !strings.Contains(r.stderr, "in organization "+f.org.Name) ||
		count(t, f, `SELECT count(*) FROM runs WHERE id = ? AND status = ?`, run, models.RunStatusDiscarded) != 1 {
		t.Errorf("run discard with its own organization: %+v", r)
	}

	for key, id := range map[string]string{keyTokenDelete: "at-cli" + s, keyDeny: uuid.NewString()} {
		r := c.run(h.token, c.cmd(key, c.flag(key, "id"), id, "--org", f.org.Name, "--yes")...)
		if r.code != 2 || !strings.Contains(r.stderr, "not checked") {
			t.Errorf("%s with --org: %+v, want exit 2 saying the target was not checked", key, r)
		}
	}

	ws := models.Workspace{ID: "ws-clires" + s, ProjectID: f.project.ID, Name: "cli-resolve-" + s}
	if err := h.db.Create(&ws).Error; err != nil {
		t.Fatal(err)
	}
	r = c.run(h.token, c.cmd(keyWSDelete, c.flag(keyWSDelete, "id"), ws.ID, "--org", elsewhere, "--yes")...)
	if r.code != 2 || count(t, f, `SELECT count(*) FROM workspaces WHERE id = ? AND deleted_at IS NULL`, ws.ID) != 1 {
		t.Errorf("workspace delete with another organization: %+v", r)
	}
	r = c.run(h.token, c.cmd(keyWSDelete, c.flag(keyWSDelete, "id"), ws.ID, "--org", f.org.Name, "--yes")...)
	if r.code != 0 || count(t, f, `SELECT count(*) FROM workspaces WHERE id = ? AND deleted_at IS NOT NULL`, ws.ID) != 1 {
		t.Errorf("workspace delete with its own organization: %+v", r)
	}
}
