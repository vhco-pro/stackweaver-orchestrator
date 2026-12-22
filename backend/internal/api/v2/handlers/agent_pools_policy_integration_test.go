// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Agent pool policy writes through the routes the TFE provider calls (#1261, AC-01): every
// relationship is validated before anything is written, a failed edit leaves the pool as it was,
// and concurrent edits of different fields both survive.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestAgentPoolPolicy

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

type poolPolicyFixture struct {
	*platformAdminFixture
	h                         *AgentPoolHandlerV2
	project, otherProject     *models.Project
	workspace, otherWorkspace *models.Workspace
	call                      func(method, path, body string) (int, string)
}

func setupPoolPolicyFixture(t *testing.T) *poolPolicyFixture {
	t.Helper()
	f := &poolPolicyFixture{platformAdminFixture: setupPlatformAdminFixture(t)}
	f.project = &models.Project{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "pp-" + f.sfx}
	f.otherProject = &models.Project{ID: uuid.New(), OrganizationID: f.orgB.ID, Name: "pp-" + f.sfx}
	for _, p := range []*models.Project{f.project, f.otherProject} {
		if err := f.db.Create(p).Error; err != nil {
			t.Fatal(err)
		}
	}
	f.workspace = &models.Workspace{ID: "ws-pp-" + f.sfx, Name: "pp-ws", ProjectID: f.project.ID}
	f.otherWorkspace = &models.Workspace{ID: "ws-ppo-" + f.sfx, Name: "pp-ws", ProjectID: f.otherProject.ID}
	for _, w := range []*models.Workspace{f.workspace, f.otherWorkspace} {
		if err := f.db.Create(w).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, table := range []string{"agent_pool_allowed_projects", "agent_pool_allowed_workspaces", "agent_pool_excluded_workspaces"} {
			f.db.Exec("DELETE FROM "+table+" WHERE agent_pool_id IN (SELECT id FROM agent_pools WHERE organization_id IN (?, ?))", f.orgA.ID, f.orgB.ID)
		}
		f.db.Exec("DELETE FROM agent_pools WHERE organization_id IN (?, ?)", f.orgA.ID, f.orgB.ID)
		f.db.Exec("DELETE FROM workspaces WHERE id IN (?, ?)", f.workspace.ID, f.otherWorkspace.ID)
		f.db.Exec("DELETE FROM projects WHERE id IN (?, ?)", f.project.ID, f.otherProject.ID)
	})
	poolRepo := repository.NewAgentPoolRepository(f.db)
	f.h = NewAgentPoolHandlerV2(poolRepo, repository.NewRunnerRepository(f.db), repository.NewOrganizationRepository(f.db), f.authSvc,
		rbac.NewServiceWithTeams(repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)))
	f.h.SetPlatformAdmin(f.admins)
	r := platformAdminRouter()
	r.POST("/api/v2/organizations/:name/agent-pools", f.h.Create)
	r.PATCH("/api/v2/agent-pools/:id", f.h.Update)
	r.DELETE("/api/v2/agent-pools/:id", f.h.Delete)
	f.call = func(method, path, body string) (int, string) {
		rec := platformAdminCall(t, r, method, path, browserAs(f.owner), body)
		return rec.Code, rec.Body.String()
	}
	return f
}

func (f *poolPolicyFixture) pool(t *testing.T, scoped bool) *models.AgentPool {
	t.Helper()
	p := &models.AgentPool{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "pp-" + uuid.NewString()[:8], OrganizationScoped: scoped}
	if err := f.db.Create(p).Error; err != nil {
		t.Fatal(err)
	}
	return p
}

func (f *poolPolicyFixture) exclusions(t *testing.T, poolID uuid.UUID) []string {
	t.Helper()
	var ids []string
	f.db.Raw("SELECT workspace_id FROM agent_pool_excluded_workspaces WHERE agent_pool_id = ? ORDER BY workspace_id", poolID).Scan(&ids)
	return ids
}

func patchBody(attrs, rels string) string {
	b := `{"data":{"type":"agent-pools"`
	if attrs != "" {
		b += `,"attributes":` + attrs
	}
	if rels != "" {
		b += `,"relationships":` + rels
	}
	return b + `}}`
}

func TestAgentPoolPolicy_ReferencesAreValidatedBeforeAnyWrite(t *testing.T) {
	f := setupPoolPolicyFixture(t)
	create := "/api/v2/organizations/" + f.orgA.Name + "/agent-pools"
	cases := map[string]struct{ rels, detail string }{
		"foreign project":   {`{"allowed-projects":{"data":[{"id":"` + f.otherProject.ID.String() + `","type":"projects"}]}}`, "project " + f.otherProject.ID.String() + " was not found"},
		"missing workspace": {`{"allowed-workspaces":{"data":[{"id":"ws-nope-` + f.sfx + `","type":"workspaces"}]}}`, "workspace ws-nope-" + f.sfx + " was not found"},
		"foreign workspace": {`{"excluded-workspaces":{"data":[{"id":"` + f.otherWorkspace.ID + `","type":"workspaces"}]}}`, "workspace " + f.otherWorkspace.ID + " was not found"},
	}
	for name, tc := range cases {
		poolName := "pp-ref-" + uuid.NewString()[:8]
		code, body := f.call(http.MethodPost, create, patchBody(`{"name":"`+poolName+`"}`, tc.rels))
		if code != http.StatusUnprocessableEntity || !strings.Contains(body, tc.detail) {
			t.Errorf("POST with a %s = %d %s, want 422 %q", name, code, body, tc.detail)
		}
		var n int64
		f.db.Model(&models.AgentPool{}).Where("organization_id = ? AND name = ?", f.orgA.ID, poolName).Count(&n)
		if n != 0 {
			t.Errorf("POST with a %s left a pool", name)
		}
	}
	// A missing and a foreign workspace read the same, so the answer is no existence oracle.
	pool := f.pool(t, true)
	missingID := "ws-missing-" + f.sfx
	codeM, missing := f.call(http.MethodPatch, "/api/v2/agent-pools/"+pool.ID.String(), patchBody("", `{"excluded-workspaces":{"data":[{"id":"`+missingID+`","type":"workspaces"}]}}`))
	codeF, foreign := f.call(http.MethodPatch, "/api/v2/agent-pools/"+pool.ID.String(), patchBody("", `{"excluded-workspaces":{"data":[{"id":"`+f.otherWorkspace.ID+`","type":"workspaces"}]}}`))
	if codeM != codeF || strings.ReplaceAll(missing, missingID, "ID") != strings.ReplaceAll(foreign, f.otherWorkspace.ID, "ID") {
		t.Errorf("missing and foreign answers differ: %d %s vs %d %s", codeM, missing, codeF, foreign)
	}
}

func TestAgentPoolPolicy_MalformedRelationshipsKeepExclusions(t *testing.T) {
	f := setupPoolPolicyFixture(t)
	pool := f.pool(t, true)
	path := "/api/v2/agent-pools/" + pool.ID.String()
	set := patchBody("", `{"excluded-workspaces":{"data":[{"id":"`+f.workspace.ID+`","type":"workspaces"}]}}`)
	if code, body := f.call(http.MethodPatch, path, set); code != http.StatusOK {
		t.Fatalf("setting the exclusion = %d %s", code, body)
	}
	for name, rels := range map[string]string{
		"no data":             `{"excluded-workspaces":{}}`,
		"null data":           `{"excluded-workspaces":{"data":null}}`,
		"an empty id":         `{"excluded-workspaces":{"data":[{"id":"","type":"workspaces"}]}}`,
		"a malformed project": `{"allowed-projects":{"data":[{"id":"not-a-uuid","type":"projects"}]},"excluded-workspaces":{"data":[]}}`,
	} {
		if code, body := f.call(http.MethodPatch, path, patchBody("", rels)); code != http.StatusUnprocessableEntity {
			t.Errorf("PATCH with %s = %d %s, want 422", name, code, body)
		}
		if got := f.exclusions(t, pool.ID); len(got) != 1 || got[0] != f.workspace.ID {
			t.Errorf("PATCH with %s changed the exclusions to %v", name, got)
		}
	}
	if code, body := f.call(http.MethodPatch, path, patchBody("", `{"excluded-workspaces":{"data":[]}}`)); code != http.StatusOK {
		t.Fatalf("clearing with data: [] = %d %s", code, body)
	}
	if got := f.exclusions(t, pool.ID); len(got) != 0 {
		t.Errorf("data: [] left exclusions %v", got)
	}
}

func TestAgentPoolPolicy_FailedEditsLeaveThePool(t *testing.T) {
	f := setupPoolPolicyFixture(t)
	taken := f.pool(t, true)
	pool := f.pool(t, true)
	path := "/api/v2/agent-pools/" + pool.ID.String()
	// A rename onto a taken name, sent together with a policy edit, changes neither.
	code, _ := f.call(http.MethodPatch, path, patchBody(`{"name":"`+taken.Name+`"}`, `{"excluded-workspaces":{"data":[{"id":"`+f.workspace.ID+`","type":"workspaces"}]}}`))
	if code != http.StatusConflict {
		t.Fatalf("rename onto a taken name = %d, want 409", code)
	}
	var kept models.AgentPool
	f.db.First(&kept, "id = ?", pool.ID)
	if kept.Name != pool.Name || len(f.exclusions(t, pool.ID)) != 0 {
		t.Errorf("a failed rename changed the pool: name %q, exclusions %v", kept.Name, f.exclusions(t, pool.ID))
	}

	// A set write that fails rolls the whole edit back, attribute change included.
	trigger := "fixture_block_pp_" + f.sfx
	for _, stmt := range []string{
		`CREATE FUNCTION ` + trigger + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.agent_pool_id = '` + pool.ID.String() + `' THEN RAISE EXCEPTION 'fixture blocks this pool'; END IF; RETURN NEW; END; $$`,
		`CREATE TRIGGER ` + trigger + ` BEFORE INSERT ON agent_pool_allowed_projects FOR EACH ROW EXECUTE FUNCTION ` + trigger + `()`,
	} {
		if err := f.db.Exec(stmt).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		f.db.Exec(`DROP TRIGGER IF EXISTS ` + trigger + ` ON agent_pool_allowed_projects`)
		f.db.Exec(`DROP FUNCTION IF EXISTS ` + trigger + `()`)
	})
	code, _ = f.call(http.MethodPatch, path, patchBody(`{"organization-scoped":false}`, `{"allowed-projects":{"data":[{"id":"`+f.project.ID.String()+`","type":"projects"}]}}`))
	if code != http.StatusInternalServerError {
		t.Fatalf("a failing set write = %d, want 500", code)
	}
	f.db.First(&kept, "id = ?", pool.ID)
	if !kept.OrganizationScoped {
		t.Error("a failed set write still committed the attribute change")
	}
}

func TestAgentPoolPolicy_ConcurrentHostedEditsBothSurvive(t *testing.T) {
	f := setupPoolPolicyFixture(t)
	hosted := models.NewHostedPool(f.orgA.ID)
	if err := f.db.Create(hosted).Error; err != nil {
		t.Fatal(err)
	}
	r := platformAdminRouter()
	r.PATCH("/api/v2/agent-pools/:id", f.h.Update)
	holder := f.db.Begin()
	t.Cleanup(func() { holder.Rollback() })
	if err := holder.Exec("SELECT id FROM agent_pools WHERE id = ? FOR UPDATE", hosted.ID).Error; err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i, attrs := range []string{`{"max-concurrent-jobs":7}`, `{"placement-group":"eu-west"}`} {
		wg.Add(1)
		go func(i int, attrs string) {
			defer wg.Done()
			rec := platformAdminCall(t, r, http.MethodPatch, "/api/v2/agent-pools/"+hosted.ID.String(), browserAs(f.admin), patchBody(attrs, ""))
			codes[i] = rec.Code
		}(i, attrs)
	}
	waitForPoolLockWaiters(t, f, 2)
	holder.Commit()
	wg.Wait()
	var got models.AgentPool
	f.db.First(&got, "id = ?", hosted.ID)
	if codes[0] != http.StatusOK || codes[1] != http.StatusOK || got.MaxConcurrentJobs == nil || *got.MaxConcurrentJobs != 7 || got.PlacementGroup != "eu-west" {
		t.Fatalf("codes %v, cap %v, group %q: both edits must survive", codes, got.MaxConcurrentJobs, got.PlacementGroup)
	}
}

func waitForPoolLockWaiters(t *testing.T, f *poolPolicyFixture, want int64) {
	t.Helper()
	for i := 0; i < 750; i++ {
		var n int64
		f.db.Raw(`SELECT count(*) FROM pg_stat_activity WHERE application_name = current_setting('application_name') AND wait_event_type = 'Lock' AND query ILIKE '%agent_pools%'`).Scan(&n)
		if n >= want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("fewer than %d pool edits waited on the pool lock", want)
}

// Two concurrent creates of one pool name: one answers 201 and the other 409, and the losing create
// leaves no pool and no set row (#1261, AC-01, R-6).
func TestAgentPoolPolicy_ConcurrentCreatesOfOneName(t *testing.T) {
	f := setupPoolPolicyFixture(t)
	create := "/api/v2/organizations/" + f.orgA.Name + "/agent-pools"
	name := "pp-dup-" + uuid.NewString()[:8]
	body := patchBody(`{"name":"`+name+`","organization-scoped":false}`, `{"allowed-projects":{"data":[{"id":"`+f.project.ID.String()+`","type":"projects"}]}}`)
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i], _ = f.call(http.MethodPost, create, body)
		}(i)
	}
	wg.Wait()
	created, conflict := 0, 0
	for _, c := range codes {
		switch c {
		case http.StatusCreated:
			created++
		case http.StatusConflict:
			conflict++
		}
	}
	if created != 1 || conflict != 1 {
		t.Fatalf("two creates of one name answered %v, want one 201 and one 409", codes)
	}
	var pools []models.AgentPool
	f.db.Where("organization_id = ? AND name = ?", f.orgA.ID, name).Find(&pools)
	if len(pools) != 1 {
		t.Fatalf("%d pools named %q, want 1", len(pools), name)
	}
	var orphans int64
	f.db.Raw(`SELECT count(*) FROM agent_pool_allowed_projects WHERE project_id = ? AND agent_pool_id <> ?`, f.project.ID, pools[0].ID).Scan(&orphans)
	if orphans != 0 {
		t.Errorf("%d set row(s) of the losing create remain", orphans)
	}
}

// A name-only PATCH that waits behind a revocation keeps the revocation: it reloads the policy under
// the pool lock and writes only the name (#1261, AC-01, R-6).
func TestAgentPoolPolicy_RenameAfterARevocationKeepsIt(t *testing.T) {
	f := setupPoolPolicyFixture(t)
	pool := f.pool(t, false)
	if err := f.db.Exec("INSERT INTO agent_pool_allowed_projects (agent_pool_id, project_id) VALUES (?, ?)", pool.ID, f.project.ID).Error; err != nil {
		t.Fatal(err)
	}
	revoke := f.db.Begin()
	t.Cleanup(func() { revoke.Rollback() })
	if err := revoke.Exec("SELECT id FROM agent_pools WHERE id = ? FOR UPDATE", pool.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := revoke.Exec("DELETE FROM agent_pool_allowed_projects WHERE agent_pool_id = ?", pool.ID).Error; err != nil {
		t.Fatal(err)
	}
	type answer struct {
		code int
		body string
	}
	done := make(chan answer, 1)
	newName := "pp-renamed-" + uuid.NewString()[:8]
	go func() {
		code, body := f.call(http.MethodPatch, "/api/v2/agent-pools/"+pool.ID.String(), patchBody(`{"name":"`+newName+`"}`, ""))
		done <- answer{code, body}
	}()
	waitForPoolLockWaiters(t, f, 1)
	if err := revoke.Commit().Error; err != nil {
		t.Fatal(err)
	}
	a := <-done
	if a.code != http.StatusOK {
		t.Fatalf("rename after the revocation: %d %s", a.code, a.body)
	}
	var got models.AgentPool
	f.db.First(&got, "id = ?", pool.ID)
	var granted int64
	f.db.Raw("SELECT count(*) FROM agent_pool_allowed_projects WHERE agent_pool_id = ?", pool.ID).Scan(&granted)
	if got.Name != newName || granted != 0 {
		t.Errorf("after the rename the pool is %q with %d allowed project(s), want %q and none", got.Name, granted, newName)
	}
}
