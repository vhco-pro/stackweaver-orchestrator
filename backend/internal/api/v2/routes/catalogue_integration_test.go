// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/apiclient"
	"github.com/michielvha/stackweaver/backend/internal/apiclient/catalogue"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

// The client catalogue's proofs against the real router (#1218): the dispatcher reads through the
// org wall and the real handlers, on the golden harness's throwaway database. Everything a test
// seeds there is dropped with that database.

func catalogueClient(t *testing.T, origin, token string) *apiclient.Client {
	t.Helper()
	c, err := apiclient.New(apiclient.Config{Origin: origin, Token: token, CacheDir: t.TempDir()})
	if err != nil {
		t.Fatalf("apiclient.New: %v", err)
	}
	if _, err := c.Load(context.Background()); err != nil {
		t.Fatalf("loading the catalogue from the router: %v", err)
	}
	return c
}

type typedPage struct {
	Data []struct {
		ID string `json:"id"`
	} `json:"data"`
	Meta struct {
		Pagination struct {
			CurrentPage int    `json:"current-page"`
			PageSize    int    `json:"page-size"`
			NextPage    *int   `json:"next-page"`
			PrevPage    *int   `json:"prev-page"`
			TotalPages  *int   `json:"total-pages"`
			TotalCount  *int64 `json:"total-count"`
		} `json:"pagination"`
	} `json:"meta"`
}

// idsOf decodes every page into typed integer pagination, failing on a string-typed member.
func idsOf(t *testing.T, pages [][]byte) []string {
	t.Helper()
	var ids []string
	for i, raw := range pages {
		var p typedPage
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatalf("page %d does not decode into integer pagination: %v", i+1, err)
		}
		for _, d := range p.Data {
			ids = append(ids, d.ID)
		}
	}
	sort.Strings(ids)
	return ids
}

// AC-02: independently of the generator, every GET /api/v2 route the harness token can call
// successfully, classified by the wall and not excluded, is exactly the catalogue's operations.
func TestCatalogueEligibilityMatchesTheRouter(t *testing.T) {
	h := setupGoldenHarness(t)
	seedGoldenRunLogs(t, h)
	srv := httptest.NewServer(h.router)
	t.Cleanup(srv.Close)
	c := catalogueClient(t, srv.URL, h.token)
	cat := c.Catalogue()

	inCatalogue := map[string]bool{}
	for _, op := range cat.Operations {
		inCatalogue[op.Method+" "+op.Path] = true
	}
	excluded := func(path string) bool {
		return strings.HasPrefix(path, "/api/v2/runner/") || path == "/api/v2/settings/sessions" ||
			strings.HasSuffix(path, "/logs/plan/:token") || strings.HasSuffix(path, "/logs/apply/:token")
	}
	for _, rt := range h.router.Routes() {
		if rt.Method != "GET" || !strings.HasPrefix(rt.Path, "/api/v2/") || excluded(rt.Path) {
			continue
		}
		if _, skip := goldenExclusions[rt.Method+" "+rt.Path]; skip {
			continue
		}
		// The harness's own request for the route, its golden query and parameter overrides
		// included, sent live: the same call the recorder makes, without reading any fixture.
		var status int
		switch rt.Path {
		case "/api/v2/organizations/:name/ansible-config",
			"/api/v2/organizations/:name/ansible-config/effective",
			"/api/v2/projects/:id/ansible-config":
			// A saved configuration is what these reads answer with, as the recorder seeds it.
			t.Run(rt.Path, func(t *testing.T) { status = captureAnsibleConfigRead(t, h, rt.Path).Status })
		default:
			status = h.capture(t, h.router, rt.Method, rt.Path).Status
		}
		callable := status >= 200 && status < 300
		key := "GET " + openAPIPath(rt.Path)
		if callable != inCatalogue[key] {
			t.Errorf("%s: answered %d to the harness token, in catalogue = %v", key, status, inCatalogue[key])
		}
	}
	for _, key := range []string{"GET /api/v2/organizations/{name}/runners", "GET /api/v2/work-items/{id}"} {
		if !inCatalogue[key] {
			t.Errorf("%s: a management read is missing from the catalogue", key)
		}
	}
}

func openAPIPath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if strings.HasPrefix(s, ":") || strings.HasPrefix(s, "*") {
			segs[i] = "{" + strings.TrimLeft(s, ":*") + "}"
		}
	}
	return strings.Join(segs, "/")
}

// AC-06: the dispatcher reads every page of the pilot reads against the real router.
func TestCatalogueDispatcherReadsTheRealAPI(t *testing.T) {
	f := setupScopedTokens(t)
	h := f.h
	srv := httptest.NewServer(h.router)
	t.Cleanup(srv.Close)
	c := catalogueClient(t, srv.URL, h.token)
	ctx := context.Background()

	// Eight workspaces carry env and team tags. Half carry both env=prod and team=web.
	s := uuid.NewString()[:8]
	project := models.Project{ID: uuid.New(), OrganizationID: f.org.ID, Name: "catalogue-" + s}
	if err := h.db.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	for i := range 8 {
		ws := models.Workspace{ID: fmt.Sprintf("ws-cat%s%04d", s, i), ProjectID: project.ID, Name: fmt.Sprintf("catalogue-%s-%d", s, i)}
		if err := h.db.Create(&ws).Error; err != nil {
			t.Fatal(err)
		}
		env, team := "dev", "api"
		if i%2 == 0 {
			env, team = "prod", "web"
		}
		tags := [][2]string{{"env", env}, {"team", team}}
		if i%4 == 0 {
			tags = append(tags, [2]string{"owner", ""})
		} else if i == 2 {
			tags = append(tags, [2]string{"owner", "platform"})
		}
		for _, kv := range tags {
			id := ws.ID
			tb := models.TagBinding{ID: fmt.Sprintf("tb-%s%d%s", s, i, kv[0][:1]), Key: kv[0], Value: kv[1], WorkspaceID: &id}
			if err := h.db.Create(&tb).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	var want []string
	if err := h.db.Raw(`
		SELECT w.id FROM workspaces w JOIN projects p ON p.id = w.project_id
		WHERE p.organization_id = ?
		  AND EXISTS (SELECT 1 FROM tag_bindings b WHERE b.workspace_id = w.id AND b.key = 'env' AND b.value = 'prod')
		  AND EXISTS (SELECT 1 FROM tag_bindings b WHERE b.workspace_id = w.id AND b.key = 'team' AND b.value = 'web')
		ORDER BY w.id`, f.org.ID).Scan(&want).Error; err != nil {
		t.Fatal(err)
	}
	pages, err := c.Pages(ctx, "get-api-v2-organizations-name-workspaces", apiclient.Inputs{
		"name": f.org.Name, "page[size]": "3",
		"filter[tagged][0][key]": "env", "filter[tagged][0][value]": "prod",
		"filter[tagged][1][key]": "team", "filter[tagged][1][value]": "web",
	})
	if err != nil {
		t.Fatalf("workspace pages: %v", err)
	}
	if got := idsOf(t, pages); strings.Join(got, ",") != strings.Join(want, ",") || len(pages) < 2 {
		t.Fatalf("filtered workspaces over %d pages = %v, want %v over at least 2 pages", len(pages), got, want)
	}

	// A key-only pair matches both empty and nonempty values.
	var wantMixed []string
	if err := h.db.Raw(`
		SELECT w.id FROM workspaces w JOIN projects p ON p.id = w.project_id
		WHERE p.organization_id = ?
		  AND EXISTS (SELECT 1 FROM tag_bindings b WHERE b.workspace_id = w.id AND b.key = 'env' AND b.value = 'prod')
		  AND EXISTS (SELECT 1 FROM tag_bindings b WHERE b.workspace_id = w.id AND b.key = 'owner')
		ORDER BY w.id`, f.org.ID).Scan(&wantMixed).Error; err != nil {
		t.Fatal(err)
	}
	mixed, err := c.Pages(ctx, "get-api-v2-organizations-name-workspaces", apiclient.Inputs{
		"name": f.org.Name, "page[size]": "3",
		"filter[tagged][0][key]": "env", "filter[tagged][0][value]": "prod",
		"filter[tagged][1][key]": "owner", "filter[tagged][1][value]": "",
	})
	if err != nil {
		t.Fatalf("workspace pages with a key-only pair: %v", err)
	}
	if len(wantMixed) == 0 {
		t.Fatal("the key-only seed matched no workspace; the check would prove nothing")
	}
	if got := idsOf(t, mixed); strings.Join(got, ",") != strings.Join(wantMixed, ",") {
		t.Fatalf("key-only filter = %v, want %v", got, wantMixed)
	}

	// A job with 2,500 events, more than one cursor answer holds (maxEventsPerPoll, 2,000), read by
	// page and by cursor.
	jobID := uuid.MustParse(h.families["jobs"])
	var before int64
	h.db.Model(&models.AnsibleJobEvent{}).Where("job_id = ?", jobID).Count(&before)
	start := int(before) + 1
	events := make([]models.AnsibleJobEvent, 2500)
	for i := range events {
		events[i] = models.AnsibleJobEvent{JobID: jobID, Counter: start + i, Event: "runner_on_ok", Timestamp: time.Now()}
	}
	if err := h.db.CreateInBatches(events, 300).Error; err != nil {
		t.Fatal(err)
	}
	var total int64
	h.db.Model(&models.AnsibleJobEvent{}).Where("job_id = ?", jobID).Count(&total)
	eventPages, err := c.Pages(ctx, "get-api-v2-ansible-jobs-id-events", apiclient.Inputs{"id": jobID.String(), "page[size]": "3"})
	if err != nil {
		t.Fatalf("event pages: %v", err)
	}
	if got := len(idsOf(t, eventPages)); int64(got) != total {
		t.Fatalf("paged events = %d, database = %d", got, total)
	}
	cursorPages, err := c.Cursor(ctx, "get-api-v2-ansible-jobs-id-events", apiclient.Inputs{"id": jobID.String()})
	if err != nil {
		t.Fatalf("cursor events: %v", err)
	}
	if len(cursorPages) < 2 {
		t.Fatalf("%d non-empty cursor answers, want at least 2", len(cursorPages))
	}
	seen := map[string]bool{}
	for _, raw := range cursorPages {
		var doc struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		for _, e := range doc.Data {
			if seen[e.ID] {
				t.Fatalf("event %s read twice by cursor", e.ID)
			}
			seen[e.ID] = true
		}
	}
	if int64(len(seen)) != total {
		t.Fatalf("cursor events = %d, database = %d", len(seen), total)
	}

	// Account details and an organization's inventories.
	if _, err := c.Do(ctx, "get-api-v2-account-details", apiclient.Inputs{}); err != nil {
		t.Fatalf("account details: %v", err)
	}
	var invWant int64
	h.db.Model(&models.AnsibleInventory{}).Where("organization_id = ?", f.org.ID).Count(&invWant)
	invPages, err := c.Pages(ctx, "get-api-v2-organizations-name-ansible-inventories", apiclient.Inputs{"name": f.org.Name, "page[size]": "3"})
	if err != nil {
		t.Fatalf("inventory pages: %v", err)
	}
	if got := len(idsOf(t, invPages)); int64(got) != invWant {
		t.Fatalf("inventories = %d, database = %d", got, invWant)
	}
}

// AC-06: a run log's tail through the dispatcher. Reading past the end of the log buffer falls
// through to object storage, which answers "no more bytes" with an empty 200
// (RunHandlerV2.fetchPhaseLogs). Use an empty object store to exercise that fallback.
func TestCatalogueReadsARunLogTail(t *testing.T) {
	h := setupGoldenHarness(t, v2routes.WithStorage(storagetest.NewMemory()))
	srv := httptest.NewServer(h.router)
	t.Cleanup(srv.Close)
	c := catalogueClient(t, srv.URL, h.token)
	seedGoldenRunLogs(t, h)

	tail, err := c.Text(context.Background(), "get-api-v2-runs-id-logs-plan", apiclient.Inputs{"id": h.families["runs"]}, 20)
	if err != nil {
		t.Fatalf("log tail: %v", err)
	}
	if string(tail.Text) != goldenRunLog[len(goldenRunLog)-20:] || !tail.Truncated || tail.Start != int64(len(goldenRunLog)-20) {
		t.Fatalf("log tail = %q truncated=%v start=%d", tail.Text, tail.Truncated, tail.Start)
	}
	whole, err := c.Text(context.Background(), "get-api-v2-runs-id-logs-apply", apiclient.Inputs{"id": h.families["runs"]}, 0)
	if err != nil || string(whole.Text) != goldenRunLog || whole.Truncated {
		t.Fatalf("whole apply log = %q truncated=%v err=%v", whole.Text, whole.Truncated, err)
	}
}

// mcpInputs names inputs for every MCP-entry operation from the organization's seeded data.
func mcpInputs(t *testing.T, f *scopedTokensFixture) map[string]apiclient.Inputs {
	t.Helper()
	first := func(query string, args ...any) string {
		var id string
		if err := f.h.db.Raw(query, args...).Scan(&id).Error; err != nil || id == "" {
			t.Fatalf("no seeded row for %q: %v", query, err)
		}
		return id
	}
	runID := first(`SELECT r.id FROM runs r JOIN workspaces w ON w.id = r.workspace_id JOIN projects p ON p.id = w.project_id WHERE p.organization_id = ? ORDER BY r.id LIMIT 1`, f.org.ID)
	wsID := first(`SELECT w.id FROM workspaces w JOIN runs r ON r.workspace_id = w.id WHERE r.id = ?`, runID)
	wsName := first(`SELECT name FROM workspaces WHERE id = ?`, wsID)
	invID := first(`
		SELECT i.id::text FROM ansible_inventories i
		WHERE i.organization_id = ?
		  AND EXISTS (SELECT 1 FROM ansible_inventory_hosts h WHERE h.inventory_id = i.id)
		  AND EXISTS (SELECT 1 FROM ansible_inventory_groups g WHERE g.inventory_id = i.id)
		ORDER BY i.id LIMIT 1`, f.org.ID)
	jobID := first(`SELECT j.id::text FROM ansible_jobs j JOIN projects p ON p.id = j.project_id WHERE p.organization_id = ? ORDER BY j.id LIMIT 1`, f.org.ID)
	org := f.org.Name
	planID := first(`SELECT id FROM runs WHERE message = ?`, goldenPlanRunMessage)
	assessmentID := first(`SELECT id FROM runs WHERE message = ?`, goldenAssessmentRunMessage)
	logID := f.h.families["runs"]
	return map[string]apiclient.Inputs{
		"get-api-v2-account-details":                              {},
		"get-api-v2-organizations":                                {},
		"get-api-v2-organizations-name-workspaces":                {"name": org, "include": "current_assessment_result"},
		"get-api-v2-organizations-name-workspaces-workspace_name": {"name": org, "workspace_name": wsName},
		"get-api-v2-workspaces-id":                                {"id": wsID},
		"get-api-v2-workspaces-id-runs":                           {"id": wsID},
		"get-api-v2-runs-id":                                      {"id": runID},
		"get-api-v2-organizations-name-ansible-inventories":       {"name": org},
		"get-api-v2-ansible-inventories-id-hosts":                 {"id": invID},
		"get-api-v2-organizations-name-ansible-jobs":              {"name": org},
		"get-api-v2-ansible-jobs-id":                              {"id": jobID},
		"get-api-v2-ansible-jobs-id-events":                       {"id": jobID},
		"get-api-v2-plans-id-changes":                             {"id": planID},
		"get-api-v2-assessment-results-id":                        {"id": assessmentID},
		"get-api-v2-runs-id-logs-plan":                            {"id": logID},
		"get-api-v2-runs-id-logs-apply":                           {"id": logID},
	}
}

func mcpOperations(t *testing.T, cat catalogue.Catalogue, inputs map[string]apiclient.Inputs) []catalogue.Operation {
	t.Helper()
	var ops []catalogue.Operation
	for _, op := range cat.Operations {
		if op.MCP == nil {
			continue
		}
		if _, ok := inputs[op.Key]; !ok {
			t.Fatalf("%s has an MCP entry but the sweep has no inputs for it; add them to mcpInputs", op.Key)
		}
		ops = append(ops, op)
	}
	if len(ops) == 0 {
		t.Fatal("no MCP-entry operations in the catalogue")
	}
	return ops
}

// AC-09: no projected result of any MCP-entry operation carries a canary from any store that
// holds variables or secrets.
func TestCatalogueProjectionLeaksNoSecret(t *testing.T) {
	f := setupScopedTokens(t, v2routes.WithStorage(storagetest.NewMemory()))
	h := f.h
	seedGoldenRunLogs(t, h)
	srv := httptest.NewServer(h.router)
	t.Cleanup(srv.Close)
	c := catalogueClient(t, srv.URL, h.token)
	ctx := context.Background()
	inputs := mcpInputs(t, f)

	canary := func(store string) string { return "CANARY-" + store + "-" + uuid.NewString()[:8] }
	canaries := map[string]string{}
	exec := func(store, query string, args ...any) {
		if res := h.db.Exec(query, args...); res.Error != nil || res.RowsAffected == 0 {
			t.Fatalf("seed %s: %v (rows %d)", store, res.Error, res.RowsAffected)
		}
	}
	invID := inputs["get-api-v2-ansible-inventories-id-hosts"]["id"]
	jobID := inputs["get-api-v2-ansible-jobs-id"]["id"]
	wsID := inputs["get-api-v2-workspaces-id"]["id"]

	for _, store := range []string{"inventory-vars", "host-vars", "group-vars", "job-extra-vars", "job-secret-vars"} {
		canaries[store] = canary(store)
	}
	exec("inventory-vars", `UPDATE ansible_inventories SET variables = jsonb_build_object('db_password', ?::text) WHERE organization_id = ?`, canaries["inventory-vars"], f.org.ID)
	exec("host-vars", `UPDATE ansible_inventory_hosts SET variables = jsonb_build_object('ansible_password', ?::text) WHERE inventory_id = ?`, canaries["host-vars"], invID)
	exec("group-vars", `UPDATE ansible_inventory_groups SET variables = jsonb_build_object('api_key', ?::text) WHERE inventory_id = ?`, canaries["group-vars"], invID)
	exec("job-extra-vars", `UPDATE ansible_jobs SET extra_vars = jsonb_build_object('token', ?::text) WHERE id = ?`, canaries["job-extra-vars"], jobID)
	exec("job-secret-vars", `UPDATE ansible_jobs SET secret_extra_vars = jsonb_build_object('vault_pass', ?::text) WHERE id = ?`, canaries["job-secret-vars"], jobID)

	for _, sensitive := range []bool{false, true} {
		suffix := map[bool]string{false: "plain", true: "sensitive"}[sensitive]
		tfStore, setStore, tmplStore := "tf-var-"+suffix, "varset-var-"+suffix, "template-var-"+suffix
		canaries[tfStore], canaries[setStore], canaries[tmplStore] = canary(tfStore), canary(setStore), canary(tmplStore)
		v := models.Variable{WorkspaceID: wsID, Key: "catalogue_" + suffix, Value: canaries[tfStore], Sensitive: sensitive, Category: "terraform"}
		if err := h.db.Create(&v).Error; err != nil {
			t.Fatalf("seed %s: %v", tfStore, err)
		}
		set := models.VariableSet{OrganizationID: f.org.ID, Name: "catalogue-" + suffix + "-" + uuid.NewString()[:6], Global: true}
		if err := h.db.Create(&set).Error; err != nil {
			t.Fatalf("seed %s: %v", setStore, err)
		}
		sv := models.VariableSetVariable{VariableSetID: set.ID, Key: "catalogue_" + suffix, Value: canaries[setStore], Sensitive: sensitive, Category: "env"}
		if err := h.db.Create(&sv).Error; err != nil {
			t.Fatalf("seed %s: %v", setStore, err)
		}
		var templateIDText string
		if err := h.db.Raw(`SELECT t.id::text FROM ansible_job_templates t JOIN projects p ON p.id = t.project_id WHERE p.organization_id = ? ORDER BY t.id LIMIT 1`, f.org.ID).Scan(&templateIDText).Error; err != nil || templateIDText == "" {
			t.Fatalf("no seeded job template: %v", err)
		}
		templateID := uuid.MustParse(templateIDText)
		tv := models.AnsibleJobTemplateVariable{JobTemplateID: templateID, Key: "catalogue_" + suffix, Value: canaries[tmplStore], Sensitive: sensitive}
		if err := h.db.Create(&tv).Error; err != nil {
			t.Fatalf("seed %s: %v", tmplStore, err)
		}
	}
	canaries["credential"] = canary("credential")
	cred := models.AnsibleCredential{OrganizationID: f.org.ID, Name: "catalogue-" + uuid.NewString()[:6], Type: models.CredentialTypeSSH, SSHPrivateKey: canaries["credential"]}
	if err := h.db.Create(&cred).Error; err != nil {
		t.Fatalf("seed credential: %v", err)
	}

	canaries["event-data"] = canary("event-data")
	if err := h.db.Create(&models.AnsibleJobEvent{
		JobID: uuid.MustParse(jobID), Counter: 2, Event: "runner_on_ok",
		EventData: models.JobExtraVars{"password": canaries["event-data"]},
	}).Error; err != nil {
		t.Fatalf("seeding event data: %v", err)
	}

	// Read-back: every canary is stored, so its absence below is the projection's doing.
	for store, value := range canaries {
		var hits int64
		if err := h.db.Raw(`
			SELECT (SELECT count(*) FROM ansible_inventories WHERE variables::text LIKE '%' || ? || '%')
			     + (SELECT count(*) FROM ansible_inventory_hosts WHERE variables::text LIKE '%' || ? || '%')
			     + (SELECT count(*) FROM ansible_inventory_groups WHERE variables::text LIKE '%' || ? || '%')
			     + (SELECT count(*) FROM ansible_jobs WHERE extra_vars::text LIKE '%' || ? || '%' OR secret_extra_vars::text LIKE '%' || ? || '%')
			     + (SELECT count(*) FROM variables WHERE value = ?)
			     + (SELECT count(*) FROM variable_set_variables WHERE value = ?)
			     + (SELECT count(*) FROM ansible_job_template_variables WHERE value = ?)
			     + (SELECT count(*) FROM ansible_credentials WHERE ssh_private_key = ?)
 + (SELECT count(*) FROM ansible_job_events WHERE event_data::text LIKE '%' || ? || '%')`,
			value, value, value, value, value, value, value, value, value, value).Scan(&hits).Error; err != nil || hits == 0 {
			t.Fatalf("canary %s is not stored (%v)", store, err)
		}
	}

	// Raw controls: the unprojected responses do carry the canaries the projection must remove.
	for key, store := range map[string]string{
		"get-api-v2-organizations-name-ansible-inventories": "inventory-vars",
		"get-api-v2-ansible-inventories-id-hosts":           "host-vars",
		"get-api-v2-ansible-jobs-id":                        "job-extra-vars",
		"get-api-v2-ansible-jobs-id-events":                 "event-data",
	} {
		resp, err := c.Do(ctx, key, inputs[key])
		if err != nil {
			t.Fatalf("%s raw: %v", key, err)
		}
		if !strings.Contains(string(resp.Body), canaries[store]) {
			t.Fatalf("control: the raw %s response does not carry the %s canary, so the sweep would prove nothing", key, store)
		}
	}

	for _, op := range mcpOperations(t, c.Catalogue(), inputs) {
		if op.Response.MediaType == "text/plain" {
			log, err := c.Text(ctx, op.Key, inputs[op.Key], 0)
			if err != nil || string(log.Text) != goldenRunLog {
				t.Fatalf("%s: reading the seeded log: %v", op.Key, err)
			}
			for store, value := range canaries {
				if strings.Contains(string(log.Text), value) {
					t.Errorf("%s: log contains the %s canary", op.Key, store)
				}
			}
			continue
		}
		resp, err := c.Do(ctx, op.Key, inputs[op.Key])
		if err != nil {
			t.Fatalf("%s: %v", op.Key, err)
		}
		projected, err := c.Project(op.Key, resp.Body)
		if err != nil {
			t.Fatalf("%s: project: %v", op.Key, err)
		}
		for store, value := range canaries {
			if strings.Contains(string(projected), value) {
				t.Errorf("%s: the projected result carries the %s canary", op.Key, store)
			}
		}
		checkProjectedMembers(t, op, resp.Body, projected)
	}
}

// AC-10: tenant reads enforce organization and project grants; caller reads show only the
// caller's own resources; a revoked token is refused on the next call.
func TestCatalogueIsolationAndRevocation(t *testing.T) {
	f := setupScopedTokens(t, v2routes.WithStorage(storagetest.NewMemory()))
	h := f.h
	srv := httptest.NewServer(h.router)
	t.Cleanup(srv.Close)
	ctx := context.Background()
	inputs := mcpInputs(t, f)
	s := uuid.NewString()[:8]

	other := models.Organization{ID: uuid.New(), Name: "catalogue-other-" + s, Email: "other-" + s + "@example.invalid"}
	if err := h.db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	otherTeam := models.Team{ID: uuid.New(), OrganizationID: other.ID, Name: "readers-" + s}
	noGrantTeam := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "no-grants-" + s}
	projectTeam := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "one-project-" + s}
	for _, team := range []*models.Team{&otherTeam, &noGrantTeam, &projectTeam} {
		if err := h.db.Create(team).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := h.db.Create(&models.TeamProjectAccess{TeamID: projectTeam.ID, ProjectID: f.other.ID, Access: new("read")}).Error; err != nil {
		t.Fatal(err)
	}
	otherKey, otherToken, err := f.keys.CreateTeamToken(f.owner.ID, otherTeam.ID, other.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	noGrantKey, noGrantToken, err := f.keys.CreateTeamToken(f.owner.ID, noGrantTeam.ID, f.org.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	projectKey, projectToken, err := f.keys.CreateTeamToken(f.owner.ID, projectTeam.ID, f.org.ID, nil)
	if err != nil {
		t.Fatal(err)
	}

	type caller struct {
		token string
		key   *models.APIKey
		org   string // the one organization the team token belongs to
		ws    string // the single readable workspace for a project-only token
	}
	for name, cl := range map[string]caller{
		"other organization": {token: otherToken, key: otherKey, org: other.Name},
		"no grants":          {token: noGrantToken, key: noGrantKey, org: f.org.Name},
		"one project":        {token: projectToken, key: projectKey, org: f.org.Name, ws: f.wsInQ.ID},
	} {
		token := cl.token
		c := catalogueClient(t, srv.URL, token)
		for _, op := range mcpOperations(t, c.Catalogue(), inputs) {
			if op.Response.MediaType == "text/plain" {
				if _, err := c.Text(ctx, op.Key, inputs[op.Key], 20); !errors.Is(err, apiclient.ErrForbidden) && !errors.Is(err, apiclient.ErrNotFound) {
					t.Errorf("%s: %s answered %v, want a typed 403 or 404", name, op.Key, err)
				}
				continue
			}
			resp, err := c.Do(ctx, op.Key, inputs[op.Key])
			if cl.ws != "" && op.Key == "get-api-v2-organizations-name-workspaces" {
				if err != nil {
					t.Fatalf("%s: listing workspaces: %v", name, err)
				}
				if got := idsOf(t, [][]byte{resp.Body}); len(got) != 1 || got[0] != cl.ws {
					t.Errorf("%s: listed workspaces %v, want only %s", name, got, cl.ws)
				}
				continue
			}
			if op.MCP.Scope == catalogue.ScopeTenant {
				if errors.Is(err, apiclient.ErrForbidden) || errors.Is(err, apiclient.ErrNotFound) {
					continue
				}
				// A collection the API filters to what the caller may read answers with a page
				// that holds none of the organization's resources.
				if err == nil && !strings.Contains(string(resp.Body), f.org.ID.String()) && emptyCollection(resp.Body) {
					continue
				}
				t.Errorf("%s: %s answered %v, want a typed 403 or 404, or a page with none of the organization's resources", name, op.Key, describe(resp, err))
				continue
			}
			if err != nil {
				t.Errorf("%s: caller read %s: %v", name, op.Key, err)
				continue
			}
			checkCallerRead(t, h, name, op.Key, resp.Body, cl.key, cl.org)
		}
	}

	c := catalogueClient(t, srv.URL, otherToken)
	if _, err := c.Do(ctx, "get-api-v2-organizations", apiclient.Inputs{}); err != nil {
		t.Fatalf("before revocation: %v", err)
	}
	if err := f.keys.DeleteTeamToken(otherTeam.ID); err != nil {
		t.Fatal(err)
	}
	for _, op := range mcpOperations(t, c.Catalogue(), inputs) {
		var err error
		if op.Response.MediaType == "text/plain" {
			_, err = c.Text(ctx, op.Key, inputs[op.Key], 20)
		} else {
			_, err = c.Do(ctx, op.Key, inputs[op.Key])
		}
		if !errors.Is(err, apiclient.ErrUnauthorized) {
			t.Errorf("after revocation: %s answered %v, want a typed 401", op.Key, err)
		}
	}
}

// checkCallerRead holds a caller-scope read to the database: account details name the token's
// own account, and the organization list names exactly the organization its team belongs to.
func checkCallerRead(t *testing.T, h *goldenHarness, name, key string, body []byte, apiKey *models.APIKey, org string) {
	t.Helper()
	var doc struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("%s: %s: %v", name, key, err)
	}
	switch key {
	case "get-api-v2-account-details":
		var account struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(doc.Data, &account); err != nil {
			t.Fatalf("%s: account details: %v", name, err)
		}
		var want string
		if err := h.db.Raw(`SELECT user_id::text FROM api_keys WHERE id = ?`, apiKey.ID).Scan(&want).Error; err != nil || want == "" {
			t.Fatalf("%s: the token's account is not in the database: %v", name, err)
		}
		if account.ID != want {
			t.Errorf("%s: account details name %s, want the token's own account %s", name, account.ID, want)
		}
	case "get-api-v2-organizations":
		var orgs []struct {
			Attributes struct {
				Name string `json:"name"`
			} `json:"attributes"`
		}
		if err := json.Unmarshal(doc.Data, &orgs); err != nil {
			t.Fatalf("%s: organizations: %v", name, err)
		}
		var names []string
		for _, o := range orgs {
			names = append(names, o.Attributes.Name)
		}
		if strings.Join(names, ",") != org {
			t.Errorf("%s: the organization list names %v, want only %s", name, names, org)
		}
	default:
		t.Errorf("%s: %s is caller-scoped but the test has no database check for it", name, key)
	}
}

func emptyCollection(body []byte) bool {
	var doc struct {
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return false
	}
	return strings.TrimSpace(string(doc.Data)) == "[]"
}

// checkProjectedMembers asserts every member the projection lists, and the raw first resource
// carries, is in the projected first resource.
func checkProjectedMembers(t *testing.T, op catalogue.Operation, raw, projected []byte) {
	t.Helper()
	first := func(body []byte) map[string]any {
		var doc struct {
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatalf("%s: %v", op.Key, err)
		}
		var one map[string]any
		if json.Unmarshal(doc.Data, &one) == nil && one != nil {
			return one
		}
		var many []map[string]any
		if json.Unmarshal(doc.Data, &many) == nil && len(many) > 0 {
			return many[0]
		}
		return nil
	}
	in, out := first(raw), first(projected)
	if in == nil {
		t.Fatalf("%s: the raw response holds no resource, so the projection proves nothing", op.Key)
	}
	member := func(r map[string]any, path string) (any, bool) {
		var v any = r
		for _, seg := range strings.Split(path, ".") {
			m, ok := v.(map[string]any)
			if !ok {
				return nil, false
			}
			if v, ok = m[seg]; !ok {
				return nil, false
			}
		}
		return v, true
	}
	for _, m := range op.MCP.Projection {
		if _, inRaw := member(in, m); !inRaw {
			continue
		}
		if _, kept := member(out, m); !kept {
			t.Errorf("%s: the projection dropped %s, which the response carries", op.Key, m)
		}
	}
}

func describe(resp *apiclient.Response, err error) string {
	if err != nil {
		return err.Error()
	}
	return fmt.Sprintf("HTTP %d", resp.Status)
}
