// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped to each
// fixture's organization.

//go:build integration

package vcspoll

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	coreansible "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func testDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("connecting: %v", err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("schema: %v", err)
	}
	return db
}

func create(t *testing.T, db *gorm.DB, rows ...any) {
	t.Helper()
	for _, row := range rows {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("creating %T: %v", row, err)
		}
	}
}

// sha is a commit named by a word.
func sha(name string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(name)))[:40] }

// remote is a provider's server that the test changes between ticks. It is GitHub unless azure is set.
type remote struct {
	azure         bool
	mu            sync.Mutex
	branches      map[string]string         // "owner/repo@branch" to commit
	changes       map[string]map[string]any // "base...head" to a comparison
	pulls         map[string][]map[string]any
	omitPull      int // a pull request skipped by a list, but still open
	closedPulls   map[string]map[int]bool
	tags          map[string][]string
	defaults      map[string]string // "owner/repo" to its default branch
	status        int               // answers everything with this status when set
	headers       map[string]string // added to every answer
	repositoryIDs map[string]string // Azure DevOps repository paths to IDs
	// headersAt, when set, limits headers to the requests whose address holds it.
	headersAt    string
	requests     []string
	before       func(*http.Request) // when set, runs before a request is answered
	githubStatus http.HandlerFunc
}

func newRemote() *remote {
	return &remote{
		branches: map[string]string{}, changes: map[string]map[string]any{},
		pulls: map[string][]map[string]any{}, closedPulls: map[string]map[int]bool{}, tags: map[string][]string{}, defaults: map[string]string{}, headers: map[string]string{},
		repositoryIDs: map[string]string{},
	}
}

func (r *remote) closePull(repo string, number int) {
	r.set(func() {
		for i, pr := range r.pulls[repo] {
			if pr["number"] == number {
				r.pulls[repo] = slices.Delete(r.pulls[repo], i, i+1)
				break
			}
		}
		if r.closedPulls[repo] == nil {
			r.closedPulls[repo] = map[int]bool{}
		}
		r.closedPulls[repo][number] = true
	})
}

// onEachProvider runs a test against GitHub and against Azure DevOps.
func onEachProvider(t *testing.T, test func(t *testing.T, r *remote)) {
	t.Helper()
	t.Run("GitHub", func(t *testing.T) { test(t, newRemote()) })
	t.Run("Azure DevOps", func(t *testing.T) {
		r := newRemote()
		r.azure = true
		test(t, r)
	})
}

// connect puts the tenants' connections on one account of the remote's provider: an App installation
// or an Azure DevOps organization.
func (r *remote) connect(t *testing.T, tenants ...*tenant) {
	t.Helper()
	account := tenants[0].conn.InstallationID
	for _, f := range tenants {
		f.conn.InstallationID = account
		if r.azure {
			f.conn.Provider, f.conn.InstallationID = models.VCSProviderAzureDevOps, ""
			f.conn.AccountName, f.conn.AccessToken = account, "ado-token"
		}
		if err := f.db.Save(&f.conn).Error; err != nil {
			t.Fatal(err)
		}
	}
}

// push moves a branch and says how the new commit relates to the last one.
func (r *remote) push(repo, branch, commit, status string, files ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := []map[string]any{}
	for _, f := range files {
		list = append(list, map[string]any{"filename": f})
	}
	r.changes[r.branches[repo+"@"+branch]+"..."+commit] = map[string]any{"status": status, "files": list}
	r.branches[repo+"@"+branch] = commit
}

// compare says how head relates to base, for commits that no push put one after the other.
func (r *remote) compare(base, head, status string) {
	r.set(func() {
		r.changes[base+"..."+head] = map[string]any{"status": status, "files": []map[string]any{}}
	})
}

func (r *remote) set(change func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	change()
}

// count is how many requests named all of the parts.
func (r *remote) count(parts ...string) (n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
next:
	for _, req := range r.requests {
		for _, part := range parts {
			if !strings.Contains(req, part) {
				continue next
			}
		}
		n++
	}
	return n
}

// github serves the remote as GitHub's REST API, with an App that may use it.
func (r *remote) github(t *testing.T) *vcs.GitHubAppManager {
	t.Helper()
	answer := func(w http.ResponseWriter, req *http.Request, body any) {
		raw, _ := json.Marshal(body)
		etag := fmt.Sprintf(`"%x"`, sha256.Sum256(raw))
		w.Header().Set("ETag", etag)
		if req.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = w.Write(raw)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /repos/{owner}/{repo}", func(w http.ResponseWriter, req *http.Request) {
		answer(w, req, map[string]any{"id": 1, "default_branch": r.defaults[req.PathValue("owner")+"/"+req.PathValue("repo")]})
	})
	mux.HandleFunc("GET /repos/{owner}/{repo}/branches/{branch}", func(w http.ResponseWriter, req *http.Request) {
		branch := req.PathValue("branch")
		commit, ok := r.branches[req.PathValue("owner")+"/"+req.PathValue("repo")+"@"+branch]
		if !ok {
			http.NotFound(w, req)
			return
		}
		answer(w, req, map[string]any{"name": branch, "commit": map[string]any{"sha": commit}})
	})
	mux.HandleFunc("GET /repos/{owner}/{repo}/compare/{range}", func(w http.ResponseWriter, req *http.Request) {
		change, ok := r.changes[req.PathValue("range")]
		if !ok {
			http.NotFound(w, req)
			return
		}
		answer(w, req, change)
	})
	mux.HandleFunc("GET /repos/{owner}/{repo}/pulls", func(w http.ResponseWriter, req *http.Request) {
		list := []map[string]any{}
		for _, pr := range r.pulls[req.PathValue("owner")+"/"+req.PathValue("repo")] {
			if pr["number"] != r.omitPull {
				list = append(list, pr)
			}
		}
		answer(w, req, list)
	})
	mux.HandleFunc("GET /repos/{owner}/{repo}/pulls/{number}", func(w http.ResponseWriter, req *http.Request) {
		repo := req.PathValue("owner") + "/" + req.PathValue("repo")
		number, _ := strconv.Atoi(req.PathValue("number"))
		if r.closedPulls[repo][number] {
			answer(w, req, map[string]string{"state": "closed"})
			return
		}
		for _, pr := range r.pulls[repo] {
			if pr["number"] == number {
				answer(w, req, map[string]string{"state": "open"})
				return
			}
		}
		http.NotFound(w, req)
	})
	mux.HandleFunc("GET /repos/{owner}/{repo}/git/matching-refs/tags/", func(w http.ResponseWriter, req *http.Request) {
		refs := []map[string]any{}
		for _, tag := range r.tags[req.PathValue("owner")+"/"+req.PathValue("repo")] {
			refs = append(refs, map[string]any{"ref": "refs/tags/" + tag})
		}
		answer(w, req, refs)
	})
	if r.githubStatus != nil {
		mux.HandleFunc("POST /repos/{owner}/{repo}/statuses/{commit}", r.githubStatus)
	}
	server := r.serve(t, mux)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_APP_ID", "1")
	t.Setenv("GITHUB_APP_NAME", "stackweaver-poll-test")
	t.Setenv("GITHUB_APP_PRIVATE_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})))
	t.Setenv("GITHUB_APP_PRIVATE_KEY_PATH", "")
	manager, err := vcs.NewGitHubAppManager()
	if err != nil || !manager.IsEnabled() {
		t.Fatalf("configuring the GitHub App: %v", err)
	}
	manager.SetEndpoints(server.URL, server.URL)
	return manager
}

// azureDevOps serves the remote as Azure DevOps' REST API. The owner of a repository is its project.
func (r *remote) azureDevOps(t *testing.T) *vcs.AzureDevOpsManager {
	t.Helper()
	const base = "GET /{organization}/{project}/_apis/git/repositories/{repo}"
	repoOf := func(req *http.Request) string { return req.PathValue("project") + "/" + req.PathValue("repo") }
	answer := func(w http.ResponseWriter, body map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	}
	mux := http.NewServeMux()
	repository := func(path, id string) map[string]any {
		project, name, _ := strings.Cut(path, "/")
		return map[string]any{
			"id": id, "name": name, "project": map[string]string{"name": project},
			"defaultBranch": "refs/heads/" + r.defaults[path],
		}
	}
	mux.HandleFunc("GET /{organization}/_apis/git/repositories", func(w http.ResponseWriter, _ *http.Request) {
		list := []map[string]any{}
		for path, id := range r.repositoryIDs {
			list = append(list, repository(path, id))
		}
		answer(w, map[string]any{"value": list})
	})
	mux.HandleFunc(base, func(w http.ResponseWriter, req *http.Request) {
		path := repoOf(req)
		id := r.repositoryIDs[path]
		if len(r.repositoryIDs) == 0 {
			id = "1"
		}
		if id == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		answer(w, repository(path, id))
	})
	mux.HandleFunc(base+"/refs", func(w http.ResponseWriter, req *http.Request) {
		refs := []map[string]any{}
		if req.URL.Query().Get("filter") == "tags/" {
			for _, tag := range r.tags[repoOf(req)] {
				refs = append(refs, map[string]any{"name": "refs/tags/" + tag, "objectId": sha(tag)})
			}
		} else {
			for name, commit := range r.branches {
				if branch, ok := strings.CutPrefix(name, repoOf(req)+"@"); ok {
					refs = append(refs, map[string]any{"name": "refs/heads/" + branch, "objectId": commit})
				}
			}
		}
		answer(w, map[string]any{"value": refs})
	})
	mux.HandleFunc(base+"/diffs/commits", func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		change, ok := r.changes[q.Get("baseVersion")+"..."+q.Get("targetVersion")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		body := map[string]any{"aheadCount": 0, "behindCount": 0}
		if status := change["status"]; status != "behind" {
			body["aheadCount"] = 1
		}
		if status := change["status"]; status != "ahead" {
			body["behindCount"] = 1
		}
		files := change["files"].([]map[string]any)
		top, _ := strconv.Atoi(q.Get("$top"))
		skip, _ := strconv.Atoi(q.Get("$skip"))
		end := min(skip+top, len(files))
		changes := []map[string]any{}
		for _, f := range files[min(skip, end):end] {
			changes = append(changes, map[string]any{"item": map[string]any{"path": "/" + f["filename"].(string)}})
		}
		body["changes"] = changes
		if end == len(files) {
			body["allChangesIncluded"] = true
		}
		answer(w, body)
	})
	mux.HandleFunc(base+"/commits/{commit}", func(w http.ResponseWriter, req *http.Request) {
		answer(w, map[string]any{"commitId": req.PathValue("commit"), "author": map[string]any{"name": "Ada"}})
	})
	mux.HandleFunc(base+"/pullrequests", func(w http.ResponseWriter, req *http.Request) {
		list := []map[string]any{}
		for _, pr := range r.pulls[repoOf(req)] {
			if pr["number"] == r.omitPull {
				continue
			}
			head, target := pr["head"].(map[string]any), pr["base"].(map[string]any)
			var fork map[string]any
			if head["repo"].(map[string]any)["id"] != target["repo"].(map[string]any)["id"] {
				fork = map[string]any{"name": "refs/heads/" + head["ref"].(string)}
			}
			list = append(list, map[string]any{
				"forkSource": fork, "pullRequestId": pr["number"], "createdBy": map[string]any{"displayName": "Ada"},
				"sourceRefName": "refs/heads/" + head["ref"].(string), "lastMergeSourceCommit": map[string]any{"commitId": head["sha"]},
				"targetRefName": "refs/heads/" + target["ref"].(string), "lastMergeTargetCommit": map[string]any{"commitId": target["sha"]},
			})
		}
		answer(w, map[string]any{"value": list})
	})
	mux.HandleFunc(base+"/pullrequests/{number}", func(w http.ResponseWriter, req *http.Request) {
		repo := repoOf(req)
		number, _ := strconv.Atoi(req.PathValue("number"))
		if r.closedPulls[repo][number] {
			answer(w, map[string]any{"status": "completed"})
			return
		}
		for _, pr := range r.pulls[repo] {
			if pr["number"] == number {
				answer(w, map[string]any{"status": "active"})
				return
			}
		}
		http.NotFound(w, req)
	})
	manager := &vcs.AzureDevOpsManager{}
	manager.SetEndpoint(r.serve(t, mux).URL)
	return manager
}

// serve lists the requests to a provider's API, and answers with the remote's status and headers.
func (r *remote) serve(t *testing.T, api http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasSuffix(req.URL.Path, "/access_tokens") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"token":"ghs","expires_at":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
			return
		}
		r.mu.Lock()
		before := r.before
		r.mu.Unlock()
		if before != nil {
			before(req)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		r.requests = append(r.requests, req.URL.Path)
		if strings.Contains(req.URL.String(), r.headersAt) {
			for name, value := range r.headers {
				w.Header().Set(name, value)
			}
		}
		if r.status != 0 {
			w.WriteHeader(r.status)
			return
		}
		api.ServeHTTP(w, req)
	}))
	t.Cleanup(server.Close)
	return server
}

// tenant is an organization whose workspace, playbook, push-launched template and inventory track
// main of repo through its own connection.
type tenant struct {
	db        *gorm.DB
	repo      string
	org       models.Organization
	project   models.Project
	conn      models.VCSConnection
	workspace models.Workspace
	playbook  models.AnsiblePlaybook
	inventory models.AnsibleInventory
	template  models.AnsibleJobTemplate
}

func newTenant(t *testing.T, db *gorm.DB, repo string) *tenant {
	t.Helper()
	sfx := uuid.NewString()[:8]
	f := &tenant{db: db, repo: repo, org: models.Organization{ID: uuid.New(), Name: "poll-" + sfx}}
	f.project = models.Project{ID: uuid.New(), OrganizationID: f.org.ID, Name: "poll-" + sfx}
	f.conn = models.VCSConnection{
		ID: uuid.New(), OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub,
		InstallationID: "poll-" + sfx, AccountName: "acme",
	}
	f.workspace = models.Workspace{
		ProjectID: f.project.ID, Name: "ws-" + sfx, VCSConnectionID: &f.conn.ID, VCSRepository: repo, VCSBranch: "main",
		AutoQueueRuns: true, SpeculativeEnabled: true, ExecutionMode: "remote", WorkingDirectory: "infra", FileTriggersEnabled: true,
	}
	f.playbook = models.AnsiblePlaybook{
		ID: uuid.New(), ProjectID: f.project.ID, Name: "site-" + sfx, VCSConnectionID: &f.conn.ID,
		VCSRepository: repo, VCSBranch: "main", PlaybookPath: "ansible/site.yml",
	}
	f.inventory = models.AnsibleInventory{
		ID: uuid.New(), OrganizationID: f.org.ID, Name: "hosts-" + sfx, Type: models.InventoryTypeVCS, VCSConnectionID: &f.conn.ID,
		VCSRepository: repo, VCSBranch: "main", InventoryPath: "hosts.yml",
	}
	plain := models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.org.ID, Name: "static-" + sfx}
	f.template = models.AnsibleJobTemplate{
		ID: uuid.New(), ProjectID: f.project.ID, Name: "deploy-" + sfx, PlaybookID: f.playbook.ID, InventoryID: plain.ID,
		LaunchOnWebhook: true, AllowSimultaneous: true,
	}
	create(t, db, &f.org)
	t.Cleanup(func() {
		db.Delete(&models.WebhookEvent{}, "repository = ?", repo)
		db.Delete(&models.AnsibleJob{}, "project_id = ?", f.project.ID)
		db.Delete(&models.WorkItem{}, "organization_id = ?", f.org.ID)
		db.Delete(&models.AnsibleJobTemplate{}, "project_id = ?", f.project.ID)
		db.Delete(&models.Organization{}, "id = ?", f.org.ID)
	})
	create(t, db, models.NewHostedPool(f.org.ID), &f.project, &f.conn, &f.workspace, &f.playbook, &f.inventory, &plain, &f.template)
	return f
}

// did is how much work exists for a tenant.
type did struct{ runs, snapshots, syncs, jobs int64 }

func (f *tenant) did(t *testing.T) did {
	t.Helper()
	var d did
	for _, q := range []struct {
		into  *int64
		model any
		where string
		arg   any
	}{
		{&d.runs, &models.Run{}, "workspace_id = ?", f.workspace.ID},
		{&d.snapshots, &models.WorkItem{}, "playbook_id = ?", f.playbook.ID},
		{&d.syncs, &models.WorkItem{}, "inventory_id = ?", f.inventory.ID},
		{&d.jobs, &models.AnsibleJob{}, "template_id = ?", f.template.ID},
	} {
		if err := f.db.Model(q.model).Where(q.where, q.arg).Count(q.into).Error; err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func (f *tenant) expect(t *testing.T, when string, want did) {
	t.Helper()
	if got := f.did(t); got != want {
		t.Errorf("%s: %+v, want %+v", when, got, want)
	}
}

func (f *tenant) target(t *testing.T) *models.VCSPollTarget {
	t.Helper()
	var target models.VCSPollTarget
	if err := f.db.First(&target, "vcs_connection_id = ? AND repository = ?", f.conn.ID, f.repo).Error; err != nil {
		t.Fatal(err)
	}
	return &target
}

func (f *tenant) checkpoint(t *testing.T, branch string) *models.VCSRefCheckpoint {
	t.Helper()
	var cp models.VCSRefCheckpoint
	if err := f.db.First(&cp, "target_id = ? AND branch = ?", f.target(t).ID, branch).Error; err != nil {
		t.Fatal(err)
	}
	return &cp
}

// rig is a poller on the shared test database that claims only its tenants' targets, so that it
// leaves the rows of tests that run beside it alone.
type rig struct {
	*Poller
	db      *gorm.DB
	remote  *remote
	tenants []*tenant
}

func newRig(t *testing.T, db *gorm.DB, r *remote, tenants ...*tenant) *rig {
	t.Helper()
	jobs, playbooks := repository.NewAnsibleJobRepository(db), repository.NewAnsiblePlaybookRepository(db)
	inventories, templates := repository.NewAnsibleInventoryRepository(db), repository.NewAnsibleJobTemplateRepository(db)
	items := coreansible.NewWorkItemService(db, nil)
	service := coreansible.NewJobService(jobs, playbooks, inventories, templates, repository.NewProjectRepository(db), nil)
	service.SetWorkItems(items)
	health := repository.NewVCSConnectionHealthRepository(db)
	observer := vcs.NewObserver(health.RecordCall)
	var app *vcs.GitHubAppManager
	var ado *vcs.AzureDevOpsManager
	if r.azure {
		ado = r.azureDevOps(t)
		ado.SetObserver(observer)
		for _, f := range tenants {
			if f.conn.Provider != models.VCSProviderAzureDevOps {
				r.connect(t, f)
			}
		}
	} else {
		app = r.github(t)
		app.SetObserver(observer)
	}
	d := &vcsdispatch.Dispatcher{
		Connections: repository.NewVCSConnectionRepository(db), Workspaces: repository.NewWorkspaceRepository(db),
		Runs: repository.NewRunRepository(db), Inventories: inventories, Playbooks: playbooks,
		Events: repository.NewWebhookEventRepository(db), WorkItems: items, Templates: templates, Jobs: service,
		Modules: repository.NewModuleRepository(db), ModuleVersions: repository.NewModuleVersionRepository(db),
		Polls: repository.NewVCSPollRepository(db), Providers: vcs.NewProviderRegistry(app, ado, nil, nil),
	}
	g := &rig{Poller: New(d, health, Settings{Enabled: true, Interval: time.Minute}), db: db, remote: r, tenants: tenants}
	g.claim = func(ctx context.Context, _ int, lease time.Duration, _ []uuid.UUID) ([]models.VCSPollTarget, error) {
		if err := d.Polls.Reconcile(ctx); err != nil {
			return nil, err
		}
		var claimed []models.VCSPollTarget
		err := db.WithContext(ctx).Raw(`UPDATE vcs_poll_targets SET next_poll_at = now() + ? * interval '1 microsecond'
			WHERE vcs_connection_id IN ? AND next_poll_at <= now() RETURNING *`, lease.Microseconds(), g.connections()).Scan(&claimed).Error
		return claimed, err
	}
	return g
}

func (g *rig) connections() []uuid.UUID {
	ids := []uuid.UUID{}
	for _, f := range g.tenants {
		ids = append(ids, f.conn.ID)
	}
	return ids
}

// tick polls every target of the rig's tenants, due or not.
func (g *rig) tick(t *testing.T) {
	t.Helper()
	if err := g.db.Model(&models.VCSPollTarget{}).Where("vcs_connection_id IN ?", g.connections()).
		Update("next_poll_at", time.Now().Add(-time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	if err := g.Tick(t.Context()); err != nil {
		t.Fatalf("ticking: %v", err)
	}
}

func repoName() string { return "acme/poll-" + uuid.NewString()[:8] }
