// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Integration tests for the division of an organization's cache by agent pool (#1462): what a job is
// offered, what a job or a launcher can read, and what a completed job hands to its launcher.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run 'TestCache'

//go:build integration

package handlers

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/cachejanitor"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// poolSide is one pool of organization A and the launcher that serves it.
type poolSide struct {
	name   string
	pool   uuid.UUID
	key    string
	runner *models.Runner
}

// poolSides are two customer pools of organization A and its hosted pool.
func (f *hostedRunnerFixture) poolSides(t *testing.T) []poolSide {
	t.Helper()
	var hosted models.AgentPool
	if err := f.db.First(&hosted, "organization_id = ? AND kind = ?", f.orgA, models.AgentPoolKindHosted).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&hosted).Update("placement_group", f.group).Error; err != nil {
		t.Fatal(err)
	}
	return []poolSide{
		{"customer", f.poolA, "a1", f.runnerA1},
		{"second customer", *f.runnerA3.AgentPoolID, "a3", f.runnerA3},
		{"hosted", hosted.ID, "hosted", f.runner},
	}
}

// moveRun puts a claimed run on a side's pool and launcher.
func (f *agentPrepFixture) moveRun(t *testing.T, run *models.Run, s poolSide) {
	t.Helper()
	allowWorkspace(t, f.db, s.pool, run.WorkspaceID)
	if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Updates(map[string]any{"agent_pool_id": s.pool, "runner_id": s.runner.ID}).Error; err != nil {
		t.Fatal(err)
	}
}

// moveJob puts a claimed Ansible job on a side's pool and launcher.
func (f *agentPrepFixture) moveJob(t *testing.T, job *models.AnsibleJob, s poolSide) {
	t.Helper()
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).Updates(map[string]any{"agent_pool_id": s.pool, "runner_id": s.runner.ID}).Error; err != nil {
		t.Fatal(err)
	}
}

// deletedPool is the id of a pool organization A no longer has.
func (f *agentPrepFixture) deletedPool(t *testing.T) uuid.UUID {
	t.Helper()
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: f.orgA, Name: "cache-gone-" + uuid.NewString()[:8]}
	if err := f.db.Create(pool).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Delete(pool).Error; err != nil {
		t.Fatal(err)
	}
	return pool.ID
}

// seedNamedPoolEntry stores an entry of one pool's part of organization A's cache by name.
func (f *agentPrepFixture) seedNamedPoolEntry(t *testing.T, store *snapshotStore, pool *uuid.UUID, kind, name, version, platform, content string, created time.Time) *models.CacheEntry {
	t.Helper()
	e := f.seedPoolCacheEntry(t, store, f.orgA, pool, kind, []byte(content))
	if err := f.db.Model(&models.CacheEntry{}).Where("id = ?", e.ID).Updates(map[string]any{"name": name, "version": version, "platform": platform, "created_at": created}).Error; err != nil {
		t.Fatal(err)
	}
	return e
}

func TestCache_ReadsStayInThePool(t *testing.T) {
	hf := setupHostedRunnerFixture(t)
	f := hf.agentPrepFixture
	store := newSnapshotStore()
	r, svc, h := f.cacheRouterWithHandler(store)
	inventoryRepo := repository.NewAnsibleInventoryRepository(f.db)
	h.SetWorkItems(ansible.NewWorkItemRuntime(f.db, ansible.NewInventoryService(inventoryRepo, repository.NewOrganizationRepository(f.db)), nil))
	sides := hf.poolSides(t)

	entries := make([]*models.CacheEntry, len(sides))
	for i, s := range sides {
		entries[i] = f.seedPoolCacheEntry(t, store, f.orgA, &s.pool, "tofu", []byte("tofu of the "+s.name+" pool"))
	}
	poolless := f.seedPoolCacheEntry(t, store, f.orgA, nil, "tofu", []byte("tofu from before pools"))
	contents := []string{"tofu of the ", "tofu from before pools"}

	for i, s := range sides {
		t.Run(s.name, func(t *testing.T) {
			// readsOwnOnly reads every entry through path as key: its own is served, the others are not.
			readsOwnOnly := func(what, key string, refused int, path func(sum string) string) {
				t.Helper()
				for j, e := range append(slices.Clone(entries), poolless) {
					got := cacheDo(t, r, key, http.MethodGet, path(e.SHA256), nil)
					if j == i {
						if want := "tofu of the " + s.name + " pool"; got.Code != http.StatusOK || got.Body.String() != want {
							t.Errorf("%s on its own pool's entry: %d %q, want 200 and the content", what, got.Code, got.Body.String())
						}
						continue
					}
					if got.Code != refused {
						t.Errorf("%s on entry %d, which its pool does not hold: %d %q, want %d", what, j, got.Code, got.Body.String(), refused)
					}
					if slices.ContainsFunc(contents, func(content string) bool { return strings.Contains(got.Body.String(), content) }) {
						t.Errorf("%s on entry %d was refused with content: %q", what, j, got.Body.String())
					}
				}
			}
			blob := func(id string) func(string) string {
				return func(sum string) string { return "/api/v2/runner/jobs/" + id + "/blob/cache/tofu/" + sum }
			}

			run := f.seedRun(t, f.runnerA1)
			f.moveRun(t, run, s)
			if code, _ := f.mintJobToken(t, r, svc, s.key, run.ID, "run-job"); code != http.StatusOK {
				t.Fatalf("minting the run's token: %d", code)
			}
			readsOwnOnly("a run", "run-job", http.StatusForbidden, blob(run.ID))

			job := f.seedJob(t, nil, f.runnerA1)
			f.moveJob(t, job, s)
			if code, _ := f.mintJobToken(t, r, svc, s.key, job.ID.String(), "ansible-job"); code != http.StatusOK {
				t.Fatalf("minting the Ansible job's token: %d", code)
			}
			readsOwnOnly("an Ansible job", "ansible-job", http.StatusForbidden, blob(job.ID.String()))

			item := &models.WorkItem{
				OrganizationID: f.orgA, ProjectID: &f.projectA, Kind: models.WorkItemInventoryFileSync, InventoryID: &f.inventory,
				Status: models.WorkItemStatusRunning, AgentPoolID: &s.pool, RunnerID: &s.runner.ID, Attempt: 1,
			}
			if err := f.db.Create(item).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Where("id = ?", item.ID).Delete(&models.WorkItem{}) })
			key, _, err := svc.CreateJobToken(f.orgA, &s.pool, apikey.JobPrincipal{Kind: models.JobTypeWorkItem, JobID: item.ID, RunnerID: s.runner.ID, Attempt: 1}, time.Now().Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Where("id = ?", key.ID).Delete(&models.APIKey{}) })
			f.keys["item-job"] = key
			readsOwnOnly("a sync work item", "item-job", http.StatusForbidden, blob(item.ID))

			readsOwnOnly("the launcher", s.key, http.StatusNotFound, func(sum string) string {
				return cachePath("tofu", sum, url.Values{"organization": {f.orgA.String()}})
			})
		})
	}
}

func TestCacheDescriptor_RunIsOfferedItsPoolsEntries(t *testing.T) {
	hf := setupHostedRunnerFixture(t)
	f := hf.agentPrepFixture
	store := newSnapshotStore()
	r, svc := f.cacheRouter(store)
	sides := hf.poolSides(t)
	gone := f.deletedPool(t)
	now := time.Now()

	const null = "registry.opentofu.org/hashicorp/null"
	want := make([][]string, len(sides))
	var hashes string
	seed := func(pool *uuid.UUID, label string) []string {
		tofu := f.seedNamedPoolEntry(t, store, pool, "tofu", "tofu", "1.10.6", "linux_amd64", "tofu "+label, now)
		provider := f.seedNamedPoolEntry(t, store, pool, "provider", null, "3.2.4", "linux_amd64", "null "+label, now)
		hashes += `    "zh:` + provider.SHA256 + "\",\n"
		sums := []string{tofu.SHA256, provider.SHA256}
		slices.Sort(sums)
		return sums
	}
	for i, s := range sides {
		want[i] = seed(&s.pool, s.name)
	}
	seed(nil, "without a pool")
	seed(&gone, "of a deleted pool")
	lock := "provider \"" + null + "\" {\n  version = \"3.2.4\"\n  hashes = [\n" + hashes + "  ]\n}\n"

	for i, s := range sides {
		t.Run(s.name, func(t *testing.T) {
			run := f.seedRunWithConfig(t, store, gzTar(t, map[string]string{"main.tf": "", ".terraform.lock.hcl": lock}))
			if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).Update("tofu_version", "1.10.6").Error; err != nil {
				t.Fatal(err)
			}
			f.moveRun(t, run, s)
			code, tok := f.mintJobToken(t, r, svc, s.key, run.ID, "job")
			if code != http.StatusOK {
				t.Fatalf("mint: %d", code)
			}
			if got := descriptorShas(tok.Cache); !slices.Equal(got, want[i]) {
				t.Errorf("the job token offers %v, want its pool's %v", got, want[i])
			}
			arts, _ := artifactsAs(t, r, "job", run.ID, "")
			if got := descriptorShas(arts.Cache); !slices.Equal(got, want[i]) {
				t.Errorf("the artifacts offer %v, want its pool's %v", got, want[i])
			}
		})
	}
}

func TestCacheDescriptor_AnsibleJobIsOfferedItsPoolsEntries(t *testing.T) {
	hf := setupHostedRunnerFixture(t)
	f := hf.agentPrepFixture
	store := newSnapshotStore()
	r, svc := f.cacheRouter(store)
	sides := hf.poolSides(t)[:2]
	gone := f.deletedPool(t)

	const repo = "https://github.com/example/c.git"
	commits := []string{"1111111111111111111111111111111111111111", "2222222222222222222222222222222222222222", "3333333333333333333333333333333333333333", "4444444444444444444444444444444444444444"}
	created := time.Now().Add(-time.Hour)
	seed := func(pool *uuid.UUID, label, commit string) []string {
		// Each part is newer than the one before it, so choosing the newest across pools shows.
		created = created.Add(time.Minute)
		sums := []string{
			f.seedNamedPoolEntry(t, store, pool, "collection", "ansible.posix", "2.2.2", "", "posix "+label, created).SHA256,
			f.seedNamedPoolEntry(t, store, pool, "collection", "community.general", "9.4.0", "", "general "+label, created).SHA256,
			f.seedNamedPoolEntry(t, store, pool, "role", "geerlingguy.pip", "3.0.3@"+commit, "", "pip "+label, created).SHA256,
			f.seedNamedPoolEntry(t, store, pool, "git", repo, commit, "", "git "+label, created).SHA256,
		}
		slices.Sort(sums)
		return sums
	}
	want := [][]string{seed(&sides[0].pool, sides[0].name, commits[0]), seed(&sides[1].pool, sides[1].name, commits[1])}
	seed(nil, "without a pool", commits[2])
	seed(&gone, "of a deleted pool", commits[3])

	now := time.Now()
	pb := f.seedPlaybook(t, playbookSpec{cachedAt: &now, commit: "abc"})
	reqs := "collections:\n  - name: ansible.posix\n    version: 2.2.2\n  - community.general\n  - name: " + repo + "\n    type: git\n    version: main\nroles:\n  - name: geerlingguy.pip\n    version: 3.0.3\n"
	f.publishFixtureSnapshot(t, pb, store, gzTar(t, map[string]string{"site.yml": "", "requirements.yml": reqs}))
	for i, s := range sides {
		t.Run(s.name, func(t *testing.T) {
			job := f.seedSnapshotJob(t, pb, f.runnerA1)
			f.moveJob(t, job, s)
			code, tok := f.mintJobToken(t, r, svc, s.key, job.ID.String(), "job")
			if code != http.StatusOK {
				t.Fatalf("mint: %d", code)
			}
			if got := descriptorShas(tok.Cache); !slices.Equal(got, want[i]) {
				t.Errorf("the job is offered %v, want its pool's %v", got, want[i])
			}
		})
	}
}

func TestCachePromotion_SkipsOnlyWhatItsPoolHolds(t *testing.T) {
	f := setupAgentPrepFixture(t)
	f.cleanupPromotions(t)
	store := newSnapshotStore()
	r, svc := f.promotionRouter(store)
	now := time.Now()
	const commit = "@0123456789abcdef0123456789abcdef01234567"
	f.seedNamedPoolEntry(t, store, &f.poolA, "collection", "ansible.posix", "2.2.2", "", "posix, own pool", now)
	f.seedNamedPoolEntry(t, store, f.runnerA3.AgentPoolID, "collection", "community.general", "9.4.0", "", "general, other pool", now)
	f.seedNamedPoolEntry(t, store, f.runnerA3.AgentPoolID, "role", "geerlingguy.pip", "3.0.3"+commit, "", "pip, other pool", now)
	f.seedNamedPoolEntry(t, store, nil, "collection", "amazon.aws", "8.0.0", "", "aws, no pool", now)

	f.completeWithManifest(t, r, svc, "completed", &runnercontract.CacheManifest{Entries: []runnercontract.CacheEntry{
		{Kind: runnercontract.CacheKindCollection, Name: "ansible.posix", Version: "2.2.2"},
		{Kind: runnercontract.CacheKindCollection, Name: "community.general", Version: "9.4.0"},
		{Kind: runnercontract.CacheKindRole, Name: "geerlingguy.pip", Version: "3.0.3"},
		{Kind: runnercontract.CacheKindCollection, Name: "amazon.aws", Version: "8.0.0"},
	}})
	var got []string
	for _, p := range f.heartbeatPromotions(t, r, "a1", f.runnerA1).CachePromotions {
		got = append(got, p.Entry.Name)
	}
	slices.Sort(got)
	if want := []string{"amazon.aws", "community.general", "geerlingguy.pip"}; !slices.Equal(got, want) {
		t.Errorf("the job's launcher is asked for %v, want %v: everything its own pool does not hold", got, want)
	}
}

// Two pools store the same artifact under their own promotions, and after the cleanup evicts one
// pool's copy the other's is still served (AC-06). The sweep acts on every organization, so the test
// has a database of its own.
func TestCache_TwoPoolsStoreTheSameArtifact(t *testing.T) {
	db := dbtest.Throwaway(t, "sw_cache_pools_", nil)
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	f := setupAgentPrepFixtureWith(t, db)
	store := newSnapshotStore()
	r, _ := f.cacheRouter(store)
	tofu := runnercontract.CacheEntry{Kind: runnercontract.CacheKindTofu, Name: "tofu", Version: "1.10.0"}
	body := []byte("tofu 1.10.0")
	path := cachePath("tofu", sha256Hex(body), url.Values{"organization": {f.orgA.String()}})
	sides := []poolSide{{"first", f.poolA, "a1", f.runnerA1}, {"second", *f.runnerA3.AgentPoolID, "a3", f.runnerA3}}
	for _, s := range sides {
		p := f.seedPromotion(t, f.orgA, &s.pool, s.runner, tofu)
		if got := cacheDo(t, r, s.key, http.MethodPut, cachePath("tofu", sha256Hex(body), uploadQuery(p, tofu)), body); got.Code != http.StatusCreated {
			t.Fatalf("the %s pool's upload: %d, want 201 (%s)", s.name, got.Code, got.Body.String())
		}
	}
	for _, s := range sides {
		if got := cacheDo(t, r, s.key, http.MethodGet, path, nil); got.Code != http.StatusOK || got.Body.String() != string(body) {
			t.Errorf("the %s pool reads %d %q, want its copy", s.name, got.Code, got.Body.String())
		}
	}

	// Room for one copy, and the first pool's was used longer ago.
	if err := db.Model(&models.Organization{}).Where("id = ?", f.orgA).Update("cache_size_limit", len(body)).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&models.CacheEntry{}).Where("agent_pool_id = ?", f.poolA).Update("last_used_at", time.Now().Add(-time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	if err := (&cachejanitor.Janitor{DB: db, Store: store, DefaultLimit: 1 << 30}).Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := cacheDo(t, r, "a1", http.MethodGet, path, nil); got.Code != http.StatusNotFound {
		t.Errorf("the first pool reads its evicted copy: %d, want 404", got.Code)
	}
	if got := cacheDo(t, r, "a3", http.MethodGet, path, nil); got.Code != http.StatusOK || got.Body.String() != string(body) {
		t.Errorf("the second pool reads %d %q after the first pool's eviction, want its copy", got.Code, got.Body.String())
	}
}

// sweepOnRecord runs a sweep when an upload checks its object, right before it records the entry, and
// lets the upload go on once the sweep waits for it or is done. Every object reads as abandoned.
type sweepOnRecord struct {
	*snapshotStore
	db    *gorm.DB
	swept chan error
	once  sync.Once
}

func (s *sweepOnRecord) List(ctx context.Context, prefix string) ([]storage.ObjectInfo, error) {
	objects, err := s.snapshotStore.List(ctx, prefix)
	for i := range objects {
		objects[i].LastModified = time.Now().Add(-25 * time.Hour)
	}
	return objects, err
}

func (s *sweepOnRecord) GetStream(ctx context.Context, key string) (io.ReadCloser, error) {
	var err error
	s.once.Do(func() { err = s.sweep(ctx) })
	if err != nil {
		return nil, err
	}
	return s.snapshotStore.GetStream(ctx, key)
}

func (s *sweepOnRecord) sweep(ctx context.Context) error {
	done := make(chan error, 1)
	go func() {
		done <- (&cachejanitor.Janitor{DB: s.db, Store: s, DefaultLimit: 1 << 30}).Sweep(ctx)
	}()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		select {
		case err := <-done:
			s.swept <- err
			return nil
		default:
		}
		var waiting int
		if err := s.db.Raw(`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
			AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`).Scan(&waiting).Error; err != nil {
			return err
		}
		if waiting > 0 {
			go func() { s.swept <- <-done }()
			return nil
		}
	}
	return errors.New("the sweep neither waited for the upload nor finished")
}

// A sweep that finds an upload's object while the upload is being recorded waits for it, and then
// keeps the object the new entry names (#1462, AC-12). The sweep acts on every organization, so the
// test has a database of its own.
func TestCache_SweepWaitsForTheUploadBeingRecorded(t *testing.T) {
	db := dbtest.Throwaway(t, "sw_cache_record_", nil)
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	f := setupAgentPrepFixtureWith(t, db)
	store := &sweepOnRecord{snapshotStore: newSnapshotStore(), db: db, swept: make(chan error, 1)}
	r, _, h := f.cacheRouterWithHandler(store.snapshotStore)
	h.storageClient = store
	tofu := runnercontract.CacheEntry{Kind: runnercontract.CacheKindTofu, Name: "tofu", Version: "1.10.0"}
	body := []byte("tofu 1.10.0")
	p := f.seedPromotion(t, f.orgA, &f.poolA, f.runnerA1, tofu)
	if got := cacheDo(t, r, "a1", http.MethodPut, cachePath("tofu", sha256Hex(body), uploadQuery(p, tofu)), body); got.Code != http.StatusCreated {
		t.Errorf("the upload answered %d, want 201 (%s)", got.Code, got.Body.String())
	}
	select {
	case err := <-store.swept:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the sweep did not finish after the upload")
	}
	if n := f.cacheRows(t, f.orgA); n != 1 {
		t.Errorf("%d entries after the sweep, want the uploaded one", n)
	}
	if _, err := store.Get(t.Context(), models.CacheObjectKey(f.orgA, f.poolA, "tofu", sha256Hex(body))); err != nil {
		t.Errorf("the object of the uploaded entry: %v", err)
	}
}
