// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Integration tests for the per-organization cache routes (#933, D7, AC34): a job token reads only
// its organization's entries through the blob route and writes none; a launcher writes through
// PUT /runner/cache/:kind/:sha256 only for an organization it serves, and the API re-hashes the
// body and refuses a mismatch with the key; GET /runner/cache/:kind/:sha256 serves a customer
// launcher its pool's organization and a hosted launcher the organizations whose work it holds.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestCache

//go:build integration

package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func (f *agentPrepFixture) cacheRouter(t *testing.T, store *snapshotStore) (*gin.Engine, *apikey.Service) {
	t.Helper()
	r, svc, _ := f.cacheRouterWithHandler(t, store)
	return r, svc
}

func (f *agentPrepFixture) cacheRouterWithHandler(t *testing.T, store *snapshotStore) (*gin.Engine, *apikey.Service, *RunnerAgentHandler) {
	t.Helper()
	svc := apikey.NewService(repository.NewAPIKeyRepository(f.db), nil, nil, nil)
	h := &RunnerAgentHandler{
		db:             f.db,
		runnerRepo:     repository.NewRunnerRepository(f.db),
		apiKeyService:  svc,
		jobExecRepo:    repository.NewRunnerJobExecutionRepository(f.db),
		ansibleJobRepo: repository.NewAnsibleJobRepository(f.db),
		playbookRepo:   repository.NewAnsiblePlaybookRepository(f.db),
		storageClient:  store,
		cryptoService:  artifactTestKeyring(t),
	}
	return f.router(func(authed *gin.RouterGroup) {
		authed.POST("/jobs/:id/token", middleware.RequireRunnerToken(), h.JobToken)
		authed.GET("/jobs/:id/blob/*name", middleware.JobData(), h.GetJobBlob)
		authed.GET("/jobs/:id/artifacts", middleware.JobData(), h.GetJobArtifacts)
		authed.GET("/cache/:kind/:sha256", middleware.RequireRunnerToken(), h.GetCacheEntry)
		authed.PUT("/cache/:kind/:sha256", middleware.RequireRunnerToken(), h.PutCacheEntry)
		authed.POST("/cache/promotions/:id/drop", middleware.RequireRunnerToken(), h.DropCachePromotion)
	}), svc, h
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// cachePool is the pool the fixture's work in org runs on: the customer pool of the two fixture
// organizations, and the hosted pool of any other.
func (f *agentPrepFixture) cachePool(t *testing.T, org uuid.UUID) uuid.UUID {
	t.Helper()
	switch org {
	case f.orgA:
		return f.poolA
	case *f.runnerB1.OrganizationID:
		return *f.runnerB1.AgentPoolID
	}
	var pool models.AgentPool
	if err := f.db.Where("organization_id = ? AND kind = ?", org, models.AgentPoolKindHosted).First(&pool).Error; err != nil {
		t.Fatalf("the hosted pool of %s: %v", org, err)
	}
	return pool.ID
}

// seedCacheEntry stores content as an entry of org's cache, object and row, in cachePool's part.
func (f *agentPrepFixture) seedCacheEntry(t *testing.T, store *snapshotStore, org uuid.UUID, kind string, content []byte) *models.CacheEntry {
	t.Helper()
	pool := f.cachePool(t, org)
	return f.seedPoolCacheEntry(t, store, org, &pool, kind, content)
}

// seedPoolCacheEntry stores content as an entry of one pool's part of org's cache; a nil pool gives an
// entry from before the cache was divided by pool.
func (f *agentPrepFixture) seedPoolCacheEntry(t *testing.T, store *snapshotStore, org uuid.UUID, pool *uuid.UUID, kind string, content []byte) *models.CacheEntry {
	t.Helper()
	sum := sha256Hex(content)
	entry := &models.CacheEntry{
		OrganizationID: org, AgentPoolID: pool, Kind: kind, SHA256: sum, Name: "tofu", Version: "1.10.0", Platform: "linux_amd64",
		SizeBytes: int64(len(content)), Verification: models.CacheVerified, LastUsedAt: time.Now().Add(-time.Hour),
	}
	if err := f.db.Create(entry).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", entry.ID).Delete(&models.CacheEntry{}) })
	if err := store.Put(t.Context(), entry.ObjectKey(), content); err != nil {
		t.Fatal(err)
	}
	return entry
}

// seedPromotion stores a pending promotion of runner for e's artifact in one pool's part of org's cache.
func (f *agentPrepFixture) seedPromotion(t *testing.T, org uuid.UUID, pool *uuid.UUID, runner *models.Runner, e runnercontract.CacheEntry) *models.CachePromotion {
	t.Helper()
	p := &models.CachePromotion{
		OrganizationID: org, AgentPoolID: pool, RunnerID: runner.ID, JobKind: string(models.JobTypeTofuRun), JobID: "run-" + uuid.NewString()[:8],
		Entry: models.JSONB{"kind": string(e.Kind), "name": e.Name, "version": e.Version, "platform": e.Platform}, Status: models.CachePromotionPending,
	}
	if err := f.db.Create(p).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", p.ID).Delete(&models.CachePromotion{}) })
	return p
}

// uploadQuery is the query a populator uploads e under promotion p with.
func uploadQuery(p *models.CachePromotion, e runnercontract.CacheEntry) url.Values {
	return url.Values{"organization": {p.OrganizationID.String()}, "promotion": {p.ID.String()}, "name": {e.Name}, "version": {e.Version}, "platform": {e.Platform}}
}

// cleanupCacheRows removes the cache rows a test's uploads created, by organization.
func (f *agentPrepFixture) cleanupCacheRows(t *testing.T, orgs ...uuid.UUID) {
	t.Cleanup(func() { f.db.Where("organization_id IN ?", orgs).Delete(&models.CacheEntry{}) })
}

func cacheDo(t *testing.T, r *gin.Engine, key, method, path string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Test-Key", key)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func cachePath(kind, sum string, q url.Values) string {
	p := "/api/v2/runner/cache/" + kind + "/" + sum
	if len(q) > 0 {
		p += "?" + q.Encode()
	}
	return p
}

func TestCache_JobTokenReadsOnlyItsOrganization(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	r, svc := f.cacheRouter(t, store)
	run := f.seedRun(t, f.runnerA1)
	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "job"); code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	orgB := *f.runnerB1.OrganizationID
	mine := f.seedCacheEntry(t, store, f.orgA, "tofu", []byte("organization A's tofu zip"))
	theirs := f.seedCacheEntry(t, store, orgB, "tofu", []byte("organization B's tofu zip"))

	path := "/api/v2/runner/jobs/" + run.ID + "/blob/cache/tofu/" + mine.SHA256
	for i := range 2 {
		got := cacheDo(t, r, "job", http.MethodGet, path, nil)
		if got.Code != http.StatusOK || got.Body.String() != "organization A's tofu zip" {
			t.Fatalf("fetch %d of its own organization's entry: %d %q", i+1, got.Code, got.Body.String())
		}
	}
	var after models.CacheEntry
	f.db.First(&after, "id = ?", mine.ID)
	if !after.LastUsedAt.After(mine.LastUsedAt) {
		t.Errorf("a read left last_used_at at %v", after.LastUsedAt)
	}

	if got := cacheDo(t, r, "job", http.MethodGet, "/api/v2/runner/jobs/"+run.ID+"/blob/cache/tofu/"+theirs.SHA256, nil); got.Code != http.StatusForbidden {
		t.Errorf("organization A's job token on organization B's entry: %d, want 403", got.Code)
	}
	if got := cacheDo(t, r, "job", http.MethodGet, "/api/v2/runner/jobs/"+run.ID+"/blob/cache/tofu/"+sha256Hex([]byte("nobody's")), nil); got.Code != http.StatusForbidden {
		t.Errorf("an entry no organization holds: %d, want 403", got.Code)
	}
	if got := cacheDo(t, r, "job", http.MethodGet, "/api/v2/runner/jobs/"+run.ID+"/blob/cache/bogus/"+mine.SHA256, nil); got.Code != http.StatusNotFound {
		t.Errorf("an unknown kind: %d, want 404", got.Code)
	}
	if got := cacheDo(t, r, "job", http.MethodGet, "/api/v2/runner/jobs/"+run.ID+"/blob/cache/tofu/../../etc", nil); got.Code != http.StatusNotFound && got.Code != http.StatusBadRequest {
		t.Errorf("a malformed key: %d, want 400 or 404", got.Code)
	}
}

func TestCache_NoJobTokenWrites(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	r, svc := f.cacheRouter(t, store)
	f.cleanupCacheRows(t, f.orgA)
	run := f.seedRun(t, f.runnerA1)
	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "job"); code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	body := []byte("a job's attempt at poisoning")
	if got := cacheDo(t, r, "job", http.MethodPut, cachePath("tofu", sha256Hex(body), nil), body); got.Code != http.StatusForbidden {
		t.Errorf("a job token writing the cache: %d, want 403", got.Code)
	}
	var n int64
	f.db.Model(&models.CacheEntry{}).Where("organization_id = ?", f.orgA).Count(&n)
	if n != 0 {
		t.Errorf("%d cache rows after a refused write", n)
	}
	if got := cacheDo(t, r, "job", http.MethodGet, cachePath("tofu", sha256Hex(body), nil), nil); got.Code != http.StatusForbidden {
		t.Errorf("a job token on the launcher read route: %d, want 403", got.Code)
	}
}

func TestCache_PutRehashesTheBody(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	r, _ := f.cacheRouter(t, store)
	orgB := *f.runnerB1.OrganizationID
	f.cleanupCacheRows(t, f.orgA, orgB)
	body := []byte("terraform-provider-null_3.2.4_linux_amd64.zip contents")
	sum := sha256Hex(body)
	null := runnercontract.CacheEntry{Kind: runnercontract.CacheKindProvider, Name: "registry.opentofu.org/hashicorp/null", Version: "3.2.4", Platform: "linux_amd64"}
	meta := uploadQuery(f.seedPromotion(t, f.orgA, &f.poolA, f.runnerA1, null), null)
	meta.Set("source", "https://reader:mirror-pass@registry.opentofu.org/v1/providers/hashicorp/null/3.2.4/download/linux/amd64?token=mirror-query")

	if got := cacheDo(t, r, "a1", http.MethodPut, cachePath("provider", sha256Hex([]byte("something else")), meta), body); got.Code != http.StatusUnprocessableEntity {
		t.Errorf("a body that does not hash to its key: %d, want 422 (%s)", got.Code, got.Body.String())
	}
	if _, err := store.Get(t.Context(), models.CacheObjectKey(f.orgA, f.poolA, "provider", sha256Hex([]byte("something else")))); err == nil {
		t.Error("the mismatching body was stored")
	}
	if got := cacheDo(t, r, "a1", http.MethodPut, cachePath("provider", "not-a-sha", meta), body); got.Code != http.StatusBadRequest {
		t.Errorf("a malformed key: %d, want 400", got.Code)
	}
	if got := cacheDo(t, r, "a1", http.MethodPut, cachePath("bogus", sum, meta), body); got.Code != http.StatusNotFound {
		t.Errorf("an unknown kind: %d, want 404", got.Code)
	}

	got := cacheDo(t, r, "a1", http.MethodPut, cachePath("provider", sum, meta), body)
	if got.Code != http.StatusCreated {
		t.Fatalf("a verified upload: %d (%s)", got.Code, got.Body.String())
	}
	stored, err := store.Get(t.Context(), models.CacheObjectKey(f.orgA, f.poolA, "provider", sum))
	if err != nil || !bytes.Equal(stored, body) {
		t.Fatalf("the object under cache/<org>/<pool>/provider/<sha>: %v", err)
	}
	var row models.CacheEntry
	if err := f.db.First(&row, "organization_id = ? AND kind = ? AND sha256 = ?", f.orgA, "provider", sum).Error; err != nil {
		t.Fatalf("the cache row: %v", err)
	}
	if row.Name != "registry.opentofu.org/hashicorp/null" || row.Version != "3.2.4" || row.Platform != "linux_amd64" || row.SizeBytes != int64(len(body)) || row.Verification != models.CacheVerified {
		t.Errorf("the cache row = %+v", row)
	}
	if want := "https://registry.opentofu.org/v1/providers/hashicorp/null/3.2.4/download/linux/amd64"; row.SourceURL != want {
		t.Errorf("the stored source = %q, want %q", row.SourceURL, want)
	}

	// A customer launcher writes only its pool's organization's prefix.
	theirs := uploadQuery(f.seedPromotion(t, orgB, f.runnerB1.AgentPoolID, f.runnerA1, null), null)
	if got := cacheDo(t, r, "a1", http.MethodPut, cachePath("provider", sum, theirs), body); got.Code != http.StatusForbidden {
		t.Errorf("organization A's launcher writing organization B's cache: %d, want 403", got.Code)
	}
	var n int64
	f.db.Model(&models.CacheEntry{}).Where("organization_id = ?", orgB).Count(&n)
	if n != 0 {
		t.Errorf("organization B holds %d rows after a refused write", n)
	}
	// An offline verification is recorded as such.
	off := uploadQuery(f.seedPromotion(t, f.orgA, &f.poolA, f.runnerA1, null), null)
	off.Set("verification", models.CacheVerifiedOffline)
	other := []byte("another provider zip")
	if got := cacheDo(t, r, "a1", http.MethodPut, cachePath("provider", sha256Hex(other), off), other); got.Code != http.StatusCreated {
		t.Fatalf("an offline-verified upload: %d", got.Code)
	}
	var offRow models.CacheEntry
	f.db.First(&offRow, "organization_id = ? AND sha256 = ?", f.orgA, sha256Hex(other))
	if offRow.Verification != models.CacheVerifiedOffline {
		t.Errorf("verification = %q, want offline", offRow.Verification)
	}
	bad := url.Values{"verification": {"trust-me"}}
	if got := cacheDo(t, r, "a1", http.MethodPut, cachePath("provider", sum, bad), body); got.Code != http.StatusBadRequest {
		t.Errorf("an unknown verification: %d, want 400", got.Code)
	}
}

func TestCache_LauncherReadsOnlyOrganizationsItServes(t *testing.T) {
	hf := setupHostedRunnerFixture(t)
	f := hf.agentPrepFixture
	store := newSnapshotStore()
	r, _ := f.cacheRouter(t, store)
	orgB := *f.runnerB1.OrganizationID
	entryA := f.seedCacheEntry(t, store, f.orgA, "collection", []byte("ansible.posix 2.2.2"))

	if got := cacheDo(t, r, "a1", http.MethodGet, cachePath("collection", entryA.SHA256, nil), nil); got.Code != http.StatusOK || got.Body.String() != "ansible.posix 2.2.2" {
		t.Errorf("a customer launcher reading its organization's entry: %d", got.Code)
	}
	if got := cacheDo(t, r, "a1", http.MethodGet, cachePath("collection", entryA.SHA256, url.Values{"organization": {orgB.String()}}), nil); got.Code != http.StatusForbidden {
		t.Errorf("a customer launcher naming another organization: %d, want 403", got.Code)
	}
	if got := cacheDo(t, r, "b1", http.MethodGet, cachePath("collection", entryA.SHA256, nil), nil); got.Code != http.StatusNotFound {
		t.Errorf("organization B's launcher on organization A's entry: %d, want 404 (its own organization lacks it)", got.Code)
	}

	// A hosted launcher reads the organizations whose work it holds, and no other.
	heldOrg, runID := hf.hostedOrgRun(t, "cache")
	f.cleanupCacheRows(t, heldOrg)
	held := f.seedCacheEntry(t, store, heldOrg, "tofu", []byte("held organization's tofu"))
	if got := cacheDo(t, r, "hosted", http.MethodGet, cachePath("tofu", held.SHA256, url.Values{"organization": {heldOrg.String()}}), nil); got.Code != http.StatusForbidden {
		t.Errorf("a hosted launcher before it holds any of the organization's work: %d, want 403", got.Code)
	}
	if err := f.db.Model(&models.Run{}).Where("id = ?", runID).Updates(map[string]any{"runner_id": hf.runner.ID, "status": models.RunStatusPlanning}).Error; err != nil {
		t.Fatal(err)
	}
	if got := cacheDo(t, r, "hosted", http.MethodGet, cachePath("tofu", held.SHA256, url.Values{"organization": {heldOrg.String()}}), nil); got.Code != http.StatusOK {
		t.Errorf("a hosted launcher holding the organization's run: %d, want 200 (%s)", got.Code, got.Body.String())
	}
	if got := cacheDo(t, r, "hosted", http.MethodGet, cachePath("collection", entryA.SHA256, url.Values{"organization": {f.orgA.String()}}), nil); got.Code != http.StatusForbidden {
		t.Errorf("a hosted launcher on an organization it holds nothing of: %d, want 403", got.Code)
	}
	if got := cacheDo(t, r, "hosted", http.MethodGet, cachePath("tofu", held.SHA256, nil), nil); got.Code != http.StatusBadRequest {
		t.Errorf("a hosted launcher naming no organization: %d, want 400", got.Code)
	}
}

func (f *agentPrepFixture) cacheRows(t *testing.T, org uuid.UUID) int64 {
	t.Helper()
	var n int64
	if err := f.db.Model(&models.CacheEntry{}).Where("organization_id = ?", org).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

// An upload is stored only under a pending promotion of the calling launcher, for the pool the
// launcher still serves and the artifact the promotion names (#1462, AC-04).
func TestCache_UploadNeedsItsPromotion(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	r, _ := f.cacheRouter(t, store)
	f.cleanupCacheRows(t, f.orgA)
	null := runnercontract.CacheEntry{Kind: runnercontract.CacheKindProvider, Name: "registry.opentofu.org/hashicorp/null", Version: "3.2.4", Platform: "linux_amd64"}
	role := runnercontract.CacheEntry{Kind: runnercontract.CacheKindRole, Name: "geerlingguy.pip", Version: "3.0.3"}
	const commit = "0123456789abcdef0123456789abcdef01234567"
	body := []byte("null 3.2.4")
	sum := sha256Hex(body)

	mine := f.seedPromotion(t, f.orgA, &f.poolA, f.runnerA1, null)
	dropped := f.seedPromotion(t, f.orgA, &f.poolA, f.runnerA1, null)
	if err := f.db.Model(dropped).Update("status", models.CachePromotionDropped).Error; err != nil {
		t.Fatal(err)
	}
	moved := f.seedPromotion(t, f.orgA, f.runnerA3.AgentPoolID, f.runnerA1, null)
	poolless := f.seedPromotion(t, f.orgA, nil, f.runnerA1, null)
	rolePromotion := f.seedPromotion(t, f.orgA, &f.poolA, f.runnerA1, role)
	with := func(q url.Values, key, value string) url.Values {
		q.Set(key, value)
		return q
	}
	without := uploadQuery(mine, null)
	without.Del("promotion")
	for _, tc := range []struct {
		name, kind string
		query      url.Values
	}{
		{"no promotion", "provider", without},
		{"a promotion that does not exist", "provider", with(uploadQuery(mine, null), "promotion", uuid.NewString())},
		{"another launcher's promotion", "provider", uploadQuery(f.seedPromotion(t, f.orgA, &f.poolA, f.runnerA2, null), null)},
		{"a dropped promotion", "provider", uploadQuery(dropped, null)},
		{"a pool the launcher no longer serves", "provider", uploadQuery(moved, null)},
		{"a promotion without a pool", "provider", uploadQuery(poolless, null)},
		{"another organization", "provider", with(uploadQuery(mine, null), "organization", f.runnerB1.OrganizationID.String())},
		{"another kind", "collection", uploadQuery(mine, null)},
		{"another name", "provider", with(uploadQuery(mine, null), "name", "registry.opentofu.org/hashicorp/random")},
		{"another version", "provider", with(uploadQuery(mine, null), "version", "3.2.5")},
		{"a commit on a version that takes none", "provider", with(uploadQuery(mine, null), "version", "3.2.4@"+commit)},
		{"another platform", "provider", with(uploadQuery(mine, null), "platform", "darwin_arm64")},
		{"a role without its commit", "role", uploadQuery(rolePromotion, role)},
		{"a role of another tag", "role", with(uploadQuery(rolePromotion, role), "version", "3.0.4@"+commit)},
		{"a role with a commit one digit too long", "role", with(uploadQuery(rolePromotion, role), "version", "3.0.3@"+commit+"0")},
		{"a role with a commit one digit too short", "role", with(uploadQuery(rolePromotion, role), "version", "3.0.3@"+commit[1:])},
		{"a role with a commit between the two lengths", "role", with(uploadQuery(rolePromotion, role), "version", "3.0.3@"+commit+commit[:23])},
		{"a role with an uppercase commit", "role", with(uploadQuery(rolePromotion, role), "version", "3.0.3@"+strings.ToUpper(commit))},
		{"a role whose suffix is no commit", "role", with(uploadQuery(rolePromotion, role), "version", "3.0.3@main")},
	} {
		if got := cacheDo(t, r, "a1", http.MethodPut, cachePath(tc.kind, sum, tc.query), body); got.Code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403 (%s)", tc.name, got.Code, got.Body.String())
		}
	}
	objects, err := store.List(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	if n := f.cacheRows(t, f.orgA); n != 0 || len(objects) != 0 {
		t.Fatalf("the refused uploads left %d rows and %d objects", n, len(objects))
	}

	for _, tc := range []struct {
		name, kind, version string
		query               url.Values
	}{
		{"the promoted entry", "provider", "3.2.4", uploadQuery(mine, null)},
		{"a role with its commit", "role", "3.0.3@" + commit, with(uploadQuery(rolePromotion, role), "version", "3.0.3@"+commit)},
	} {
		if got := cacheDo(t, r, "a1", http.MethodPut, cachePath(tc.kind, sum, tc.query), body); got.Code != http.StatusCreated {
			t.Fatalf("%s: %d, want 201 (%s)", tc.name, got.Code, got.Body.String())
		}
		var row models.CacheEntry
		if err := f.db.First(&row, "organization_id = ? AND kind = ? AND sha256 = ?", f.orgA, tc.kind, sum).Error; err != nil {
			t.Fatal(err)
		}
		if row.AgentPoolID == nil || *row.AgentPoolID != f.poolA || row.Version != tc.version {
			t.Errorf("%s: stored as %+v", tc.name, row)
		}
	}
	var after models.CachePromotion
	f.db.First(&after, "id = ?", mine.ID)
	if after.Status != models.CachePromotionPromoted || after.EntrySHA256 == nil || *after.EntrySHA256 != sum {
		t.Errorf("the promotion after its upload = %+v", after)
	}
}

// changeOnRead runs change when the handler starts to read the body: after its first check.
type changeOnRead struct {
	io.Reader
	change func()
	once   sync.Once
}

func (r *changeOnRead) Read(p []byte) (int, error) {
	r.once.Do(r.change)
	return r.Reader.Read(p)
}

// A promotion that settles, or a launcher that changes pool, while the upload runs stops it (AC-04).
func TestCache_UploadRechecksAtCommit(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, _ := f.cacheRouter(t, newSnapshotStore())
	f.cleanupCacheRows(t, f.orgA)
	null := runnercontract.CacheEntry{Kind: runnercontract.CacheKindProvider, Name: "registry.opentofu.org/hashicorp/null", Version: "3.2.4", Platform: "linux_amd64"}
	body := []byte("null 3.2.4")
	for _, tc := range []struct {
		name   string
		change func(p *models.CachePromotion) error
	}{
		{"the promotion is dropped", func(p *models.CachePromotion) error {
			return f.db.Model(p).Update("status", models.CachePromotionDropped).Error
		}},
		{"the promotion stored another digest", func(p *models.CachePromotion) error {
			return f.db.Model(p).Updates(map[string]any{"status": models.CachePromotionPromoted, "entry_sha256": sha256Hex([]byte("another"))}).Error
		}},
		{"the launcher moves to another pool", func(*models.CachePromotion) error {
			return f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Update("agent_pool_id", f.runnerA3.AgentPoolID).Error
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := f.seedPromotion(t, f.orgA, &f.poolA, f.runnerA1, null)
			t.Cleanup(func() {
				f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Update("agent_pool_id", f.poolA)
			})
			reader := &changeOnRead{Reader: bytes.NewReader(body), change: func() {
				if err := tc.change(p); err != nil {
					t.Error(err)
				}
			}}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, cachePath("provider", sha256Hex(body), uploadQuery(p, null)), reader)
			req.Header.Set("X-Test-Key", "a1")
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf("the upload answered %d, want 403 (%s)", rec.Code, rec.Body.String())
			}
			if n := f.cacheRows(t, f.orgA); n != 0 {
				t.Errorf("the upload left %d rows", n)
			}
		})
	}
}

// sweptStore loses each object right after it is written, as when a cleanup that listed an older object
// at the same key deletes it before the upload is recorded.
type sweptStore struct {
	*snapshotStore
	sweep bool
}

func (s *sweptStore) PutStream(ctx context.Context, key string, r io.Reader, size int64) error {
	if err := s.snapshotStore.PutStream(ctx, key, r, size); err != nil {
		return err
	}
	if s.sweep {
		return s.Delete(ctx, key)
	}
	return nil
}

// An upload whose object is gone when it is recorded stores no entry and stays pending, so that the
// launcher repeats it (AC-12).
func TestCache_UploadWhoseObjectWasRemovedIsRepeated(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := &sweptStore{snapshotStore: newSnapshotStore(), sweep: true}
	r, _, h := f.cacheRouterWithHandler(t, store.snapshotStore)
	h.storageClient = store
	f.cleanupCacheRows(t, f.orgA)
	tofu := runnercontract.CacheEntry{Kind: runnercontract.CacheKindTofu, Name: "tofu", Version: "1.10.0"}
	body := []byte("tofu 1.10.0")
	p := f.seedPromotion(t, f.orgA, &f.poolA, f.runnerA1, tofu)
	path := cachePath("tofu", sha256Hex(body), uploadQuery(p, tofu))
	if got := cacheDo(t, r, "a1", http.MethodPut, path, body); got.Code != http.StatusInternalServerError {
		t.Errorf("the upload answered %d, want 500", got.Code)
	}
	var after models.CachePromotion
	f.db.First(&after, "id = ?", p.ID)
	if n := f.cacheRows(t, f.orgA); n != 0 || after.Status != models.CachePromotionPending {
		t.Errorf("%d entries and a promotion %s, want none and pending", n, after.Status)
	}
	store.sweep = false
	if got := cacheDo(t, r, "a1", http.MethodPut, path, body); got.Code != http.StatusCreated {
		t.Errorf("the repeated upload answered %d, want 201", got.Code)
	}
}

// A launcher that lost the answer to an upload repeats it: the same digest under the same promotion
// answers 200 and stores nothing more, and any other digest is refused. A hosted launcher uploads
// after the job that reported the entry has finished, so it holds no work of the organization; its
// promotion authorizes the upload and nothing else (AC-05; #933, D7, AC33, AC35).
func TestCache_RepeatedUploadIsHarmless(t *testing.T) {
	hf := setupHostedRunnerFixture(t)
	f := hf.agentPrepFixture
	store := newSnapshotStore()
	r, _ := f.cacheRouter(t, store)
	hostedOrg, _ := hf.hostedOrgRun(t, "promo")
	f.cleanupCacheRows(t, f.orgA, hostedOrg)
	hostedPool := f.cachePool(t, hostedOrg)
	tofu := runnercontract.CacheEntry{Kind: runnercontract.CacheKindTofu, Name: "tofu", Version: "1.10.0"}
	body, other := []byte("tofu 1.10.0, verified after the run ended"), []byte("another zip")
	for _, tc := range []struct {
		key    string
		org    uuid.UUID
		pool   uuid.UUID
		runner *models.Runner
	}{
		{"a1", f.orgA, f.poolA, f.runnerA1},
		{"hosted", hostedOrg, hostedPool, hf.runner},
	} {
		t.Run(tc.key, func(t *testing.T) {
			q := uploadQuery(f.seedPromotion(t, tc.org, &tc.pool, tc.runner, tofu), tofu)
			for i, want := range []int{http.StatusCreated, http.StatusOK, http.StatusOK} {
				if got := cacheDo(t, r, tc.key, http.MethodPut, cachePath("tofu", sha256Hex(body), q), body); got.Code != want {
					t.Errorf("upload %d: %d, want %d (%s)", i+1, got.Code, want, got.Body.String())
				}
			}
			if got := cacheDo(t, r, tc.key, http.MethodPut, cachePath("tofu", sha256Hex(other), q), other); got.Code != http.StatusForbidden {
				t.Errorf("another digest under the settled promotion: %d, want 403", got.Code)
			}
			if got := cacheDo(t, r, tc.key, http.MethodPut, cachePath("provider", sha256Hex(body), q), body); got.Code != http.StatusForbidden {
				t.Errorf("another kind under the settled promotion: %d, want 403", got.Code)
			}
			if n := f.cacheRows(t, tc.org); n != 1 {
				t.Errorf("%d rows after the uploads, want 1", n)
			}
			// A second promotion of the pool for the same content settles without another entry.
			again := f.seedPromotion(t, tc.org, &tc.pool, tc.runner, tofu)
			if got := cacheDo(t, r, tc.key, http.MethodPut, cachePath("tofu", sha256Hex(body), uploadQuery(again, tofu)), body); got.Code != http.StatusOK {
				t.Errorf("an entry the pool already holds: %d, want 200 (%s)", got.Code, got.Body.String())
			}
			var settled models.CachePromotion
			f.db.First(&settled, "id = ?", again.ID)
			if n := f.cacheRows(t, tc.org); n != 1 || settled.Status != models.CachePromotionPromoted {
				t.Errorf("%d rows and a promotion %s, want 1 and promoted", n, settled.Status)
			}
		})
	}
	foreign := f.seedPromotion(t, hostedOrg, &hostedPool, f.runnerA1, tofu)
	if got := cacheDo(t, r, "hosted", http.MethodPut, cachePath("tofu", sha256Hex(other), uploadQuery(foreign, tofu)), other); got.Code != http.StatusForbidden {
		t.Errorf("an upload under another launcher's promotion: %d, want 403", got.Code)
	}
	pending := f.seedPromotion(t, hostedOrg, &hostedPool, hf.runner, tofu)
	if got := cacheDo(t, r, "hosted", http.MethodGet, cachePath("tofu", sha256Hex(body), uploadQuery(pending, tofu)), nil); got.Code != http.StatusForbidden {
		t.Errorf("a read naming a promotion: %d, want 403 (a promotion authorizes its upload only)", got.Code)
	}
	if got := cacheDo(t, r, "hosted", http.MethodPost, "/api/v2/runner/cache/promotions/"+pending.ID.String()+"/drop",
		[]byte(`{"reason":"source unavailable","poisoned":false}`)); got.Code != http.StatusOK || got.Body.String() != `{"status":"dropped"}` {
		t.Fatalf("hosted launcher dropping its promotion: %d %s", got.Code, got.Body.String())
	}
	before, err := store.List(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	if got := cacheDo(t, r, "hosted", http.MethodPut, cachePath("tofu", sha256Hex(other), uploadQuery(pending, tofu)), other); got.Code != http.StatusForbidden {
		t.Errorf("hosted launcher uploading after its drop: %d %s, want 403", got.Code, got.Body.String())
	}
	if err := f.db.Take(&pending, "id = ?", pending.ID).Error; err != nil || pending.Status != models.CachePromotionDropped {
		t.Fatalf("promotion after refused upload: %s (%v)", pending.Status, err)
	}
	if n := f.cacheRows(t, hostedOrg); n != 1 {
		t.Errorf("cache rows after the refused upload = %d, want 1", n)
	}
	if after, err := store.List(t.Context(), ""); err != nil || len(after) != len(before) {
		t.Errorf("cache objects after the refused upload = %d, want %d (%v)", len(after), len(before), err)
	}
}
