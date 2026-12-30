// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/snapshotbudget"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/require"
)

// fakeComparer is a VCS provider that compares branches from fixed values and records every call.
// The embedded ProviderService is nil: a call to any other method panics, which a test would see.
type fakeComparer struct {
	vcs.ProviderService
	head          string
	ahead, behind int
	err           error
	calls         []string
}

func (f *fakeComparer) BranchHead(_ context.Context, _ *models.VCSConnection, owner, repo, branch string) (string, error) {
	f.calls = append(f.calls, "head "+owner+"/"+repo+" "+branch)
	return f.head, f.err
}

func (f *fakeComparer) Compare(_ context.Context, _ *models.VCSConnection, owner, repo, base, head string) (int, int, error) {
	f.calls = append(f.calls, "compare "+owner+"/"+repo+" "+base+"..."+head)
	return f.ahead, f.behind, f.err
}

type trackedComparer struct{ *fakeComparer }

func (trackedComparer) LookupRepository(ctx context.Context, conn *models.VCSConnection, owner, repo string) (vcs.Repository, error) {
	return (ansibleRepositoryLookup{}).LookupRepository(ctx, conn, owner, repo)
}

func (trackedComparer) ListAllRepositories(ctx context.Context, conn *models.VCSConnection) ([]vcs.Repository, error) {
	return (ansibleRepositoryLookup{}).ListAllRepositories(ctx, conn)
}

func TestPlaybookSourceStatusFollowsRepositoryIdentity(t *testing.T) {
	f := setupPlaybookDetail(t)
	require.NoError(t, f.db.Model(f.conn).Update("account_name", "acme").Error)
	f.playbook.VCSRepository = "acme/old"
	require.NoError(t, f.db.Model(f.playbook).UpdateColumns(map[string]any{
		"vcs_repository": f.playbook.VCSRepository, "vcs_repository_id": "42",
	}).Error)
	f.publish(t, "snap", "", "")
	fake := &fakeComparer{head: "tracked-head", ahead: 1}
	f.sourceRoutes(trackedComparer{fake})

	code, body := f.get(t, "/ansible/playbooks/"+f.playbook.ID.String()+"/source-status")
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, sourceAhead, sourceStatusOf(t, body)["state"])
	require.Equal(t, []string{"head acme/new main", "compare acme/new snap...tracked-head"}, fake.calls)
}

func TestPlaybookSourceStatusSkipsComparisonAfterBranchEdit(t *testing.T) {
	f := setupPlaybookDetail(t)
	f.publish(t, "snap", "", "")
	fake := &fakeComparer{head: "release-head", ahead: 1}
	f.sourceRoutes(fake)
	f.router.PATCH("/ansible/playbooks/:id", f.handler.UpdatePlaybook)
	path := "/ansible/playbooks/" + f.playbook.ID.String()
	patch := fmt.Sprintf(`{"data":{"type":"ansible-playbooks","id":%q,"attributes":{"vcs-branch":"release"}}}`, f.playbook.ID)
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPatch, path, strings.NewReader(patch)))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	_, body := f.get(t, path)
	require.Equal(t, false, attributesOf(t, body)["snapshot-current"])

	code, body := f.get(t, path+"/source-status")
	require.Equal(t, http.StatusOK, code)
	got := sourceStatusOf(t, body)
	require.Equal(t, "release", got["branch"])
	require.Equal(t, sourceNotApplicable, got["state"], "provider calls: %v", fake.calls)
	require.Empty(t, fake.calls)
}

// unreachableProviders stands in for a provider outage: no connection resolves to a provider.
type unreachableProviders struct{}

func (unreachableProviders) GetProvider(*models.VCSConnection) (vcs.ProviderService, error) {
	return nil, errors.New("dial tcp: api.github.com: connection refused")
}

// plainProvider is a provider without the branch comparison capability.
type plainProvider struct{ vcs.ProviderService }

// fixedProviders resolves every connection to one provider.
type fixedProviders struct{ provider vcs.ProviderService }

func (p fixedProviders) GetProvider(*models.VCSConnection) (vcs.ProviderService, error) {
	return p.provider, nil
}

func (f *playbookDetailFixture) sourceRoutes(provider vcs.ProviderService) {
	f.handler.providers = fixedProviders{provider}
	f.router.GET("/ansible/playbooks/:id/source-status", f.handler.GetPlaybookSourceStatus)
	f.router.GET("/ansible/playbooks/:id/snapshot-file", f.handler.GetPlaybookSnapshotFile)
}

// stranger is a user of another organization, who may not read the fixture's playbook.
func (f *playbookDetailFixture) stranger(t *testing.T) uuid.UUID {
	t.Helper()
	user := &models.User{ID: uuid.New(), ZitadelSubject: "pbdetail-stranger-" + f.sfx, Email: "pbdetail-stranger-" + f.sfx + "@test.local"}
	f.create(t, user, func() { f.db.Delete(&models.User{}, "id = ?", user.ID) })
	return user.ID
}

func sourceStatusOf(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	if _, has := body["data"]; has {
		t.Errorf("the source status carries data; it has no identity and belongs in meta: %v", body)
	}
	meta, _ := body["meta"].(map[string]any)
	status, ok := meta["source-status"].(map[string]any)
	if !ok {
		t.Fatalf("the response has no meta.source-status: %v", body)
	}
	return status
}

// TestPlaybookDetailSourceStatus (AC-11): the source-status route reports each state through
// JSON:API meta, makes no provider request for a connection outside the playbook's organization,
// and answers 403 to a caller who may not read the playbook.
func TestPlaybookDetailSourceStatus(t *testing.T) {
	f := setupPlaybookDetail(t)
	fake := &fakeComparer{}
	f.sourceRoutes(fake)
	path := "/ansible/playbooks/" + f.playbook.ID.String() + "/source-status"

	_, body := f.get(t, path)
	if got := sourceStatusOf(t, body); got["state"] != sourceNotApplicable || len(fake.calls) != 0 {
		t.Errorf("an unsynced playbook is %v after %v, want not-applicable with no provider call", got["state"], fake.calls)
	}

	f.publish(t, "snap", "", "")
	for _, tc := range []struct {
		name          string
		head          string
		ahead, behind int
		err           error
		want          string
	}{
		{"current", "snap", 0, 0, nil, sourceCurrent},
		{"ahead", "newer", 3, 0, nil, sourceAhead},
		{"rewound", "older", 0, 2, nil, sourceRewound},
		{"diverged", "other", 1, 4, nil, sourceDiverged},
		{"provider error", "", 0, 0, errors.New("GitHub answered 502"), sourceUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake.head, fake.ahead, fake.behind, fake.err, fake.calls = tc.head, tc.ahead, tc.behind, tc.err, nil
			code, body := f.get(t, path)
			got := sourceStatusOf(t, body)
			if code != http.StatusOK || got["state"] != tc.want {
				t.Fatalf("state %v (HTTP %d), want %s: %v", got["state"], code, tc.want, got)
			}
			if tc.want == sourceUnknown && got["reason"] == "" {
				t.Error("an unknown state names no reason")
			}
			if len(fake.calls) > 2 {
				t.Errorf("one read made %d provider calls: %v", len(fake.calls), fake.calls)
			}
			if tc.want != sourceUnknown && (got["ahead-by"] != float64(tc.ahead) || got["behind-by"] != float64(tc.behind) || got["head-commit"] != tc.head) {
				t.Errorf("the status reports %v", got)
			}
		})
	}

	t.Run("a provider without the capability", func(t *testing.T) {
		f.handler.providers = fixedProviders{plainProvider{}}
		defer func() { f.handler.providers = fixedProviders{fake} }()
		_, body := f.get(t, path)
		if got := sourceStatusOf(t, body); got["state"] != sourceUnknown {
			t.Errorf("state %v, want unknown", got["state"])
		}
	})

	t.Run("a connection of another organization", func(t *testing.T) {
		org2 := &models.Organization{ID: uuid.New(), Name: "pbdetail-org3-" + f.sfx}
		f.create(t, org2, func() { f.db.Delete(&models.Organization{}, "id = ?", org2.ID) })
		foreign := &models.VCSConnection{ID: uuid.New(), OrganizationID: org2.ID, Provider: models.VCSProviderGitHub, InstallationID: "999", AccountName: "foreign-" + f.sfx}
		f.create(t, foreign, func() { f.db.Delete(&models.VCSConnection{}, "id = ?", foreign.ID) })
		// A row stored before the write path checked its connection; the source key stays current.
		if err := f.db.Exec("UPDATE ansible_playbooks SET vcs_connection_id = ? WHERE id = ?", foreign.ID, f.playbook.ID).Error; err != nil {
			t.Fatal(err)
		}
		defer f.db.Exec("UPDATE ansible_playbooks SET vcs_connection_id = ? WHERE id = ?", f.conn.ID, f.playbook.ID)
		fake.calls = nil
		_, body := f.get(t, path)
		if got := sourceStatusOf(t, body); got["state"] != sourceUnknown {
			t.Errorf("state %v, want unknown", got["state"])
		}
		if len(fake.calls) != 0 {
			t.Errorf("the foreign connection reached the provider: %v", fake.calls)
		}
	})

	t.Run("fresh mode", func(t *testing.T) {
		f.db.Model(f.playbook).Update("source_mode", models.PlaybookSourceModeFresh)
		defer f.db.Model(f.playbook).Update("source_mode", models.PlaybookSourceModeCached)
		fake.calls = nil
		_, body := f.get(t, path)
		if got := sourceStatusOf(t, body); got["state"] != sourceNotApplicable || len(fake.calls) != 0 {
			t.Errorf("a fresh-mode playbook is %v after %v", got["state"], fake.calls)
		}
	})

	if code, _ := f.get(t, path, f.stranger(t)); code != http.StatusNotFound {
		t.Errorf("a caller of another organization got %d, want 404", code)
	}
}

// snapshotArchive is a tar.gz holding files, as BuildPlaybookSnapshot builds one.
func snapshotArchive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg, ModTime: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestPlaybookDetailSnapshotFile (AC-22): the snapshot-file route returns the playbook file from
// the published snapshot through JSON:API meta. The route distinguishes an unpublished snapshot
// from a deleted object, refuses oversized files and tampered archives, and never calls the provider.
func TestPlaybookDetailSnapshotFile(t *testing.T) {
	f := setupPlaybookDetail(t)
	store := storagetest.NewMemory()
	f.handler.SetSnapshotStorage(store)
	fake := &fakeComparer{}
	f.sourceRoutes(fake)
	path := "/ansible/playbooks/" + f.playbook.ID.String() + "/snapshot-file"

	if code, _ := f.get(t, path); code != http.StatusNotFound {
		t.Errorf("no published snapshot gave %d, want 404", code)
	}

	store1 := func(files map[string]string, tamper bool) string {
		t.Helper()
		data := snapshotArchive(t, files)
		upload := f.publish(t, "c0ffee", "", "")
		sum := sha256.Sum256(data)
		f.db.Model(upload).Updates(map[string]any{"sha256": hex.EncodeToString(sum[:]), "size_bytes": len(data)})
		if tamper {
			data = append([]byte{}, data...)
			data[len(data)/2] ^= 0xff
		}
		key := ansible.PlaybookCaptureKey(f.playbook.ID, upload.ID)
		if err := store.Put(t.Context(), key, data); err != nil {
			t.Fatal(err)
		}
		return key
	}

	playbookYAML := "- hosts: all\n  tasks: []\n"
	store1(map[string]string{"site.yml": playbookYAML, "roles/web/tasks/main.yml": "- debug: {}\n"}, false)
	code, body := f.get(t, path)
	if code != http.StatusOK {
		t.Fatalf("a published snapshot gave %d: %v", code, body)
	}
	if _, has := body["data"]; has {
		t.Errorf("the snapshot file carries data; it belongs in meta")
	}
	meta, _ := body["meta"].(map[string]any)
	file, _ := meta["snapshot-file"].(map[string]any)
	if file["content"] != playbookYAML || file["commit"] != "c0ffee" || file["path"] != "site.yml" || file["size-bytes"] != float64(len(playbookYAML)) {
		t.Errorf("snapshot-file = %v", file)
	}

	// AC-06: the same published file for a GitHub App connection, a GitHub token connection and a
	// provider that cannot be reached, because the route reads only the stored snapshot.
	token := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub, AccessToken: "encrypted-token", AccountName: "pbdetail-token-" + f.sfx}
	f.create(t, token, func() { f.db.Delete(&models.VCSConnection{}, "id = ?", token.ID) })
	for _, tc := range []struct {
		name      string
		conn      *models.VCSConnection
		providers providerSource
	}{
		{"a GitHub App connection", f.conn, fixedProviders{fake}},
		{"a GitHub token connection", token, fixedProviders{fake}},
		{"an unreachable provider", f.conn, unreachableProviders{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A capture through the connection published the snapshot.
			captured := *f.playbook
			captured.VCSConnectionID = &tc.conn.ID
			set := func(conn uuid.UUID, source string) {
				t.Helper()
				if err := f.db.Exec("UPDATE ansible_playbooks SET vcs_connection_id = ?, published_snapshot_source = ? WHERE id = ?", conn, source, f.playbook.ID).Error; err != nil {
					t.Fatal(err)
				}
			}
			set(tc.conn.ID, captured.SnapshotSource())
			f.handler.providers = tc.providers
			defer func() {
				set(f.conn.ID, f.playbook.SnapshotSource())
				f.handler.providers = fixedProviders{fake}
			}()
			code, body := f.get(t, path)
			meta, _ := body["meta"].(map[string]any)
			file, _ := meta["snapshot-file"].(map[string]any)
			if code != http.StatusOK || file["content"] != playbookYAML {
				t.Errorf("%s gave %d: %v", tc.name, code, body)
			}
		})
	}

	store1(map[string]string{"site.yml": strings.Repeat("#", maxSnapshotFileBytes+1)}, false)
	if code, _ := f.get(t, path); code != http.StatusUnprocessableEntity {
		t.Errorf("a file over 1 MiB gave %d, want 422", code)
	}

	key := store1(map[string]string{"site.yml": playbookYAML}, true)
	if code, _ := f.get(t, path); code != http.StatusInternalServerError {
		t.Errorf("a tampered archive gave %d, want 500", code)
	}
	if err := store.Delete(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logger.InitWithOptions(logger.Options{Output: &logs})
	code, body = f.get(t, path)
	logger.Init("")
	require.Equal(t, http.StatusConflict, code, "deleted snapshot response: %v", body)
	require.Equal(t, []any{map[string]any{
		"status": "409",
		"title":  "Conflict",
		"code":   "playbook-snapshot-missing",
		"detail": "The playbook snapshot is missing. Sync the playbook.",
	}}, body["errors"])
	owner := "Missing playbook snapshot for playbook " + f.playbook.ID.String()
	if strings.Count(logs.String(), key) != 1 || !strings.Contains(logs.String(), owner) {
		t.Errorf("deleted snapshot log: want one entry for %s with key %q, got %s", owner, key, logs.String())
	}

	if len(fake.calls) != 0 {
		t.Errorf("the snapshot file reached the VCS provider: %v", fake.calls)
	}
	if code, _ := f.get(t, path, f.stranger(t)); code != http.StatusNotFound {
		t.Errorf("a caller of another organization got %d, want 404", code)
	}
}

// A published snapshot holds the whole repository it was captured from, so an edit of the playbook's
// path or source must not open another file of it: the route answers 404 until the next capture.
func TestGetPlaybookSnapshotFile_RefusesASnapshotOfAnotherSource(t *testing.T) {
	f := setupPlaybookDetail(t)
	store := storagetest.NewMemory()
	f.handler.SetSnapshotStorage(store)
	f.sourceRoutes(&fakeComparer{})
	path := "/ansible/playbooks/" + f.playbook.ID.String() + "/snapshot-file"
	const secret = "another-teams-secret"
	sync := func() {
		t.Helper()
		data := snapshotArchive(t, map[string]string{"a.yml": "- hosts: all\n", "secret.yml": secret})
		upload := f.publish(t, "c0ffee", "", "")
		sum := sha256.Sum256(data)
		if err := f.db.Model(upload).Updates(map[string]any{"sha256": hex.EncodeToString(sum[:]), "size_bytes": len(data)}).Error; err != nil {
			t.Fatal(err)
		}
		if err := store.Put(t.Context(), ansible.PlaybookCaptureKey(f.playbook.ID, upload.ID), data); err != nil {
			t.Fatal(err)
		}
	}
	edit := func(playbookPath string) {
		t.Helper()
		if err := f.db.Model(f.playbook).Update("playbook_path", playbookPath).Error; err != nil {
			t.Fatal(err)
		}
	}

	edit("a.yml")
	sync()
	if code, body := f.get(t, path); code != http.StatusOK {
		t.Fatalf("the snapshot of the playbook's own source gave %d: %v", code, body)
	}
	edit("secret.yml")
	if code, body := f.get(t, path); code != http.StatusNotFound || strings.Contains(fmt.Sprint(body), secret) {
		t.Errorf("a snapshot captured for another path gave %d: %v, want 404 without its content", code, body)
	}
	sync()
	code, body := f.get(t, path)
	meta, _ := body["meta"].(map[string]any)
	file, _ := meta["snapshot-file"].(map[string]any)
	if code != http.StatusOK || file["content"] != secret {
		t.Errorf("after the next sync the route gave %d: %v, want the new path's file", code, body)
	}
}

// heldStore is a store whose first read waits until resume is closed. It counts the reads.
type heldStore struct {
	*storagetest.Memory
	opened, resume chan struct{}
	reads          atomic.Int32
}

func (s *heldStore) GetStream(ctx context.Context, key string) (io.ReadCloser, error) {
	if s.reads.Add(1) == 1 {
		close(s.opened)
		<-s.resume
	}
	return s.Memory.GetStream(ctx, key)
}

// A preview holds a whole archive in memory, so it takes the slot that the API's other snapshot reads
// share before it opens storage, and answers as they do while the slot is taken.
func TestGetPlaybookSnapshotFile_SharesTheSnapshotBudget(t *testing.T) {
	f := setupPlaybookDetail(t)
	store := &heldStore{Memory: storagetest.NewMemory(), opened: make(chan struct{}), resume: make(chan struct{})}
	f.handler.SetSnapshotStorage(store)
	f.sourceRoutes(&fakeComparer{})
	data := snapshotArchive(t, map[string]string{"site.yml": "- hosts: all\n"})
	upload := f.publish(t, "c0ffee", "", "")
	sum := sha256.Sum256(data)
	if err := f.db.Model(upload).Updates(map[string]any{"sha256": hex.EncodeToString(sum[:]), "size_bytes": len(data)}).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.Put(t.Context(), ansible.PlaybookCaptureKey(f.playbook.ID, upload.ID), data); err != nil {
		t.Fatal(err)
	}
	get := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/ansible/playbooks/"+f.playbook.ID.String()+"/snapshot-file", nil))
		return w
	}

	first := make(chan int, 1)
	go func() { first <- get().Code }()
	select {
	case <-store.opened:
	case code := <-first:
		t.Fatalf("the first preview answered %d without reading storage", code)
	case <-time.After(15 * time.Second):
		t.Fatal("the first preview did not reach storage")
	}
	if snapshotbudget.TryAcquire() {
		snapshotbudget.Release()
		t.Error("the preview left the slot of the API's other snapshot reads free")
	}
	if w := get(); w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "1" {
		t.Errorf("a preview beside another gave %d with Retry-After %q, want 503 with 1", w.Code, w.Header().Get("Retry-After"))
	}
	if n := store.reads.Load(); n != 1 {
		t.Errorf("%d reads of storage, want the refused preview to open nothing", n)
	}
	close(store.resume)
	if code := <-first; code != http.StatusOK {
		t.Errorf("the first preview gave %d, want 200", code)
	}
	if w := get(); w.Code != http.StatusOK {
		t.Errorf("a preview after the first gave %d, want 200", w.Code)
	}
}
