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
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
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

func (f *fakeComparer) Compare(_ context.Context, _ *models.VCSConnection, _, _, base, head string) (int, int, error) {
	f.calls = append(f.calls, "compare "+base+"..."+head)
	return f.ahead, f.behind, f.err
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

	if code, _ := f.get(t, path, f.stranger(t)); code != http.StatusForbidden {
		t.Errorf("a caller without read access got %d, want 403", code)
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
// the published snapshot through JSON:API meta, with 404, 422 and 500 for no snapshot, a file over
// 1 MiB and a tampered archive, never calls the provider, and answers 403 to a stranger.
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

	store1 := func(files map[string]string, tamper bool) {
		t.Helper()
		data := snapshotArchive(t, files)
		upload := f.publish(t, "c0ffee", "", "")
		sum := sha256.Sum256(data)
		f.db.Model(upload).Updates(map[string]any{"sha256": hex.EncodeToString(sum[:]), "size_bytes": len(data)})
		if tamper {
			data = append([]byte{}, data...)
			data[len(data)/2] ^= 0xff
		}
		if err := store.Put(context.Background(), ansible.PlaybookCaptureKey(f.playbook.ID, upload.ID), data); err != nil {
			t.Fatal(err)
		}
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
			if err := f.db.Exec("UPDATE ansible_playbooks SET vcs_connection_id = ? WHERE id = ?", tc.conn.ID, f.playbook.ID).Error; err != nil {
				t.Fatal(err)
			}
			f.handler.providers = tc.providers
			defer func() {
				f.db.Exec("UPDATE ansible_playbooks SET vcs_connection_id = ? WHERE id = ?", f.conn.ID, f.playbook.ID)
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

	store1(map[string]string{"site.yml": playbookYAML}, true)
	if code, _ := f.get(t, path); code != http.StatusInternalServerError {
		t.Errorf("a tampered archive gave %d, want 500", code)
	}

	if len(fake.calls) != 0 {
		t.Errorf("the snapshot file reached the VCS provider: %v", fake.calls)
	}
	if code, _ := f.get(t, path, f.stranger(t)); code != http.StatusForbidden {
		t.Errorf("a caller without read access got %d, want 403", code)
	}
}
