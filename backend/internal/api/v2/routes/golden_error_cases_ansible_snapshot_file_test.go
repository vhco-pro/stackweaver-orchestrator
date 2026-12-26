// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/snapshotbudget"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

const snapshotFileRoute = "GET /api/v2/ansible/playbooks/:id/snapshot-file"

// publishPlaybook publishes a snapshot of the seeded playbook, whose file takes size bytes, in the
// case's copy and the slot's bucket, and returns the request that reads the file.
func publishPlaybook(t *testing.T, w *writeRun, size int) *http.Request {
	t.Helper()
	var playbook models.AnsiblePlaybook
	if err := w.db.First(&playbook, "id = ?", w.id("playbooks")).Error; err != nil {
		t.Fatalf("read the seeded playbook: %v", err)
	}
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	header := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: playbook.PlaybookPath, Mode: 0o644, Size: int64(size)})
	_, body := tw.Write(bytes.Repeat([]byte("#"), size))
	if err := errors.Join(header, body, tw.Close(), gz.Close()); err != nil {
		t.Fatalf("build the snapshot: %v", err)
	}
	var project models.Project
	if err := w.db.First(&project, "id = ?", playbook.ProjectID).Error; err != nil {
		t.Fatalf("read the playbook's project: %v", err)
	}
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: project.OrganizationID, Provider: models.VCSProviderGitHub, AccountName: "golden-snapshot"}
	if err := w.db.Create(conn).Error; err != nil {
		t.Fatalf("create the connection in the case's copy: %v", err)
	}
	playbook.VCSConnectionID, playbook.VCSRepository, playbook.VCSBranch = &conn.ID, "acme/infra", "main"
	sum, now := sha256.Sum256(archive.Bytes()), time.Now()
	upload := &models.PlaybookSnapshotUpload{
		ID: uuid.New(), PlaybookID: playbook.ID, WorkItemID: "wi-golden", Attempt: 1, Sequence: playbook.LastSnapshotSequence + 1,
		Commit: "c0ffee", SHA256: hex.EncodeToString(sum[:]), SizeBytes: int64(archive.Len()), StoredAt: &now,
	}
	if err := w.db.Create(upload).Error; err != nil {
		t.Fatalf("create the upload in the case's copy: %v", err)
	}
	if err := w.db.Model(&playbook).Updates(map[string]any{
		"vcs_connection_id": playbook.VCSConnectionID, "vcs_repository": playbook.VCSRepository, "vcs_branch": playbook.VCSBranch,
		"published_snapshot_id": upload.ID, "published_snapshot_sequence": upload.Sequence, "published_snapshot_source": playbook.SnapshotSource(),
	}).Error; err != nil {
		t.Fatalf("publish the upload in the case's copy: %v", err)
	}
	if err := w.rec.store.Put(t.Context(), ansible.PlaybookCaptureKey(playbook.ID, upload.ID), archive.Bytes()); err != nil {
		t.Fatalf("store the snapshot: %v", err)
	}
	return w.jsonRequest(t, http.MethodGet, "/api/v2/ansible/playbooks/"+playbook.ID.String()+"/snapshot-file", nil)
}

func init() {
	registerErrorCases(
		errorCase{
			route: snapshotFileRoute, name: "file-too-large", status: http.StatusUnprocessableEntity,
			summary: "The playbook file is larger than 1 MiB, or the snapshot holds too much before it.",
			prepare: func(t *testing.T, w *writeRun) *http.Request { return publishPlaybook(t, w, 1<<20+1) },
		},
		errorCase{
			route: snapshotFileRoute, name: "snapshot-busy", status: http.StatusServiceUnavailable,
			summary: "The API is processing another playbook snapshot. Retry after the seconds in Retry-After.",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				if !snapshotbudget.TryAcquire() {
					t.Fatal("another snapshot has the slot")
				}
				t.Cleanup(snapshotbudget.Release)
				return publishPlaybook(t, w, 1)
			},
		},
	)
}
