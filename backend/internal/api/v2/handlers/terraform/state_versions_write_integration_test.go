// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

// refusingStateStore stores nothing while refuse is set: every Put fails at once.
type refusingStateStore struct {
	*storagetest.Memory
	refuse bool
}

func (s *refusingStateStore) Put(ctx context.Context, key string, data []byte) error {
	if s.refuse {
		return errors.New("test: storage refused the write")
	}
	return s.Memory.Put(ctx, key, data)
}

// A pushed state whose object storage refuses leaves no trace in the workspace: its row is not
// touched, so the state generation an apply started from still holds, and the same push succeeds when
// it is sent again.
func TestStateVersionCreate_ARefusedObjectLeavesNoTrace(t *testing.T) {
	f := setupStateVersionContract(t)
	store := &refusingStateStore{Memory: f.store}
	f.router = stateVersionContractRouter(f.db, store)
	f.lockBy(t, &f.owner.ID)
	path := "/workspaces/" + f.workspace.ID + "/state-versions"
	type trace struct {
		rowVersion          string
		disposals, versions int64
		objects             []string
	}
	read := func() trace {
		t.Helper()
		var got trace
		if err := f.db.Raw("SELECT xmin::text FROM workspaces WHERE id = ?", f.workspace.ID).Scan(&got.rowVersion).Error; err != nil {
			t.Fatal(err)
		}
		if err := f.db.Model(&models.StateObjectDisposal{}).Where("workspace_id = ?", f.workspace.ID).Count(&got.disposals).Error; err != nil {
			t.Fatal(err)
		}
		if err := f.db.Model(&models.StateVersion{}).Where("workspace_id = ?", f.workspace.ID).Count(&got.versions).Error; err != nil {
			t.Fatal(err)
		}
		objects, err := f.store.List(t.Context(), models.WorkspaceStoragePrefix(f.workspace.ID))
		if err != nil {
			t.Fatal(err)
		}
		for _, object := range objects {
			got.objects = append(got.objects, object.Key)
		}
		slices.Sort(got.objects)
		return got
	}
	before := read()
	store.refuse = true
	if code, raw := f.call(t, f.owner.ID, http.MethodPost, path, stateDocument(t, 1, "", "")); code < 500 {
		t.Fatalf("the push whose object was refused: %d %s, want a server error", code, raw)
	}
	if after := read(); after.rowVersion != before.rowVersion || after.disposals != before.disposals || after.versions != before.versions || !slices.Equal(after.objects, before.objects) {
		t.Errorf("after the refused push the workspace has %+v, want it as before: %+v", after, before)
	}
	store.refuse = false
	if code, raw := f.call(t, f.owner.ID, http.MethodPost, path, stateDocument(t, 1, "", "")); code != http.StatusCreated {
		t.Errorf("the same push sent again: %d %s, want 201", code, raw)
	}
	t.Cleanup(func() {
		f.db.Where("workspace_id = ?", f.workspace.ID).Delete(&models.StateVersion{})
		f.db.Where("workspace_id = ?", f.workspace.ID).Delete(&models.StateObjectDisposal{})
	})
}
