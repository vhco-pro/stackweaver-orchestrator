// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/storage"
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

// stateUploadRouter mounts the job token and state routes on a handler that stores through store.
func (f *agentPrepFixture) stateUploadRouter(t *testing.T, store storage.Client) (*gin.Engine, *apikey.Service) {
	t.Helper()
	cs, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	svc := apikey.NewService(repository.NewAPIKeyRepository(f.db), nil, nil, nil)
	h := &RunnerAgentHandler{
		db: f.db, runnerRepo: repository.NewRunnerRepository(f.db), jobExecRepo: repository.NewRunnerJobExecutionRepository(f.db),
		apiKeyService: svc, ansibleJobRepo: repository.NewAnsibleJobRepository(f.db), playbookRepo: repository.NewAnsiblePlaybookRepository(f.db),
		vcsRegistry: vcs.NewProviderRegistry(nil, nil, nil, nil), storageClient: store, cryptoService: cs,
	}
	h.stateService = state.NewService(repository.NewStateVersionRepository(f.db), repository.NewStateLockRepository(f.db), repository.NewWorkspaceRepository(f.db), store, nil, cs)
	return f.router(func(authed *gin.RouterGroup) {
		authed.POST("/jobs/:id/token", middleware.RequireRunnerToken(), h.JobToken)
		authed.POST("/jobs/:id/state", middleware.JobData(), h.UploadState)
	}), svc
}

// An apply's state upload whose object storage refuses leaves no trace in the workspace: its row is
// not touched, so the state generation the apply started from still holds, and the same upload is
// accepted when the executor sends it again.
func TestUploadState_ARefusedObjectLeavesNoTrace(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := &refusingStateStore{Memory: storagetest.NewMemory()}
	r, svc := f.stateUploadRouter(t, store)
	run := f.seedApplyingRun(t)
	t.Cleanup(func() { f.db.Where("workspace_id = ?", run.WorkspaceID).Delete(&models.StateObjectDisposal{}) })
	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "job"); code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	type trace struct {
		rowVersion          string
		disposals, versions int64
		objects             []string
	}
	read := func() trace {
		t.Helper()
		var got trace
		if err := f.db.Raw("SELECT xmin::text FROM workspaces WHERE id = ?", run.WorkspaceID).Scan(&got.rowVersion).Error; err != nil {
			t.Fatal(err)
		}
		if err := f.db.Model(&models.StateObjectDisposal{}).Where("workspace_id = ?", run.WorkspaceID).Count(&got.disposals).Error; err != nil {
			t.Fatal(err)
		}
		if err := f.db.Model(&models.StateVersion{}).Where("workspace_id = ?", run.WorkspaceID).Count(&got.versions).Error; err != nil {
			t.Fatal(err)
		}
		objects, err := store.List(t.Context(), models.WorkspaceStoragePrefix(run.WorkspaceID))
		if err != nil {
			t.Fatal(err)
		}
		for _, object := range objects {
			got.objects = append(got.objects, object.Key)
		}
		slices.Sort(got.objects)
		return got
	}
	upload := jobDataCall{method: http.MethodPost, path: "/api/v2/runner/jobs/" + run.ID + "/state", body: f.stateUpload()}
	savedPlans := savedPlansAtCurrentGeneration(t, f.db, run.WorkspaceID)
	before := read()
	store.refuse = true
	if code, _, body := f.doJobData(t, r, "job", upload); code < 500 {
		t.Fatalf("the upload whose object was refused: %d %s, want a server error", code, body)
	}
	if after := read(); after.rowVersion != before.rowVersion || after.disposals != before.disposals || after.versions != before.versions || !slices.Equal(after.objects, before.objects) {
		t.Errorf("after the refused upload the workspace has %+v, want it as before: %+v", after, before)
	}
	sweepAndCheckSavedPlans(t, f.db, savedPlans, models.RunStatusPlannedAndSaved, "")
	store.refuse = false
	if code, _, body := f.doJobData(t, r, "job", upload); code != http.StatusOK {
		t.Fatalf("the same upload sent again: %d %s, want 200", code, body)
	}
	sweepAndCheckSavedPlans(t, f.db, savedPlans, models.RunStatusDiscarded, repository.StalePlanDetail)
	f.checkSavedPlanDiscardRead(t, run.WorkspaceID, savedPlans)
}
