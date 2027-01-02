// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// refusingStateStore stores nothing while refuse is set: every Put fails at once.
type refusingStateStore struct {
	*storagetest.Memory
	refuse bool
}

func TestSavedPlansAfterWorkspaceStateChanges(t *testing.T) {
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
	for _, operation := range []string{"state push", "resource removal", "rollback by deletion"} {
		t.Run(operation, func(t *testing.T) {
			f := setupStateVersionContract(t)
			path := "/workspaces/" + f.workspace.ID + "/state-versions"
			f.lockBy(t, &f.owner.ID)
			push := func(serial int) string {
				t.Helper()
				code, body := f.call(t, f.owner.ID, http.MethodPost, path, stateDocument(t, serial, "", ""))
				if code != http.StatusCreated {
					t.Fatalf("pushing state %d: %d %s", serial, code, body)
				}
				return decodeStateVersion(t, body).ID
			}
			base := push(1)
			if operation == "rollback by deletion" {
				base = push(2)
			}
			plans := seedWaitingSavedPlans(t, f.db, f.workspace.ID)
			switch operation {
			case "state push":
				push(2)
			case "resource removal":
				f.lockBy(t, nil)
				body := `{"data":{"type":"state-versions","attributes":{"address":"null_resource.a"}}}`
				if code, raw := f.call(t, f.owner.ID, http.MethodPost, path+"/remove-resource", body); code != http.StatusCreated {
					t.Fatalf("removing a resource: %d %s", code, raw)
				}
			case "rollback by deletion":
				f.lockBy(t, nil)
				if code, raw := f.call(t, f.owner.ID, http.MethodDelete, "/state-versions/"+base, ""); code != http.StatusNoContent {
					t.Fatalf("deleting current state: %d %s", code, raw)
				}
				latest, err := repository.NewStateVersionRepository(f.db).GetLatest(f.workspace.ID)
				if err != nil || latest.Version != 1 {
					t.Fatalf("reading state after rollback: %+v, %v", latest, err)
				}
			}
			checkPlansDiscardedAfterStateChange(t, f.db, plans)
			checkSavedPlanDiscardRead(t, f, plans)
		})
	}
}

func checkSavedPlanDiscardRead(t *testing.T, f *stateVersionFixture, ids []string) {
	t.Helper()
	projects := repository.NewProjectRepository(f.db)
	rbacService := rbac.NewServiceWithTeams(repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), projects)
	var project models.Project
	require.NoError(t, f.db.Take(&project, "id = ?", f.workspace.ProjectID).Error)
	team := models.Team{OrganizationID: project.OrganizationID, Name: "plan readers"}
	require.NoError(t, f.db.Create(&team).Error)
	t.Cleanup(func() {
		if err := f.db.Delete(&team).Error; err != nil {
			t.Error(err)
		}
	})
	require.NoError(t, f.db.Where("user_id = ?", f.other.ID).Delete(&models.TeamMember{}).Error)
	require.NoError(t, f.db.Create(&models.TeamMember{TeamID: team.ID, UserID: f.other.ID}).Error)
	custom, readRuns, readOutputs := "custom", "read", "read-outputs"
	require.NoError(t, f.db.Create(&models.TeamWorkspaceAccess{
		TeamID: team.ID, WorkspaceID: f.workspace.ID, Access: &custom, Runs: &readRuns, StateVersions: &readOutputs,
	}).Error)
	h := &RunHandlerV2{
		runRepo: repository.NewRunRepository(f.db), workspaceRepo: repository.NewWorkspaceRepository(f.db),
		taskStageRepo: repository.NewTaskStageRepository(f.db),
		authService:   auth.NewService(repository.NewUserRepository(f.db)),
		rbacService:   rbacService,
	}
	f.router.GET("/runs/:id", h.Get)
	for _, id := range ids {
		code, raw := f.call(t, f.other.ID, http.MethodGet, "/runs/"+id, "")
		require.Equal(t, http.StatusOK, code, string(raw))
		var doc struct {
			Data struct {
				Attributes RunAttributes `json:"attributes"`
			} `json:"data"`
		}
		require.NoError(t, json.Unmarshal(raw, &doc))
		attrs := doc.Data.Attributes
		require.Equal(t, string(models.RunStatusDiscarded), attrs.Status)
		require.Equal(t, repository.StalePlanDetail, attrs.StatusDetail)
		require.False(t, attrs.Permissions.CanApply)
	}
}

func seedWaitingSavedPlans(t *testing.T, db *gorm.DB, workspaceID string) []string {
	t.Helper()
	var workspace models.Workspace
	if err := db.Select("state_generation").Take(&workspace, "id = ?", workspaceID).Error; err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, 2)
	for range 2 {
		run := models.Run{
			WorkspaceID: workspaceID, SavePlan: true, Attempt: 1,
			Status: models.RunStatusPlannedAndSaved, Operation: models.RunOperationPlanAndApply,
		}
		if err := db.Create(&run).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := db.Delete(&run).Error; err != nil {
				t.Error(err)
			}
		})
		input := models.RunnerPlanInput{RunID: run.ID, WorkspaceID: workspaceID, Attempt: run.Attempt, Generation: workspace.StateGeneration}
		if err := db.Create(&input).Error; err != nil {
			t.Fatal(err)
		}
		artifact := models.RunnerPlanArtifact{ID: uuid.New(), RunID: run.ID, Attempt: run.Attempt, InputID: input.ID, Digest: make([]byte, 32), SizeBytes: 1}
		if err := db.Create(&artifact).Error; err != nil {
			t.Fatal(err)
		}
		ids = append(ids, run.ID)
	}
	return ids
}

func checkPlansDiscardedAfterStateChange(t *testing.T, db *gorm.DB, ids []string) {
	t.Helper()
	runs := repository.NewRunRepository(db)
	if _, err := runs.DiscardStaleOrExpiredPlans(t.Context(), time.Now(), 100); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		run, err := runs.GetByID(id)
		if err != nil {
			t.Fatal(err)
		}
		if run.Status != models.RunStatusDiscarded || run.StatusDetail != repository.StalePlanDetail {
			t.Errorf("saved plan %s after the sweep = %s, %q, want discarded with the stale plan reason", id, run.Status, run.StatusDetail)
		}
	}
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
