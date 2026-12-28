// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/require"
)

func TestWorkspaceProjectMovePreservesHistory(t *testing.T) {
	f := setupForceUnlockFixture(t)
	seed := func(row any) {
		t.Helper()
		require.NoError(t, f.db.Create(row).Error)
		t.Cleanup(func() {
			if err := f.db.Delete(row).Error; err != nil {
				t.Errorf("deleting %T: %v", row, err)
			}
		})
	}
	destination := models.Project{OrganizationID: f.org.ID, Name: "move-history-destination"}
	seed(&destination)
	t.Cleanup(func() {
		if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspaceID).Update("project_id", f.projectID).Error; err != nil {
			t.Error(err)
		}
	})
	target := models.Workspace{ProjectID: f.projectID, Name: "downstream"}
	seed(&target)
	trigger := models.RunTrigger{WorkspaceID: target.ID, SourceableID: f.workspaceID}
	seed(&trigger)

	ctx := t.Context()
	store := storagetest.NewMemory()
	completed := time.Now().UTC().Truncate(time.Second)
	var runIDs, stateIDs []string
	for _, status := range []models.RunStatus{models.RunStatusApplied, models.RunStatusPlannedAndFinished, models.RunStatusDiscarded} {
		run := models.Run{WorkspaceID: f.workspaceID, Status: status, Operation: models.RunOperationPlanAndApply, CompletedAt: &completed}
		seed(&run)
		runIDs = append(runIDs, run.ID)
		require.NoError(t, store.Put(ctx, models.RunLogKey(run.ID, "plan"), []byte("plan log for "+run.ID)))
		require.NoError(t, store.Put(ctx, models.RunPlanFileKey(run.ID), []byte("saved plan for "+run.ID)))
	}
	for version := 1; version <= 2; version++ {
		row := models.StateVersion{WorkspaceID: f.workspaceID, Version: version}
		seed(&row)
		stateIDs = append(stateIDs, row.ID)
		require.NoError(t, store.Put(ctx, row.ObjectKey(), []byte(fmt.Sprintf(`{"version":4,"serial":%d,"resources":[]}`, version))))
	}

	resolver := middleware.NewDBOrgResolver(f.db)
	runs := NewRunHandlerV2(f.handler.runRepo, f.handler.workspaceRepo, f.orgRepo, f.handler.authService, store,
		repository.NewConfigurationVersionRepository(f.db), f.handler.vcsConnectionRepo, nil, nil,
		repository.NewRunPhaseStateRepository(f.db), f.rbac, nil, nil, nil, repository.NewTaskStageRepository(f.db), nil, resolver)
	states := repository.NewStateVersionRepository(f.db)
	stateService := state.NewService(states, nil, f.handler.workspaceRepo, store, nil, nil)
	versions := NewStateVersionHandlerV2(states, f.handler.workspaceRepo, f.handler.projectRepo, f.handler.authService, f.rbac, stateService, store, repository.NewStateVersionOutputRepository(f.db), nil)
	f.router.GET("/api/v2/workspaces/:id/runs", runs.ListByWorkspace)
	f.router.GET("/api/v2/workspaces/:id/state-versions", versions.ListByWorkspace)
	f.router.GET("/api/v2/runs/:id/plan-logs", runs.GetPlanLogs)
	f.router.GET("/api/v2/state-versions/:id/download", versions.Download)

	read := func(path string) string {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v2"+path, nil)
		r.Header.Set("X-Test-User", f.users["owner"].String())
		res := httptest.NewRecorder()
		f.router.ServeHTTP(res, r)
		require.Equal(t, http.StatusOK, res.Code, "%s: %s", path, res.Body)
		return res.Body.String()
	}
	readIDs := func(path string) []string {
		t.Helper()
		var doc struct {
			Data []struct{ ID string }
		}
		require.NoError(t, json.Unmarshal([]byte(read(path)), &doc))
		ids := make([]string, 0, len(doc.Data))
		for _, row := range doc.Data {
			ids = append(ids, row.ID)
		}
		return ids
	}
	checkHistory := func() {
		t.Helper()
		path := "/workspaces/" + f.workspaceID
		require.ElementsMatch(t, runIDs, readIDs(path+"/runs"))
		require.ElementsMatch(t, stateIDs, readIDs(path+"/state-versions"))
		for _, id := range runIDs {
			require.Equal(t, "plan log for "+id, read("/runs/"+id+"/plan-logs"))
			body, err := store.Get(ctx, models.RunPlanFileKey(id))
			require.NoError(t, err)
			require.Equal(t, "saved plan for "+id, string(body))
		}
		for index, id := range stateIDs {
			require.Equal(t, fmt.Sprintf(`{"version":4,"serial":%d,"resources":[]}`, index+1), read("/state-versions/"+id+"/download"))
		}
		var applied models.Run
		require.NoError(t, f.db.Take(&applied, "id = ?", runIDs[0]).Error)
		require.Equal(t, models.RunStatusApplied, applied.Status)
		require.Nil(t, applied.RunTriggersFiredAt)
		links, err := repository.NewRunTriggerRepository(f.db).ListBySourceable(f.workspaceID)
		require.NoError(t, err)
		require.Len(t, links, 1)
		require.Equal(t, trigger.ID, links[0].ID)
		require.Equal(t, target.ID, links[0].WorkspaceID)
	}

	checkHistory()
	res := patchWorkspaceProject(t, f, f.users["owner"], destination.ID, "moved history")
	require.Equal(t, http.StatusOK, res.Code, "%s", res.Body)
	stored, err := f.handler.workspaceRepo.GetByID(f.workspaceID)
	require.NoError(t, err)
	require.Equal(t, destination.ID, stored.ProjectID)
	checkHistory()
}
