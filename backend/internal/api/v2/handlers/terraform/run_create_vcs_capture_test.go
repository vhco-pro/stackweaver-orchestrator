// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A run created on a VCS-backed workspace without a configuration version clones nothing in the
// API (#938, AC-19): it gets a configuration version in status fetching, which an executor fills
// with the branch head. The workspace's latest configuration version, which a run of a workspace
// without VCS falls back to, must not be planned instead, in remote or agent execution mode.

//go:build integration

package terraform

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestRunCreate_VCSWorkspaceGetsAFetchingConfigurationVersion(t *testing.T) {
	for _, mode := range []string{"remote", "agent"} {
		t.Run(mode, func(t *testing.T) {
			f := setupRunConfigurationVersions(t)
			conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgA, Provider: models.VCSProviderGitLab, AccessToken: "unused", AccountName: "runcap-" + uuid.NewString()[:8]}
			if err := f.db.Create(conn).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{}) })
			if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspace).Updates(map[string]any{
				"vcs_connection_id": conn.ID, "vcs_repository": "acme/infra", "vcs_branch": "main", "execution_mode": mode,
			}).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				f.db.Model(&models.Workspace{}).Where("id = ?", f.workspace).Updates(map[string]any{"vcs_connection_id": nil, "vcs_repository": "", "vcs_branch": ""})
				f.db.Where("workspace_id = ? AND status = ?", f.workspace, models.ConfigurationVersionStatusFetching).Delete(&models.Run{})
			})

			body, _ := json.Marshal(map[string]any{"data": map[string]any{
				"type":          "runs",
				"attributes":    map[string]any{"message": "capture", "plan-only": true},
				"relationships": map[string]any{"workspace": map[string]any{"data": map[string]any{"type": "workspaces", "id": f.workspace}}},
			}})
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runs", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/vnd.api+json")
			rec := httptest.NewRecorder()
			f.router.ServeHTTP(rec, req)
			if rec.Code != http.StatusCreated {
				t.Fatalf("run create = %d, want 201.\nbody: %s", rec.Code, rec.Body.String())
			}
			var doc struct {
				Data struct {
					ID string `json:"id"`
				} `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			var run models.Run
			if err := f.db.First(&run, "id = ?", doc.Data.ID).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				f.db.Where("id = ?", run.ID).Delete(&models.Run{})
				if run.ConfigurationVersionID != nil && *run.ConfigurationVersionID != f.own.ID {
					f.db.Where("id = ?", *run.ConfigurationVersionID).Delete(&models.ConfigurationVersion{})
				}
			})
			if run.ConfigurationVersionID == nil {
				t.Fatal("the run has no configuration version")
			}
			if *run.ConfigurationVersionID == f.own.ID {
				t.Fatalf("the run took the workspace's older uploaded configuration version %s instead of capturing the branch", f.own.ID)
			}
			var cv models.ConfigurationVersion
			f.db.First(&cv, "id = ?", *run.ConfigurationVersionID)
			if cv.Status != models.ConfigurationVersionStatusFetching || cv.CommitHash != "" || cv.Source != "tfe-vcs" || cv.WorkspaceID != f.workspace {
				t.Errorf("configuration version = status %s commit %q source %s workspace %s, want fetching at the branch head", cv.Status, cv.CommitHash, cv.Source, cv.WorkspaceID)
			}
		})
	}
}

// A refused run request creates no configuration version: the fetching version is created only
// with its run, so a request refused after the workspace was found to be VCS-backed (here, for an
// identity binding its pool does not offer) leaves nothing that no capture will ever fill.
func TestRunCreate_ARefusedRunLeavesNoFetchingVersion(t *testing.T) {
	f := setupRunCreateScope(t)
	if err := testschema.Ensure(f.db); err != nil {
		t.Fatal(err)
	}
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: f.orgA, Name: "orphan-pool-" + uuid.NewString()[:8], OrganizationScoped: true}
	other := &models.AgentPool{ID: uuid.New(), OrganizationID: f.orgA, Name: "orphan-other-" + uuid.NewString()[:8], OrganizationScoped: true}
	foreign := &models.IdentityBinding{ID: uuid.New(), OrganizationID: f.orgA, AgentPoolID: other.ID, Name: "elsewhere", Mechanism: models.IdentityMechanismAWSIRSA, ServiceAccount: "sw-elsewhere"}
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgA, Provider: models.VCSProviderGitLab, AccessToken: "unused", AccountName: "orphan-" + uuid.NewString()[:8]}
	for _, o := range []any{pool, other, foreign, conn} {
		if err := f.db.Create(o).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspace).Updates(map[string]any{
		"execution_mode": "agent", "agent_pool_id": pool.ID, "identity_binding_id": foreign.ID,
		"vcs_connection_id": conn.ID, "vcs_repository": "acme/infra", "vcs_branch": "main",
	}).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Model(&models.Workspace{}).Where("id = ?", f.workspace).Updates(map[string]any{
			"identity_binding_id": nil, "agent_pool_id": nil, "vcs_connection_id": nil, "vcs_repository": "", "vcs_branch": "",
		})
		f.db.Where("workspace_id = ? AND status = ?", f.workspace, models.ConfigurationVersionStatusFetching).Delete(&models.ConfigurationVersion{})
		f.db.Where("id = ?", foreign.ID).Delete(&models.IdentityBinding{})
		f.db.Where("id IN ?", []uuid.UUID{pool.ID, other.ID}).Delete(&models.AgentPool{})
		f.db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{})
	})
	if rec := f.postRun(t, "", nil); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("a run with another pool's binding = %d %s, want 422", rec.Code, rec.Body.String())
	}
	var fetching int64
	f.db.Model(&models.ConfigurationVersion{}).Where("workspace_id = ? AND status = ?", f.workspace, models.ConfigurationVersionStatusFetching).Count(&fetching)
	if fetching != 0 {
		t.Errorf("a refused run left %d fetching configuration versions, want none", fetching)
	}
}

// The fetching version and its run are created in one transaction (R-16 F-07): a run insert that
// fails leaves no version behind, whatever ends the request between the two writes.
func TestRunCreate_AFailedRunInsertLeavesNoFetchingVersion(t *testing.T) {
	f := setupRunConfigurationVersions(t)
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgA, Provider: models.VCSProviderGitLab, AccessToken: "unused", AccountName: "atomic-" + uuid.NewString()[:8]}
	if err := f.db.Create(conn).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{}) })
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspace).Updates(map[string]any{
		"vcs_connection_id": conn.ID, "vcs_repository": "acme/infra", "vcs_branch": "main", "execution_mode": "remote",
	}).Error; err != nil {
		t.Fatal(err)
	}
	fn := "test_fail_run_insert_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	if err := f.db.Exec(`CREATE FUNCTION ` + fn + `() RETURNS trigger AS $$ BEGIN
		IF NEW.workspace_id = '` + f.workspace + `' THEN RAISE EXCEPTION 'injected run insert failure'; END IF;
		RETURN NEW; END $$ LANGUAGE plpgsql`).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Exec(`DROP TRIGGER IF EXISTS ` + fn + ` ON runs`)
		f.db.Exec(`DROP FUNCTION IF EXISTS ` + fn + `()`)
		f.db.Model(&models.Workspace{}).Where("id = ?", f.workspace).Updates(map[string]any{"vcs_connection_id": nil, "vcs_repository": "", "vcs_branch": ""})
		f.db.Where("workspace_id = ? AND status = ?", f.workspace, models.ConfigurationVersionStatusFetching).Delete(&models.ConfigurationVersion{})
	})
	if err := f.db.Exec(`CREATE TRIGGER ` + fn + ` BEFORE INSERT ON runs FOR EACH ROW EXECUTE FUNCTION ` + fn + `()`).Error; err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"data": map[string]any{
		"type":          "runs",
		"attributes":    map[string]any{"message": "atomic", "plan-only": true},
		"relationships": map[string]any{"workspace": map[string]any{"data": map[string]any{"type": "workspaces", "id": f.workspace}}},
	}})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runs", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/vnd.api+json")
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if rec.Code == http.StatusCreated {
		t.Fatalf("run create succeeded although its insert fails")
	}
	var fetching int64
	f.db.Model(&models.ConfigurationVersion{}).Where("workspace_id = ? AND status = ?", f.workspace, models.ConfigurationVersionStatusFetching).Count(&fetching)
	if fetching != 0 {
		t.Errorf("a failed run insert left %d fetching configuration versions, want none", fetching)
	}
}

func TestRunCreate_VCSDestroyCancelsRunsAcrossSources(t *testing.T) {
	f := setupRunConfigurationVersions(t)
	conn := &models.VCSConnection{OrganizationID: f.orgA, Provider: models.VCSProviderGitLab, AccountName: "destroy-" + uuid.NewString()}
	require.NoError(t, f.db.Create(conn).Error)
	t.Cleanup(func() { require.NoError(t, f.db.Delete(conn).Error) })
	workspaces := repository.NewWorkspaceRepository(f.db)
	oldRepo, newRepo := "acme/old", "acme/new"
	linked, _, err := workspaces.UpdateVCSLink(t.Context(), f.workspace, repository.WorkspaceVCSUpdate{ConnectionID: &conn.ID, Repository: &oldRepo})
	require.NoError(t, err)
	earlier := &models.ConfigurationVersion{
		WorkspaceID: f.workspace, Status: models.ConfigurationVersionStatusUploaded, Source: "tfe-vcs",
		VCSLinkGeneration: &linked.VCSLinkGeneration, VCSRepository: oldRepo, VCSConnectionID: &conn.ID,
	}
	require.NoError(t, f.db.Create(earlier).Error)
	t.Cleanup(func() {
		require.NoError(t, f.db.Where("workspace_id = ? AND source = ?", f.workspace, "tfe-vcs").Delete(&models.ConfigurationVersion{}).Error)
	})
	t.Cleanup(func() {
		require.NoError(t, f.db.Where("workspace_id = ?", f.workspace).Delete(&models.Run{}).Error)
	})
	runs := []*models.Run{
		{WorkspaceID: f.workspace, ConfigurationVersionID: &f.own.ID, Status: models.RunStatusPlanned, Operation: models.RunOperationPlanAndApply, AutoApplyAfterPlan: true},
		{WorkspaceID: f.workspace, ConfigurationVersionID: &earlier.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply, AutoApply: true},
	}
	for _, run := range runs {
		require.NoError(t, f.db.Create(run).Error)
	}
	_, _, err = workspaces.UpdateVCSLink(t.Context(), f.workspace, repository.WorkspaceVCSUpdate{Repository: &newRepo})
	require.NoError(t, err)
	rec := f.postRunDocument(t, map[string]any{"is-destroy": true}, "")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	for _, run := range runs {
		require.NoError(t, f.db.Take(run, "id = ?", run.ID).Error)
		if run.Status != models.RunStatusCancelled {
			t.Errorf("run of configuration %s remained %s, want cancelled", *run.ConfigurationVersionID, run.Status)
		}
	}
}

func TestRunCreate_VCSCaptureAgainstDisconnect(t *testing.T) {
	for _, disconnectFirst := range []bool{true, false} {
		name := "admission first"
		if disconnectFirst {
			name = "disconnect first"
		}
		t.Run(name, func(t *testing.T) {
			f := setupRunConfigurationVersions(t)
			conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgA, Provider: models.VCSProviderGitLab, AccountName: "capture-order-" + uuid.NewString()}
			if err := f.db.Create(conn).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				f.db.Where("workspace_id = ?", f.workspace).Delete(&models.Run{})
				f.db.Where("workspace_id = ? AND source = ?", f.workspace, "tfe-vcs").Delete(&models.ConfigurationVersion{})
				f.db.Delete(conn)
			})
			workspaces := repository.NewWorkspaceRepository(f.db)
			repo, branch := "acme/infra", "main"
			linked, _, err := workspaces.UpdateVCSLink(t.Context(), f.workspace, repository.WorkspaceVCSUpdate{ConnectionID: &conn.ID, Repository: &repo, Branch: &branch})
			if err != nil {
				t.Fatal(err)
			}
			previous := &models.Run{
				WorkspaceID: f.workspace, ConfigurationVersionID: &f.own.ID,
				Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly,
			}
			if err := f.db.Create(previous).Error; err != nil {
				t.Fatal(err)
			}
			disconnect := func() {
				t.Helper()
				if _, _, err := workspaces.UpdateVCSLink(t.Context(), f.workspace, repository.WorkspaceVCSUpdate{Disconnect: true}); err != nil {
					t.Fatal(err)
				}
			}
			if disconnectFirst {
				called := false
				query := f.db.Callback().Query()
				const callback = "test:disconnect_after_connection_read"
				if err := query.After("gorm:query").Register(callback, func(tx *gorm.DB) {
					if c, ok := tx.Statement.Dest.(*models.VCSConnection); ok && c.ID == conn.ID && !called {
						called = true
						disconnect()
					}
				}); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { query.Remove(callback) })
				rec := f.postRunDocument(t, map[string]any{"plan-only": true}, "")
				if !called || rec.Code != http.StatusConflict {
					t.Errorf("run after disconnect = %d, want 409 (hook ran: %v)", rec.Code, called)
				}
			} else {
				if rec := f.postRunDocument(t, map[string]any{"plan-only": true}, ""); rec.Code != http.StatusCreated {
					t.Fatalf("run before disconnect = %d %s, want 201", rec.Code, rec.Body.String())
				}
				disconnect()
			}
			var versions []models.ConfigurationVersion
			if err := f.db.Where("workspace_id = ? AND source = ?", f.workspace, "tfe-vcs").Find(&versions).Error; err != nil {
				t.Fatal(err)
			}
			var runs []models.Run
			if err := f.db.Where("workspace_id = ?", f.workspace).Find(&runs).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.Take(previous, "id = ?", previous.ID).Error; err != nil {
				t.Fatal(err)
			}
			wantStatus := models.RunStatusCancelled
			if disconnectFirst {
				wantStatus = models.RunStatusPending
			}
			if previous.Status != wantStatus {
				t.Errorf("previous run status = %s, want %s", previous.Status, wantStatus)
			}
			if disconnectFirst {
				if len(versions) != 0 || len(runs) != 1 {
					t.Errorf("disconnect first left %d new versions and %d total runs, want zero and one", len(versions), len(runs))
				}
				return
			}
			if len(versions) != 1 || len(runs) != 2 {
				t.Fatalf("admission first left %d new versions and %d total runs, want one and two", len(versions), len(runs))
			}
			cv := versions[0]
			if cv.VCSLinkGeneration == nil || *cv.VCSLinkGeneration != linked.VCSLinkGeneration ||
				cv.VCSRepository != repo || cv.VCSConnectionID == nil || *cv.VCSConnectionID != conn.ID {
				t.Error("admitted version did not retain the old repository link")
			}
		})
	}
}
