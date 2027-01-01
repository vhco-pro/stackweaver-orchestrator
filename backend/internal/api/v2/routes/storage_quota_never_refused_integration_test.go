// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"bytes"
	"crypto/md5" //nolint:gosec // The TFE state API requires this checksum.
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/stretchr/testify/require"
)

const quotaTestState = `{"version":4,"terraform_version":"1.10.6","serial":1,"lineage":"11111111-2222-4333-8444-555555555555","outputs":{},"resources":[]}`

func quotaStateDocument() string {
	sum := md5.Sum([]byte(quotaTestState)) //nolint:gosec // The TFE state API requires this checksum.
	return fmt.Sprintf(`{"data":{"type":"state-versions","attributes":{"serial":1,"md5":"%x","state":%q}}}`,
		sum, base64.StdEncoding.EncodeToString([]byte(quotaTestState)))
}

func TestOverQuota_NothingElseIsRefused(t *testing.T) {
	profile := runnercontract.PublicationProfile{Name: runnercontract.PublicationStandard, Qualification: "quota-fixture"}
	capacity, err := state.NewPublicationCapacity(
		state.PublicationBudget{MemoryBytes: 32 << 30, ScratchBytes: 2 << 30, Operations: 1},
		[]runnercontract.PublicationProfile{profile}, func(runnercontract.PublicationProfile) bool { return true },
	)
	require.NoError(t, err)
	f := newStorageQuotaFixture(t, v2routes.WithStatePublicationCapacity(capacity))
	ws := quotaWorkspace(t, f)
	owner := f.tokens["owner-user"]
	module := models.Module{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "quota", Provider: "aws"}
	require.NoError(t, f.db.Create(&module).Error)
	rec := quotaPublishModule(t, f, owner, module.Name, "1.0.0")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	quotaSnapshot(t, f, fixtureStorageQuota+1, time.Now())

	path := "/api/v2/workspaces/" + ws.ID
	request := func(t *testing.T, token, method, path, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		rec := performAdminOrganizationRequest(t.Context(), f.router, method, path, token, "", body)
		require.Equal(t, status, rec.Code, "%s %s: %s", method, path, rec.Body.String())
		return rec
	}
	t.Run("state upload and download", func(t *testing.T) {
		request(t, owner, http.MethodPost, path+"/actions/lock", "{}", http.StatusOK)
		request(t, owner, http.MethodPost, path+"/state-versions", quotaStateDocument(), http.StatusCreated)
		request(t, owner, http.MethodPost, path+"/actions/unlock", "{}", http.StatusOK)
		var version models.StateVersion
		require.NoError(t, f.db.Take(&version, "workspace_id = ?", ws.ID).Error)
		rec := request(t, owner, http.MethodGet, "/api/v2/state-versions/"+version.ID+"/download", "", http.StatusOK)
		require.JSONEq(t, quotaTestState, rec.Body.String())
	})
	t.Run("lock and unlock", func(t *testing.T) {
		request(t, owner, http.MethodPost, path+"/actions/lock", "{}", http.StatusOK)
		var current models.Workspace
		require.NoError(t, f.db.Take(&current, "id = ?", ws.ID).Error)
		require.True(t, current.Locked)
		request(t, owner, http.MethodPost, path+"/actions/unlock", "{}", http.StatusOK)
		require.NoError(t, f.db.Take(&current, "id = ?", ws.ID).Error)
		require.False(t, current.Locked)
	})
	for _, a := range []struct {
		action        string
		before, after models.RunStatus
	}{
		{"cancel", models.RunStatusPending, models.RunStatusCancelled},
		{"discard", models.RunStatusPlanned, models.RunStatusDiscarded},
	} {
		t.Run(a.action, func(t *testing.T) {
			run := models.Run{WorkspaceID: ws.ID, Status: a.before}
			require.NoError(t, f.db.Create(&run).Error)
			request(t, owner, http.MethodPost, "/api/v2/runs/"+run.ID+"/actions/"+a.action, "", http.StatusAccepted)
			require.NoError(t, f.db.Take(&run, "id = ?", run.ID).Error)
			require.Equal(t, a.after, run.Status)
		})
	}
	t.Run("module download", func(t *testing.T) {
		rec := request(t, owner, http.MethodGet, "/v1/modules/"+f.orgA.Name+"/quota/aws/1.0.0/archive.tar.gz", "", http.StatusOK)
		require.Equal(t, "application/gzip", rec.Header().Get("Content-Type"))
		require.NotEmpty(t, rec.Body.Bytes())
	})
	t.Run("Ansible launch", func(t *testing.T) {
		playbook := models.AnsiblePlaybook{ID: uuid.New(), ProjectID: ws.ProjectID, Name: "quota", PlaybookPath: "site.yml"}
		inventory := models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgA.ID, ProjectID: &ws.ProjectID, Name: "quota", Type: "static"}
		template := models.AnsibleJobTemplate{ID: uuid.New(), ProjectID: ws.ProjectID, PlaybookID: playbook.ID, InventoryID: inventory.ID, Name: "quota"}
		for _, row := range []any{&playbook, &inventory, &template} {
			require.NoError(t, f.db.Create(row).Error)
		}
		rec := request(t, owner, http.MethodPost, "/api/v2/ansible/job-templates/"+template.ID.String()+"/launch", "", http.StatusCreated)
		var result struct{ Data struct{ ID uuid.UUID } }
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &result))
		var job models.AnsibleJob
		require.NoError(t, f.db.Take(&job, "id = ?", result.Data.ID).Error)
		require.Equal(t, &template.ID, job.TemplateID)
	})
	t.Run("launcher state", func(t *testing.T) {
		now := time.Now()
		workspace := models.Workspace{ID: "ws-" + uuid.NewString()[:16], ProjectID: ws.ProjectID, Name: "launcher-quota"}
		require.NoError(t, f.db.Create(&workspace).Error)
		pool := models.AgentPool{OrganizationID: f.orgA.ID, Name: "quota"}
		require.NoError(t, f.db.Create(&pool).Error)
		launcher := models.Runner{OrganizationID: &f.orgA.ID, AgentPoolID: &pool.ID, Name: "quota"}
		require.NoError(t, f.db.Create(&launcher).Error)
		run := models.Run{
			WorkspaceID: workspace.ID, AgentPoolID: &pool.ID, RunnerID: &launcher.ID,
			Status: models.RunStatusApplying, Attempt: 1, ClaimedPhase: "apply", DispatchedAt: &now,
		}
		require.NoError(t, f.db.Create(&run).Error)
		attempt := models.ApplyAttempt{
			RunID: run.ID, WorkspaceID: workspace.ID, OrganizationID: f.orgA.ID,
			LauncherID: launcher.ID, Attempt: 1, StateDeadline: now.Add(time.Hour),
		}
		require.NoError(t, f.db.Create(&attempt).Error)
		_, jobToken, err := f.keys.CreateJobToken(f.orgA.ID, &pool.ID, apikey.JobPrincipal{
			Kind: models.JobTypeTofuRun, JobID: run.ID, RunnerID: launcher.ID, Attempt: 1,
		}, now.Add(time.Hour))
		require.NoError(t, err)

		digest := sha256.Sum256([]byte(quotaTestState))
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/state", strings.NewReader(quotaTestState))
		req.Header.Set("Authorization", "Bearer "+jobToken)
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set(runnercontract.StateSequenceHeader, "1")
		req.Header.Set(runnercontract.StateDigestHeader, fmt.Sprintf("%x", digest))
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var version models.StateVersion
		require.NoError(t, f.db.Take(&version, "run_id = ?", run.ID).Error)
		require.Equal(t, 1, version.Version)
	})
	t.Run("running plan", func(t *testing.T) {
		now := time.Now()
		workspace := models.Workspace{ID: "ws-" + uuid.NewString()[:16], ProjectID: ws.ProjectID, Name: "plan-quota"}
		require.NoError(t, f.db.Create(&workspace).Error)
		pool := models.AgentPool{OrganizationID: f.orgA.ID, Name: "plan-quota"}
		require.NoError(t, f.db.Create(&pool).Error)
		launcher := models.Runner{OrganizationID: &f.orgA.ID, AgentPoolID: &pool.ID, Name: "plan-quota"}
		require.NoError(t, f.db.Create(&launcher).Error)
		run := models.Run{
			WorkspaceID: workspace.ID, AgentPoolID: &pool.ID, RunnerID: &launcher.ID, Operation: models.RunOperationPlanAndApply,
			Status: models.RunStatusPlanning, Attempt: 1, ClaimedPhase: "plan", DispatchedAt: &now,
		}
		require.NoError(t, f.db.Create(&run).Error)
		require.NoError(t, f.db.Create(&models.RunnerPlanInput{RunID: run.ID, Attempt: 1, WorkspaceID: workspace.ID}).Error)
		_, jobToken, err := f.keys.CreateJobToken(f.orgA.ID, &pool.ID, apikey.JobPrincipal{
			Kind: models.JobTypeTofuRun, JobID: run.ID, RunnerID: launcher.ID, Attempt: 1,
		}, now.Add(time.Hour))
		require.NoError(t, err)
		report := func(path, contentType string, body []byte) {
			t.Helper()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+run.ID+path, bytes.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+jobToken)
			req.Header.Set("Content-Type", contentType)
			rec := httptest.NewRecorder()
			f.router.ServeHTTP(rec, req)
			require.Equal(t, http.StatusOK, rec.Code, "%s: %s", path, rec.Body.String())
		}
		reportJSON := func(path string, body any) {
			t.Helper()
			raw, err := json.Marshal(body)
			require.NoError(t, err)
			report(path, "application/json", raw)
		}

		reportJSON("/output", runnercontract.JobOutputRequest{RunnerID: launcher.ID.String(), Stream: "plan", Output: "Plan: 1 to add\n"})
		saved := []byte("PK\x03\x04 quota saved plan")
		report("/plan", "application/octet-stream", saved)
		reportJSON("/complete", runnercontract.JobCompleteRequest{
			RunnerID: launcher.ID.String(), Attempt: 1, Phase: "plan", Status: "completed", HasChanges: true, ResourceAdditions: 1,
			PlanJSON: `{"format_version":"1.2","resource_changes":[{"address":"terraform_data.quota","mode":"managed","type":"terraform_data","name":"quota","change":{"actions":["create"]}}]}`,
		})

		var artifact models.RunnerPlanArtifact
		require.NoError(t, f.db.Take(&artifact, "run_id = ?", run.ID).Error)
		require.EqualValues(t, len(saved), artifact.SizeBytes)
		rec := request(t, owner, http.MethodGet, "/api/v2/runs/"+run.ID+"/logs/plan", "", http.StatusOK)
		require.Contains(t, rec.Body.String(), "Plan: 1 to add")
		require.NoError(t, f.db.Take(&run, "id = ?", run.ID).Error)
		require.Equal(t, models.RunStatusPlanned, run.Status)
	})
	t.Run("workspace deletion", func(t *testing.T) {
		unused := models.Workspace{ID: "ws-" + uuid.NewString()[:16], ProjectID: ws.ProjectID, Name: "delete-quota"}
		require.NoError(t, f.db.Create(&unused).Error)
		request(t, owner, http.MethodDelete, "/api/v2/workspaces/"+unused.ID, "", http.StatusNoContent)
		var count int64
		require.NoError(t, f.db.Model(&models.Workspace{}).Where("id = ?", unused.ID).Count(&count).Error)
		require.Zero(t, count)
	})
	t.Run("state recovery settlement", func(t *testing.T) {
		workspace := models.Workspace{ID: "ws-" + uuid.NewString()[:16], ProjectID: ws.ProjectID, Name: "recover-quota"}
		require.NoError(t, f.db.Create(&workspace).Error)
		run := models.Run{WorkspaceID: workspace.ID, Status: models.RunStatusErrored}
		require.NoError(t, f.db.Create(&run).Error)
		now := time.Now()
		hold := models.RunnerMutationAttempt{
			WorkspaceID: workspace.ID, RunID: run.ID, Attempt: 1, OrganizationID: f.orgA.ID,
			AgentPoolID: uuid.New(), LauncherID: uuid.New(), PlacementKind: "docker", PlacementIdentity: "quota-fixture",
			InputStateAbsent: true, PlanDigest: make([]byte, sha256.Size), PublicationProfile: profile.Name,
			ReportingCredentialID: uuid.New(), AuthorizedAt: now,
			ExecutionDeadline: now.Add(time.Hour), ReportDeadline: now.Add(time.Hour),
		}
		require.NoError(t, f.db.Create(&hold).Error)
		decision := models.RunnerMutationIsolation{
			HoldID: hold.ID, AuthorityID: "quota-fixture", EvidenceID: "original-placement-isolated",
			EvidenceDigest: make([]byte, sha256.Size), Independent: true, Observation: "original-host-fenced",
			ObservedAt: now, RecordedAt: now,
		}
		require.NoError(t, f.db.Create(&decision).Error)
		candidate, err := state.ParseReconciledCandidate([]byte(quotaTestState), true)
		require.NoError(t, err)
		body := fmt.Sprintf(`{"data":{"type":"state-recovery-authorizations","attributes":{"hold_id":%q,"generation":0,"first_state":true,"profile":%q,"candidate_sha256":"%x","candidate_serial":%d}}}`,
			hold.ID, profile.Name, candidate.Digest, candidate.Serial)
		path := "/api/v2/workspaces/" + workspace.ID
		rec := request(t, owner, http.MethodPost, path+"/actions/authorize-state-recovery", body, http.StatusCreated)
		var authz struct {
			Meta struct {
				Token string
			}
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &authz))
		require.NotEmpty(t, authz.Meta.Token)
		request(t, authz.Meta.Token, http.MethodPost, path+"/actions/lock", "{}", http.StatusOK)
		request(t, authz.Meta.Token, http.MethodPost, path+"/state-versions", quotaStateDocument(), http.StatusCreated)
		request(t, authz.Meta.Token, http.MethodPost, path+"/actions/unlock", "{}", http.StatusOK)
		request(t, authz.Meta.Token, http.MethodPost, path+"/actions/settle-state-recovery", "", http.StatusOK)
		var recovery models.StateRecovery
		require.NoError(t, f.db.Take(&recovery, "hold_id = ?", hold.ID).Error)
		require.NotNil(t, recovery.SettledAt)
		require.NotNil(t, recovery.StateVersionID)
	})
}
