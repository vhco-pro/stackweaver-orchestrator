// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

func TestStateWriterUnmarked(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := storagetest.NewMemory()
	router, keys := f.blobRouter(t, store)
	run := f.seedApplyingRun(t)
	if code, _ := f.mintJobToken(t, router, keys, "a1", run.ID, "job"); code != http.StatusOK {
		t.Fatal(code)
	}
	raw := []byte(`{"version":4,"serial":1,"lineage":"test","outputs":{"region":{"value":"west","type":"string"}},"resources":[{"mode":"managed","type":"terraform_data","name":"one"}]}`)
	rec := rawPost(t, router, "job", "/api/v2/runner/jobs/"+run.ID+"/state", raw)
	if rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	versions := repository.NewStateVersionRepository(f.db)
	v, err := versions.GetLatest(run.WorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := versions.Delete(v.ID); err != nil {
			t.Error(err)
		}
	})
	if v.ResourcesProcessed == nil || *v.ResourcesProcessed {
		t.Fatal("runner did not leave an unmarked version")
	}
	profile := runnercontract.PublicationProfile{Name: runnercontract.PublicationStandard, Qualification: "test"}
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", v.WorkspaceID).Update("state_publication_profile", profile.Name).Error; err != nil {
		t.Fatal(err)
	}
	capacity, err := state.NewPublicationCapacity(state.PublicationBudget{MemoryBytes: 1 << 30, ScratchBytes: 1 << 30, Operations: 2},
		[]runnercontract.PublicationProfile{profile}, func(runnercontract.PublicationProfile) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	// A concurrent full-size parse leaves enough memory for this state, but not another full-size parse.
	_, release, err := capacity.AcquireStateRead(profile, profile.DecodedLimit(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	f.checkFirstOutputRead(t, store, v, capacity)
	if v.Size != int64(len(raw)) {
		t.Errorf("recorded size %d, want %d", v.Size, len(raw))
	}
}

func (f *agentPrepFixture) checkFirstOutputRead(t *testing.T, store storage.Client, v *models.StateVersion, capacity *state.PublicationCapacity) {
	t.Helper()
	user := &models.User{ID: uuid.New(), ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@test.local"}
	team := &models.Team{ID: uuid.New(), OrganizationID: f.orgA, Name: "owners"}
	for _, row := range []any{user, team, &models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA, UserID: user.ID}, &models.TeamMember{TeamID: team.ID, UserID: user.ID}} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := f.db.Delete(row).Error; err != nil {
				t.Error(err)
			}
		})
	}
	versions := repository.NewStateVersionRepository(f.db)
	projects := repository.NewProjectRepository(f.db)
	permissions := rbac.NewServiceWithTeams(repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), projects)
	outputs := repository.NewStateVersionOutputRepository(f.db)
	workspaces := repository.NewWorkspaceRepository(f.db)
	cs, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	svc := state.NewService(versions, nil, workspaces, store, state.NewMaterializer(outputs, repository.NewStateVersionResourceRepository(f.db), cs), cs)
	svc.SetPublicationCapacity(capacity)
	handler := terraform.NewStateVersionHandlerV2(versions, workspaces, projects, auth.NewService(repository.NewUserRepository(f.db)), permissions, svc, store, outputs, repository.NewStateVersionResourceRepository(f.db))
	router := gin.New()
	router.Use(testUserAuth())
	router.GET("/workspaces/:id/current-state-version-outputs", handler.CurrentStateVersionOutputs)
	rec := authzRequest(t, router, http.MethodGet, "/workspaces/"+v.WorkspaceID+"/current-state-version-outputs", user.ID, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "west") {
		t.Fatalf("first read %d: %s", rec.Code, rec.Body.String())
	}
	stored, err := versions.GetByID(v.ID)
	if err != nil || stored.ResourcesProcessed == nil || !*stored.ResourcesProcessed {
		t.Fatalf("processed version %v: %v", stored, err)
	}
	ws, err := workspaces.GetByID(v.WorkspaceID)
	if err != nil || ws.ResourceCount != 1 {
		t.Fatalf("workspace %v: %v", ws, err)
	}
}
