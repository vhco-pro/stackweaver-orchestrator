// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Who may create a state version while the workspace or its state is locked, with real tokens and
// go-tfe as the client: the calls the CLI's remote and cloud backends make around a local run.

//go:build integration

package routes_test

import (
	"crypto/md5" //nolint:gosec // TFE's integrity check of a pushed state is an MD5
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/hashicorp/go-tfe"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"gorm.io/gorm"
)

type stateUploadFixture struct {
	*scopedTokensFixture
	srv    *httptest.Server
	serial int64
}

func setupStateUpload(t *testing.T) *stateUploadFixture {
	t.Helper()
	f := &stateUploadFixture{scopedTokensFixture: setupScopedTokens(t)}
	uploads := f.uploadRouter()
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/state-versions") {
			uploads.ServeHTTP(w, r)
			return
		}
		f.h.router.ServeHTTP(w, r)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// uploadRouter serves the create behind the real token authentication, with object storage in memory:
// the harness's router has none.
func (f *stateUploadFixture) uploadRouter() http.Handler {
	return stateStorageRouter(f.h.db, f.keys, storagetest.NewMemory())
}

func stateStorageRouter(db *gorm.DB, keys *apikey.Service, store storage.Client) *gin.Engine {
	workspaces, versions, projects := repository.NewWorkspaceRepository(db), repository.NewStateVersionRepository(db), repository.NewProjectRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(keys)
	h := terraform.NewStateVersionHandlerV2(versions, workspaces, projects, authService,
		rbac.NewServiceWithTeams(repository.NewOrganizationRepository(db), repository.NewTeamRepository(db), projects),
		state.NewService(versions, repository.NewStateLockRepository(db), workspaces, store, nil, nil), store,
		repository.NewStateVersionOutputRepository(db), repository.NewStateVersionResourceRepository(db))
	r := gin.New()
	r.Use(authService.AuthenticateMiddleware())
	r.POST("/api/v2/workspaces/:id/state-versions", h.Create)
	r.GET("/api/v2/state-versions/:id/download", h.Download)
	return r
}

func (f *stateUploadFixture) client(t *testing.T, token string) *tfe.Client {
	t.Helper()
	client, err := tfe.NewClient(&tfe.Config{Address: f.srv.URL, Token: token, HTTPClient: f.srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// upload creates the workspace's next state version as the CLI does; runID is TFE_RUN_ID.
func (f *stateUploadFixture) upload(t *testing.T, token, runID string) error {
	t.Helper()
	return f.push(t, token, runID, false)
}

// push is upload, with force as `tofu state push -force` sends it.
func (f *stateUploadFixture) push(t *testing.T, token, runID string, force bool) error {
	t.Helper()
	f.serial++
	raw := fmt.Appendf(nil, `{"version":4,"terraform_version":"1.10.6","serial":%d,"lineage":"upload-lineage","outputs":{},"resources":[]}`, f.serial)
	sum := md5.Sum(raw) //nolint:gosec // see the import
	options := tfe.StateVersionCreateOptions{
		Lineage: tfe.String("upload-lineage"), Serial: tfe.Int64(f.serial),
		MD5: tfe.String(hex.EncodeToString(sum[:])), State: tfe.String(base64.StdEncoding.EncodeToString(raw)),
	}
	if force {
		options.Force = tfe.Bool(true)
	}
	if runID != "" {
		options.Run = &tfe.Run{ID: runID}
	}
	_, err := f.client(t, token).StateVersions.Create(t.Context(), f.wsInP.ID, options)
	return err
}

func (f *stateUploadFixture) versions(t *testing.T) (n int64) {
	t.Helper()
	if err := f.h.db.Model(&models.StateVersion{}).Where("workspace_id = ?", f.wsInP.ID).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

// refusedUpload asserts that an upload answers 409 and stores nothing.
func (f *stateUploadFixture) refusedUpload(t *testing.T, token, runID string) {
	t.Helper()
	before := f.versions(t)
	for _, force := range []bool{false, true} {
		err := f.push(t, token, runID, force)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "conflict") {
			t.Errorf("the upload with force %t answered %v, want a conflict", force, err)
		}
	}
	if after := f.versions(t); after != before {
		t.Errorf("a refused upload stored %d versions", after-before)
	}
}

// stateWriters are the tokens that may write the workspace's state, each minted by the same owner.
func (f *stateUploadFixture) stateWriters(t *testing.T) map[string]string {
	t.Helper()
	_, user, err := f.keys.CreateUserToken(f.owner.ID, "upload-"+uuid.NewString()[:8], nil)
	if err != nil {
		t.Fatalf("mint a user token: %v", err)
	}
	member := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "upload-" + uuid.NewString()[:8]}
	write := "write"
	for _, row := range []any{
		&member,
		&models.TeamMember{ID: uuid.New(), TeamID: member.ID, UserID: f.owner.ID},
		&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: member.ID, WorkspaceID: f.wsInP.ID, Access: &write},
	} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	custom, locking := "custom", true
	stateTeam := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "upload-" + uuid.NewString()[:8]}
	for _, row := range []any{
		&stateTeam,
		&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: stateTeam.ID, WorkspaceID: f.wsInP.ID, Access: &custom, StateVersions: &write, WorkspaceLocking: &locking},
	} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	_, stateToken, err := f.keys.CreateTeamToken(f.owner.ID, stateTeam.ID, f.org.ID, nil)
	if err != nil {
		t.Fatalf("mint a team token: %v", err)
	}
	return map[string]string{
		"a user token":                         user,
		"an organization key":                  f.scopedKey(t, "org:"+f.org.ID.String()+":write"),
		"a team token with workspace write":    f.teamToken(t, "write"),
		"a team token with custom state write": stateToken,
		"a team-scoped key":                    f.scopedKey(t, "team:"+member.ID.String()+":write"),
		"a project-scoped key":                 f.scopedKey(t, "project:"+f.project.ID.String()+":write"),
	}
}

func TestStateUpload_TheCLIsLockUploadAndUnlock(t *testing.T) {
	f := setupStateUpload(t)
	done := models.Run{ID: "run-up" + uuid.NewString()[:8] + "0000", WorkspaceID: f.wsInP.ID, Status: models.RunStatusApplied, Operation: models.RunOperationPlanAndApply}
	if err := f.h.db.Create(&done).Error; err != nil {
		t.Fatal(err)
	}
	for name, token := range f.stateWriters(t) {
		t.Run(name, func(t *testing.T) {
			client := f.client(t, token)
			if _, err := client.Workspaces.Lock(t.Context(), f.wsInP.ID, tfe.WorkspaceLockOptions{Reason: tfe.String("Locked by OpenTofu")}); err != nil {
				t.Fatalf("lock: %v", err)
			}
			for _, runID := range []string{"", done.ID} {
				before := f.versions(t)
				if err := f.upload(t, token, runID); err != nil {
					t.Errorf("upload with the run %q: %v", runID, err)
				}
				if after := f.versions(t); after != before+1 {
					t.Errorf("the upload with the run %q stored %d versions, want 1", runID, after-before)
				}
			}
			if _, err := client.Workspaces.Unlock(t.Context(), f.wsInP.ID); err != nil {
				t.Fatalf("unlock: %v", err)
			}
			f.refusedUpload(t, token, "")
		})
	}
}

// A user's own tokens and an organization key are all judged as that user, so they share the lock. A
// team or project token is a caller of its own, whoever minted it.
func TestStateUpload_NeedsTheCallersOwnLock(t *testing.T) {
	f := setupStateUpload(t)
	writers := f.stateWriters(t)
	asOwner := map[string]bool{"a user token": true, "an organization key": true}
	for holder, holding := range writers {
		client := f.client(t, holding)
		if _, err := client.Workspaces.Lock(t.Context(), f.wsInP.ID, tfe.WorkspaceLockOptions{}); err != nil {
			t.Fatalf("lock with %s: %v", holder, err)
		}
		for name, token := range writers {
			t.Run("locked with "+holder+", uploaded with "+name, func(t *testing.T) {
				if name == holder || asOwner[name] && asOwner[holder] {
					if err := f.upload(t, token, ""); err != nil {
						t.Errorf("the holder's upload: %v", err)
					}
					return
				}
				f.refusedUpload(t, token, "")
			})
		}
		if _, err := client.Workspaces.Unlock(t.Context(), f.wsInP.ID); err != nil {
			t.Fatalf("unlock with %s: %v", holder, err)
		}
	}
}

// The state of a run that holds the workspace comes from its runner alone, on the runner's own route
// (TestUploadState_TakesAStateFromAnApplyOnly). Nobody can lock the workspace meanwhile, so nobody can
// push, with or without force, also once the state lock of a running apply has expired (#1450).
func TestStateUpload_WhileARunHoldsTheStateLock(t *testing.T) {
	f := setupStateUpload(t)
	writers := f.stateWriters(t)
	run := models.Run{ID: "run-up" + uuid.NewString()[:8] + "0000", WorkspaceID: f.wsInP.ID, Status: models.RunStatusApplying, Operation: models.RunOperationPlanAndApply, HoldsState: true}
	if err := f.h.db.Create(&run).Error; err != nil {
		t.Fatal(err)
	}
	lock := &models.StateLock{WorkspaceID: f.wsInP.ID, LockID: repository.RunStateLockID(run.ID), Operation: "apply", LockedBy: &run.ID, ExpiresAt: time.Now().Add(time.Hour)}
	if err := f.h.db.Create(lock).Error; err != nil {
		t.Fatal(err)
	}
	for _, expires := range []time.Duration{time.Hour, -time.Hour} {
		if err := f.h.db.Model(lock).Update("expires_at", time.Now().Add(expires)).Error; err != nil {
			t.Fatal(err)
		}
		for name, token := range writers {
			t.Run(fmt.Sprintf("%s, state lock expiring in %s", name, expires), func(t *testing.T) {
				f.refusedUpload(t, token, run.ID)
				if _, err := f.client(t, token).Workspaces.Lock(t.Context(), f.wsInP.ID, tfe.WorkspaceLockOptions{}); !errors.Is(err, tfe.ErrWorkspaceLocked) {
					t.Fatalf("locking during the apply: %v, want it refused as already locked", err)
				}
				f.refusedUpload(t, token, "")
			})
		}
	}
	t.Run("the run's job token has no access to this route", func(t *testing.T) {
		_, token, err := f.keys.CreateJobToken(f.org.ID, nil, apikey.JobPrincipal{Kind: models.JobTypeTofuRun, JobID: run.ID, RunnerID: uuid.New(), Attempt: 1}, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		before := f.versions(t)
		rec := f.do(t, token, http.MethodPost, "/api/v2/workspaces/"+f.wsInP.ID+"/state-versions", workspaceStatePush())
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Errorf("the job token's upload = %d, want it refused (%s)", rec.Code, rec.Body.String())
		}
		if f.versions(t) != before {
			t.Error("the job token's upload stored a version")
		}
	})
}
