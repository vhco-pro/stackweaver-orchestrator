// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // Required by the state upload contract.
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func TestSingleSensitiveOutputRefusesUnreadableValue(t *testing.T) {
	f := setupStateVersionContract(t)
	ring, err := crypto.NewKeyring(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	outputs, resources := repository.NewStateVersionOutputRepository(f.db), repository.NewStateVersionResourceRepository(f.db)
	svc := state.NewService(repository.NewStateVersionRepository(f.db), nil, repository.NewWorkspaceRepository(f.db), f.store, state.NewMaterializer(outputs, resources, ring), ring)
	f.router = stateVersionContractRouterWithService(f.db, f.store, svc)
	v := models.StateVersion{WorkspaceID: f.workspace.ID, RunID: &f.runID, Version: 1}
	if err := f.db.Create(&v).Error; err != nil {
		t.Fatal(err)
	}
	out := models.StateVersionOutput{StateVersionID: v.ID, Name: "secret", Sensitive: true, ValueEncrypted: true, Value: "sw1:12345678:unreadable"}
	if err := f.db.Create(&out).Error; err != nil {
		t.Fatal(err)
	}
	status, body := f.call(t, f.owner.ID, http.MethodGet, "/state-version-outputs/"+out.ID, "")
	if bytes.Contains(body, []byte(out.Value)) {
		t.Fatal("the response carries the ciphertext")
	}
	if status != http.StatusConflict || !bytes.Contains(body, []byte("The state cannot be opened")) {
		t.Fatalf("reading an unreadable sensitive output returned %d %s, want 409 that says the state cannot be opened", status, body)
	}
}

func TestOutputsRead(t *testing.T) {
	for _, mode := range []string{"missing", "capacity", "query", "success", "workspace-first", "restricted", "poll", "wrong key", "concurrent outputs", "concurrent plain"} {
		t.Run(mode, func(t *testing.T) {
			f := setupStateVersionContract(t)
			db := f.db
			versions := repository.NewStateVersionRepository(db)
			workspaces := repository.NewWorkspaceRepository(db)
			outputs := repository.NewStateVersionOutputRepository(db)
			resources := repository.NewStateVersionResourceRepository(db)
			var currentKey *crypto.CryptoService
			if mode == "wrong key" {
				var err error
				currentKey, err = crypto.NewCryptoService([]byte(strings.Repeat("b", 32)))
				if err != nil {
					t.Fatal(err)
				}
			}
			svc := state.NewService(versions, nil, workspaces, f.store, state.NewMaterializer(outputs, resources, currentKey), currentKey)
			users := auth.NewService(repository.NewUserRepository(db))
			projects := repository.NewProjectRepository(db)
			orgs := repository.NewOrganizationRepository(db)
			permissions := rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(db), projects)
			runs := &RunHandlerV2{runRepo: repository.NewRunRepository(db), workspaceRepo: workspaces, authService: users, rbacService: permissions, stateVersionRepo: versions, stateOutputRepo: outputs}
			runs.SetStateService(svc)
			ws := &WorkspaceHandlerV2{db: db, workspaceRepo: workspaces, projectRepo: projects, orgRepo: orgs, authService: users, rbacService: permissions, runRepo: runs.runRepo, stateRecoveryService: svc}

			f.router = stateVersionContractRouterWithService(db, f.store, svc)
			f.router.GET("/runs/:id/outputs", runs.GetOutputs)
			f.router.GET("/workspaces/:id", ws.GetByID)
			f.router.GET("/organizations/:name/workspaces/:workspace_name", ws.GetByOrganizationAndName)
			v := &models.StateVersion{WorkspaceID: f.workspace.ID, RunID: &f.runID, Version: 1, ResourcesProcessed: new(bool)}
			if err := db.Create(v).Error; err != nil {
				t.Fatal(err)
			}
			if mode != "missing" && mode != "poll" {
				raw := []byte(`{"outputs":{"secret":{"type":"string","value":"hidden-value","sensitive":true}},"resources":[{"mode":"managed","type":"terraform_data","name":"one"}]}`)
				if mode == "wrong key" {
					oldKey, err := crypto.NewCryptoService([]byte(strings.Repeat("a", 32)))
					if err != nil {
						t.Fatal(err)
					}
					models.SetPlanOutputSealer(oldKey)
					t.Cleanup(func() { models.SetPlanOutputSealer(nil) })
					if err := db.Model(&models.Run{}).Where("id = ?", f.runID).
						Update("plan_output", models.PlanOutput{"format_version": "1.0"}).Error; err != nil {
						t.Fatal(err)
					}
					models.SetPlanOutputSealer(currentKey)
					raw, err = oldKey.EncryptAtRest(raw)
					if err != nil {
						t.Fatal(err)
					}
				}
				if err := f.store.Put(t.Context(), v.ObjectKey(), raw); err != nil {
					t.Fatal(err)
				}
			}
			want := http.StatusServiceUnavailable
			switch mode {
			case "wrong key", "missing":
				want = http.StatusConflict
			case "query":
				want = http.StatusInternalServerError
				if err := svc.EnsureProcessed(t.Context(), v.ID); err != nil {
					t.Fatal(err)
				}
				outputQueryError := func(tx *gorm.DB) {
					if tx.Statement.Table == "state_version_outputs" {
						tx.AddError(errors.New("query error"))
					}
				}
				if err := db.Callback().Query().Before("gorm:query").Register("error", outputQueryError); err != nil {
					t.Fatal(err)
				}
				if err := db.Callback().Row().Before("gorm:row").Register("error", outputQueryError); err != nil {
					t.Fatal(err)
				}
			case "capacity":
				profile := runnercontract.PublicationProfile{Name: runnercontract.PublicationLarge, Qualification: "test"}
				capacity, err := state.NewPublicationCapacity(state.PublicationBudget{MemoryBytes: 1 << 40, ScratchBytes: 1 << 40, Operations: 1}, []runnercontract.PublicationProfile{profile}, func(runnercontract.PublicationProfile) bool { return true })
				if err != nil {
					t.Fatal(err)
				}
				if err := db.Model(f.workspace).Update("state_publication_profile", profile.Name).Error; err != nil {
					t.Fatal(err)
				}
				svc.SetPublicationCapacity(capacity)
				release, err := capacity.Acquire(profile, state.PublicationRead, 1, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer release()
			case "success", "workspace-first", "restricted":
				want = http.StatusOK
			}
			base := "/workspaces/" + f.workspace.ID
			if mode == "concurrent outputs" || mode == "concurrent plain" {
				checkConcurrentWorkspaceRead(t, f, svc, v.ID, base, mode == "concurrent outputs")
				return
			}
			version := "/state-versions/" + v.ID
			paths := []string{version, version + "/outputs", base + "/current-state-version-outputs", "/runs/" + f.runID + "/outputs", base + "?include=outputs"}
			attempted := false
			if err := db.Callback().Query().Before("gorm:query").Register("observe-processing", func(tx *gorm.DB) {
				if tx.Statement.Table == "state_versions" && tx.Statement.Clauses["FOR"].Expression == (clause.Locking{Strength: "UPDATE"}) {
					attempted = true
				}
			}); err != nil {
				t.Fatal(err)
			}
			for _, path := range append(paths, base) {
				if code, _ := f.call(t, uuid.New(), http.MethodGet, path, ""); code != http.StatusUnauthorized && code != http.StatusNotFound && code != http.StatusForbidden {
					t.Errorf("%s: unauthorized status %d", path, code)
				}
			}
			if attempted {
				t.Fatal("unauthorized processing attempted")
			}
			before, err := versions.GetByID(v.ID)
			if err != nil || *before.ResourcesProcessed != (mode == "query") {
				t.Fatal("unauthorized processing")
			}
			if mode == "poll" {
				if code, _ := f.call(t, f.owner.ID, http.MethodGet, version, ""); code != http.StatusConflict {
					t.Fatalf("a version without its object returned %d", code)
				}
				if err := f.store.Put(t.Context(), v.ObjectKey(), []byte(`{"outputs":{"region":{"value":"west","type":"string"}},"resources":[]}`)); err != nil {
					t.Fatal(err)
				}
				code, body := f.call(t, f.owner.ID, http.MethodGet, version, "")
				if code != http.StatusOK || !strings.Contains(string(body), `"resources-processed":true`) || !strings.Contains(string(body), `"type":"state-version-outputs"`) {
					t.Fatalf("second poll %d: %s", code, body)
				}
				return
			}
			if mode == "workspace-first" {
				if err := db.Model(f.workspace).Update("resource_count", 9).Error; err != nil {
					t.Fatal(err)
				}
				code, body := f.call(t, f.owner.ID, http.MethodGet, base, "")
				if code != 200 || !strings.Contains(string(body), `"resource-count":1`) {
					t.Fatalf("pending workspace: %d %s", code, body)
				}
				// Only the first read writes the count: a later one leaves the stored value alone.
				if err := db.Model(f.workspace).Update("resource_count", 9).Error; err != nil {
					t.Fatal(err)
				}
				code, body = f.call(t, f.owner.ID, http.MethodGet, base, "")
				if code != 200 || !strings.Contains(string(body), `"resource-count":9`) {
					t.Fatalf("processed workspace: %d %s", code, body)
				}
				return
			}
			reader := f.owner.ID
			if mode == "restricted" {
				if err := db.Delete(&models.TeamMember{}, "user_id = ?", f.other.ID).Error; err != nil {
					t.Fatal(err)
				}
				var project models.Project
				if err := db.Take(&project, "id = ?", f.workspace.ProjectID).Error; err != nil {
					t.Fatal(err)
				}
				team := &models.Team{ID: uuid.New(), OrganizationID: project.OrganizationID, Name: "output-readers"}
				custom, read := "custom", "read-outputs"
				for _, row := range []any{team, &models.TeamMember{TeamID: team.ID, UserID: f.other.ID}, &models.TeamWorkspaceAccess{TeamID: team.ID, WorkspaceID: f.workspace.ID, Access: &custom, StateVersions: &read}} {
					if err := db.Create(row).Error; err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := db.Delete(row).Error; err != nil {
							t.Error(err)
						}
					})
				}
				reader = f.other.ID
				if code, _ := f.call(t, reader, http.MethodGet, version+"/download", ""); code != http.StatusForbidden || attempted {
					t.Fatalf("full state access: %d processing: %t", code, attempted)
				}
				paths = paths[1:]
			}
			if mode == "success" || mode == "restricted" {
				// The workspace response must include outputs first materialized by that read.
				paths = append([]string{base + "?include=outputs"}, paths[:len(paths)-1]...)
			}
			for _, path := range paths {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
				req.Header.Set("X-Test-User", reader.String())
				rec := httptest.NewRecorder()
				f.router.ServeHTTP(rec, req)
				if rec.Code != want || mode == "capacity" && rec.Header().Get("Retry-After") == "" ||
					mode == "wrong key" && !strings.Contains(rec.Body.String(), "ENCRYPTION_KEY") ||
					mode == "missing" && !strings.Contains(rec.Body.String(), "object storage backup") {
					t.Errorf("%s: %d %s", path, rec.Code, rec.Body.String())
				}
				if want != http.StatusOK {
					continue
				}
				body := rec.Body.String()
				if path == version {
					if !strings.Contains(body, `"resources-processed":true`) || !strings.Contains(body, `"type":"state-version-outputs"`) {
						t.Errorf("%s: %s", path, body)
					}
					continue
				}
				if strings.Contains(body, "hidden-value") || !strings.Contains(body, "secret") {
					t.Errorf("%s: %s", path, rec.Body.String())
				}
				if mode == "restricted" && !strings.Contains(rec.Body.String(), `"value":null`) {
					t.Errorf("%s: %s", path, rec.Body.String())
				}
			}
			if mode == "missing" || mode == "capacity" {
				if err := db.Model(f.workspace).Update("resource_count", 9).Error; err != nil {
					t.Fatal(err)
				}
				workspace, err := workspaces.GetByID(f.workspace.ID)
				if err != nil {
					t.Fatal(err)
				}
				named := "/organizations/" + workspace.Project.Organization.Name + "/workspaces/" + workspace.Name
				for _, path := range []string{base, named} {
					code, body := f.call(t, reader, http.MethodGet, path, "")
					if code != http.StatusOK || !strings.Contains(string(body), `"resource-count":9`) {
						t.Errorf("%s: want 200 with stored resource count, got %d: %s", path, code, body)
					}
				}
				stored, err := versions.GetByID(v.ID)
				if err != nil || *stored.ResourcesProcessed {
					t.Fatalf("processing failure marked version: %v %v", stored, err)
				}
			}
			if mode == "success" {
				if code, body := f.call(t, f.owner.ID, http.MethodGet, base, ""); code != 200 || !strings.Contains(string(body), `"resource-count":1`) {
					t.Errorf("workspace: %d %s", code, body)
				}
			}
		})
	}
}

func checkConcurrentWorkspaceRead(t *testing.T, f *stateVersionFixture, svc *state.Service, versionID, path string, includeOutputs bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	writer := f.db.WithContext(ctx).Begin()
	if writer.Error != nil {
		t.Fatal(writer.Error)
	}
	defer writer.Rollback()
	if err := svc.EnsureProcessedWithDB(ctx, writer, versionID); err != nil {
		t.Fatal(err)
	}

	// The writer holds the workspace lock. Commit after the reader sees the old version
	// and tries to lock the workspace to process it.
	locking := make(chan struct{}, 1)
	if err := f.db.Callback().Query().Before("gorm:query").Register("observe-workspace-lock", func(tx *gorm.DB) {
		if tx.Statement.Table == "workspaces" && tx.Statement.Clauses["FOR"].Expression == (clause.Locking{Strength: "NO KEY UPDATE"}) {
			select {
			case locking <- struct{}{}:
			default:
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	if includeOutputs {
		path += "?include=outputs"
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	req.Header.Set("X-Test-User", f.owner.ID.String())
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.router.ServeHTTP(rec, req)
	}()
	defer func() {
		cancel()
		<-done
	}()
	select {
	case <-locking:
	case <-done:
		t.Fatalf("read returned before locking the workspace: %d %s", rec.Code, rec.Body.String())
	case <-ctx.Done():
		t.Fatal("waiting for the workspace read to reach the lock:", ctx.Err())
	}
	if err := writer.Commit().Error; err != nil {
		t.Fatal(err)
	}
	<-done
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"resource-count":1`) {
		t.Fatalf("want 200 with resource-count 1, got %d %s", rec.Code, rec.Body.String())
	}
	if includeOutputs && !strings.Contains(rec.Body.String(), `"name":"secret"`) {
		t.Fatalf("response is missing the projected output: %s", rec.Body.String())
	}
}

func TestStateWriterUnmarkedCLIAndRemoval(t *testing.T) {
	f := setupStateVersionContract(t)
	base := "/workspaces/" + f.workspace.ID
	f.lockBy(t, &f.owner.ID)
	prevent := true
	if err := f.db.Callback().Query().Before("gorm:query").Register("prevent", func(tx *gorm.DB) {
		if prevent && tx.Statement.Table == "state_versions" && tx.Statement.Clauses["FOR"].Expression == (clause.Locking{Strength: "UPDATE"}) {
			tx.AddError(errors.New("processing blocked"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		path, body string
		count      int
	}{
		{"/state-versions", stateDocument(t, 1, "", ""), 2},
		{"/state-versions/remove-resource", `{"data":{"type":"state-versions","attributes":{"address":"null_resource.a"}}}`, 1},
	} {
		prevent = true
		if step.count == 1 {
			f.lockBy(t, nil)
		}
		code, raw := f.call(t, f.owner.ID, http.MethodPost, base+step.path, step.body)
		if code != http.StatusCreated {
			t.Fatalf("%d: %s", code, raw)
		}
		v, err := repository.NewStateVersionRepository(f.db).GetLatest(f.workspace.ID)
		if err != nil || v.ResourcesProcessed == nil || *v.ResourcesProcessed {
			t.Fatalf("version %v: %v", v, err)
		}
		stored, err := f.store.Get(t.Context(), v.ObjectKey())
		if err != nil {
			t.Fatal(err)
		}
		if v.Size != int64(len(stored)) {
			t.Errorf("%s: recorded size %d, want %d", step.path, v.Size, len(stored))
		}
		prevent = false
		code, raw = f.call(t, f.owner.ID, http.MethodGet, base+"/current-state-version-outputs", "")
		if code != 200 || !strings.Contains(string(raw), "eu-west-1") {
			t.Fatalf("%d: %s", code, raw)
		}
		v, err = repository.NewStateVersionRepository(f.db).GetByID(v.ID)
		if err != nil || v.ResourcesProcessed == nil || !*v.ResourcesProcessed {
			t.Fatalf("version %v: %v", v, err)
		}
		ws, err := repository.NewWorkspaceRepository(f.db).GetByID(f.workspace.ID)
		if err != nil || ws.ResourceCount != step.count {
			t.Fatalf("workspace %v: %v", ws, err)
		}
	}
}

func TestStateVersionOutputsQueryFailure(t *testing.T) {
	f := setupStateVersionContract(t)
	f.lockBy(t, &f.owner.ID)
	if err := f.db.Callback().Query().Before("gorm:query").Register("outputs-query-error", func(tx *gorm.DB) {
		if tx.Statement.Table == "state_version_outputs" {
			tx.AddError(errors.New("query error"))
		}
	}); err != nil {
		t.Fatal(err)
	}

	path := "/workspaces/" + f.workspace.ID + "/state-versions"
	code, body := f.call(t, f.owner.ID, http.MethodPost, path, stateDocument(t, 1, "", ""))
	if code != http.StatusCreated {
		t.Fatalf("creating state version: got %d: %s", code, body)
	}
	created := decodeStateVersion(t, body)
	if _, ok := created.Relationships["outputs"]; ok {
		t.Errorf("created version claims output linkage: %s", body)
	}
	if _, err := repository.NewStateVersionRepository(f.db).GetByID(created.ID); err != nil {
		t.Fatal(err)
	}
	if code, body := f.call(t, f.owner.ID, http.MethodGet, path, ""); code != http.StatusInternalServerError {
		t.Errorf("listing state versions: want 500, got %d: %s", code, body)
	}
}

func TestStateWriterUnmarkedRecovery(t *testing.T) {
	for _, path := range []string{"upload", "resume", "retry with wrong key"} {
		t.Run(path, func(t *testing.T) {
			f := setupStateVersionContract(t)
			db := f.db
			f.seedRecoveryHold(t)
			var hold models.RunnerMutationAttempt
			if err := db.Take(&hold, "workspace_id = ?", f.workspace.ID).Error; err != nil {
				t.Fatal(err)
			}
			isolation := &models.RunnerMutationIsolation{HoldID: hold.ID, AuthorityID: "fixture-node", EvidenceID: uuid.NewString(), EvidenceDigest: make([]byte, 32), Independent: true, Observation: "original-host-fenced", ObservedAt: time.Now(), RecordedAt: time.Now()}
			if err := db.Create(isolation).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				for _, row := range []any{&models.StatePublication{}, &models.StateRecovery{}} {
					if err := db.Delete(row, "workspace_id = ?", f.workspace.ID).Error; err != nil {
						t.Error(err)
					}
				}
				if err := db.Delete(&models.APIKey{}, "user_id = ? AND kind = ?", f.owner.ID, models.APIKeyKindStateRecovery).Error; err != nil {
					t.Error(err)
				}
				if err := db.Delete(isolation).Error; err != nil {
					t.Error(err)
				}
			})
			cipher, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
			if err != nil {
				t.Fatal(err)
			}
			versions := repository.NewStateVersionRepository(db)
			workspaces := repository.NewWorkspaceRepository(db)
			svc := state.NewService(versions, repository.NewStateLockRepository(db), workspaces, f.store, state.NewMaterializer(repository.NewStateVersionOutputRepository(db), repository.NewStateVersionResourceRepository(db), cipher), cipher)
			profile := runnercontract.PublicationProfile{Name: runnercontract.PublicationStandard, Qualification: "test"}
			capacity, err := state.NewPublicationCapacity(state.PublicationBudget{MemoryBytes: 32 << 30, ScratchBytes: 2 << 30, Operations: 1}, []runnercontract.PublicationProfile{profile}, func(runnercontract.PublicationProfile) bool { return true })
			if err != nil {
				t.Fatal(err)
			}
			svc.SetPublicationCapacity(capacity)
			projects := repository.NewProjectRepository(db)
			ws := &WorkspaceHandlerV2{db: db, workspaceRepo: workspaces, authService: auth.NewService(repository.NewUserRepository(db)), rbacService: rbac.NewServiceWithTeams(repository.NewOrganizationRepository(db), repository.NewTeamRepository(db), projects), stateRecoveryService: svc}
			f.router = stateVersionContractRouterWithService(db, f.store, svc)
			base := "/workspaces/" + f.workspace.ID
			f.router.POST("/workspaces/:id/actions/authorize-state-recovery", ws.AuthorizeStateRecovery)
			var key models.APIKey
			raw := []byte(`{"version":4,"serial":1,"lineage":"11111111-1111-4111-8111-111111111111","outputs":{"region":{"value":"eu-west-1","type":"string"}},"resources":[{"mode":"managed","type":"terraform_data","name":"one"},{"mode":"managed","type":"terraform_data","name":"two"}]}`)
			// The state upload contract requires the MD5 of the exact bytes.
			digestMD5 := md5.Sum(raw) //nolint:gosec // Protocol checksum.
			doc := fmt.Sprintf(`{"data":{"type":"state-versions","attributes":{"serial":1,"md5":"%x","state":%q}}}`, digestMD5, base64.StdEncoding.EncodeToString(raw))
			candidate, err := state.ParseReconciledCandidate(raw, true)
			if err != nil {
				t.Fatal(err)
			}
			authorize := func(resume string) {
				t.Helper()
				body := fmt.Sprintf(`{"data":{"type":"state-recovery-authorizations","attributes":{"hold_id":%q,"generation":0,"first_state":true,"profile":"standard","candidate_sha256":"%x","candidate_serial":1%s}}}`, hold.ID, candidate.Digest, resume)
				code, data := f.call(t, f.owner.ID, http.MethodPost, base+"/actions/authorize-state-recovery", body)
				if code != http.StatusCreated {
					t.Fatalf("authorization %d: %s", code, data)
				}
			}
			authorize("")
			var op models.StateRecovery
			if err := db.Take(&op, "hold_id = ?", hold.ID).Error; err != nil {
				t.Fatal(err)
			}
			if err := db.Take(&key, "id = ?", op.CredentialID).Error; err != nil {
				t.Fatal(err)
			}
			if err := versions.WithStateRecovery(t.Context(), f.workspace.ID, op.ID, &key, func(tx *gorm.DB, op *models.StateRecovery, _ *models.RunnerMutationAttempt) error {
				return repository.BindStateRecoveryLock(tx, op)
			}); err != nil {
				t.Fatal(err)
			}
			blocked := false
			if err := db.Callback().Query().Before("gorm:query").Register("block-processing", func(tx *gorm.DB) {
				if tx.Statement.Table == "state_versions" && tx.Statement.Clauses["FOR"].Expression == (clause.Locking{Strength: "UPDATE"}) {
					blocked = true
					tx.AddError(errors.New("processing blocked"))
				}
			}); err != nil {
				t.Fatal(err)
			}
			if path != "upload" {
				digest := sha256.Sum256(raw)
				var publication models.StatePublication
				if err := versions.WithStateRecovery(t.Context(), f.workspace.ID, op.ID, &key, func(tx *gorm.DB, op *models.StateRecovery, _ *models.RunnerMutationAttempt) error {
					var err error
					publication, _, err = repository.ReserveRecoveryPublication(tx, op, digest[:], int64(len(raw)))
					return err
				}); err != nil {
					t.Fatal(err)
				}
				writer := svc
				if path == "retry with wrong key" {
					oldKey, err := crypto.NewCryptoService([]byte(strings.Repeat("a", 32)))
					if err != nil {
						t.Fatal(err)
					}
					writer = state.NewService(versions, nil, workspaces, f.store, nil, oldKey)
				}
				if err := writer.VerifyStatePublication(t.Context(), &publication, raw, true); err != nil {
					t.Fatal(err)
				}
			}
			if path == "resume" {
				authorize(fmt.Sprintf(`,"recovery_id":%q`, op.ID))
			} else {
				router := gin.New()
				router.Use(func(c *gin.Context) {
					c.Set("user_id", f.owner.ID)
					c.Set("api_key", &key)
					c.Next()
				})
				handler := NewStateVersionHandlerV2(versions, workspaces, projects, ws.authService, ws.rbacService, svc, f.store, repository.NewStateVersionOutputRepository(db), repository.NewStateVersionResourceRepository(db))
				router.POST("/workspaces/:id/state-versions", handler.Create)
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, base+"/state-versions", strings.NewReader(doc))
				req.Header.Set("Content-Type", "application/vnd.api+json")
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				if path == "retry with wrong key" {
					if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "ENCRYPTION_KEY") ||
						strings.Contains(rec.Body.String(), "eu-west-1") {
						t.Fatalf("recovery retry %d: %s", rec.Code, rec.Body.String())
					}
					if _, err := versions.GetLatest(f.workspace.ID); !errors.Is(err, gorm.ErrRecordNotFound) {
						t.Fatalf("recovery retry made state visible: %v", err)
					}
					return
				}
				if rec.Code != http.StatusCreated {
					t.Fatalf("upload %d: %s", rec.Code, rec.Body.String())
				}
			}
			if !blocked {
				t.Fatal("writer skipped processing")
			}
			if err := db.Callback().Query().Remove("block-processing"); err != nil {
				t.Fatal(err)
			}
			v, err := versions.GetLatest(f.workspace.ID)
			if err != nil || v.ResourcesProcessed == nil || *v.ResourcesProcessed {
				t.Fatalf("before read: %v %v", v, err)
			}
			code, body := f.call(t, f.owner.ID, http.MethodGet, base+"/current-state-version-outputs", "")
			if code != http.StatusOK || !strings.Contains(string(body), "eu-west-1") {
				t.Fatalf("outputs %d: %s", code, body)
			}
			v, err = versions.GetByID(v.ID)
			if err != nil || v.ResourcesProcessed == nil || !*v.ResourcesProcessed {
				t.Fatalf("after read: %v %v", v, err)
			}
			current, err := workspaces.GetByID(f.workspace.ID)
			if err != nil || current.ResourceCount != 2 {
				t.Fatalf("workspace %v: %v", current, err)
			}
		})
	}
}
