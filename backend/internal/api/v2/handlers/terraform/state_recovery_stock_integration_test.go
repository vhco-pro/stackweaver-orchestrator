// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"bytes"
	"crypto/md5" //nolint:gosec // TFE requires the MD5 of the uploaded bytes
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
	"gorm.io/gorm"
)

func TestStateRecoveryStockOpenTofuPublishesAndSettlesFirstVersion(t *testing.T) {
	testStateRecovery(t, true, true, false, false, false)
}

func TestStateRecoveryStockOpenTofuSettlesUnchangedVersion(t *testing.T) {
	testStateRecovery(t, false, false, false, false, false)
}

func TestStateRecoveryStockOpenTofuPublishesChangedVersion(t *testing.T) {
	testStateRecovery(t, false, true, false, false, false)
}

func TestStateRecoveryStockOpenTofuRejectsRetiredReservation(t *testing.T) {
	testStateRecovery(t, true, true, true, false, false)
}

func TestStateRecoveryStockOpenTofuSwitchesQualifiedPublicationProfile(t *testing.T) {
	testStateRecovery(t, true, true, false, true, false)
}

func TestStateRecoveryPushChangedContentAtBaseSerial(t *testing.T) {
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
	testStateRecovery(t, false, true, false, false, true)
}

func testStateRecovery(t *testing.T, firstState, changed, interrupted, switchProfile, sameSerial bool) {
	t.Helper()
	tofu, err := exec.LookPath("tofu")
	if err != nil {
		t.Skip("stock OpenTofu binary is required")
	}
	f := setupStateVersionContract(t)
	var org models.Organization
	if err := f.db.Joins("JOIN projects ON projects.organization_id = organizations.id").
		Where("projects.id = ?", f.workspace.ProjectID).Take(&org).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(f.workspace).Updates(map[string]any{"execution_mode": "local", "execution_overwritten": true}).Error; err != nil {
		t.Fatal(err)
	}
	keys := apikey.NewService(repository.NewAPIKeyRepository(f.db), nil, nil, nil)
	authn := auth.NewService(repository.NewUserRepository(f.db))
	authn.SetAPIKeyService(keys)
	operatorKey, operator, err := keys.CreateUserToken(f.owner.ID, "synthetic recovery fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(operatorKey) })
	organizations := repository.NewOrganizationRepository(f.db)
	projects := repository.NewProjectRepository(f.db)
	workspaces := repository.NewWorkspaceRepository(f.db)
	teams := repository.NewTeamRepository(f.db)
	rbacSvc := rbac.NewServiceWithTeams(organizations, teams, projects)
	versions := repository.NewStateVersionRepository(f.db)
	cipher, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	stateSvc := state.NewService(versions, repository.NewStateLockRepository(f.db), workspaces, f.store, state.NewMaterializer(repository.NewStateVersionOutputRepository(f.db), repository.NewStateVersionResourceRepository(f.db), cipher), cipher)
	profiles := []runnercontract.PublicationProfile{
		{Name: runnercontract.PublicationStandard, Qualification: "standard-fixture"},
		{Name: runnercontract.PublicationLarge, Qualification: "large-fixture"},
	}
	var largeReady atomic.Bool
	largeReady.Store(true)
	capacity, err := state.NewPublicationCapacity(state.PublicationBudget{MemoryBytes: 32 << 30, ScratchBytes: 2 << 30, Operations: 1},
		profiles, func(profile runnercontract.PublicationProfile) bool {
			return profile.Name != runnercontract.PublicationLarge || largeReady.Load()
		})
	if err != nil {
		t.Fatal(err)
	}
	stateSvc.SetPublicationCapacity(capacity)
	const baseState = `{"version":4,"terraform_version":"1.0.0","serial":1,"lineage":"cli-existing-version","outputs":{"region":{"value":"eu-west-1","type":"string"}},"resources":[]}`
	var base *models.StateVersion
	generation := 0
	if !firstState {
		serial := 1
		base = &models.StateVersion{WorkspaceID: f.workspace.ID, Version: 1, Serial: &serial, Lineage: "cli-existing-version"}
		if err := f.db.Create(base).Error; err != nil {
			t.Fatal(err)
		}
		if err := stateSvc.PutStateObject(t.Context(), base.WorkspaceID, base.Version, []byte(baseState)); err != nil {
			t.Fatal(err)
		}
		generation++
	}
	ws := &WorkspaceHandlerV2{
		db: f.db, workspaceRepo: workspaces, projectRepo: projects, orgRepo: organizations, teamRepo: teams,
		authService: authn, rbacService: rbacSvc, stateRecoveryService: stateSvc,
		runRepo: repository.NewRunRepository(f.db),
	}
	sv := NewStateVersionHandlerV2(versions, workspaces, projects, authn, rbacSvc, stateSvc, f.store,
		repository.NewStateVersionOutputRepository(f.db), repository.NewStateVersionResourceRepository(f.db))
	router := gin.New()
	router.GET("/.well-known/terraform.json", func(c *gin.Context) {
		type discovery struct {
			TFE   string `json:"tfe.v2"`
			TFE21 string `json:"tfe.v2.1"`
			TFE22 string `json:"tfe.v2.2"`
		}
		c.JSON(http.StatusOK, discovery{TFE: "/api/v2/", TFE21: "/api/v2/", TFE22: "/api/v2/"})
	})
	api := router.Group("/api/v2", authn.AuthenticateMiddleware(), middleware.OrgResolutionWall(middleware.NewDBOrgResolver(f.db)))
	api.GET("/organizations/:name", func(c *gin.Context) {
		c.Data(http.StatusOK, "application/vnd.api+json", []byte(`{"data":{"type":"organizations","id":"`+org.Name+`"}}`))
	})
	api.GET("/organizations/:name/entitlement-set", func(c *gin.Context) {
		c.Data(http.StatusOK, "application/vnd.api+json", []byte(`{"data":{"type":"entitlement-sets","id":"fixture","attributes":{"operations":false}}}`))
	})
	api.GET("/organizations/:name/workspaces/:workspace_name", ws.GetByOrganizationAndName)
	api.GET("/workspaces/:id", ws.GetByID)
	api.POST("/workspaces/:id/actions/lock", ws.Lock)
	api.POST("/workspaces/:id/actions/unlock", ws.Unlock)
	api.POST("/workspaces/:id/actions/authorize-state-recovery", ws.AuthorizeStateRecovery)
	api.POST("/workspaces/:id/actions/settle-state-recovery", ws.SettleStateRecovery)
	api.GET("/workspaces/:id/current-state-version", sv.CurrentStateVersion)
	api.POST("/workspaces/:id/state-versions", sv.Create)
	api.GET("/state-versions/:id/download", sv.Download)
	server := httptest.NewTLSServer(router)
	defer server.Close()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	host := strings.TrimPrefix(server.URL, "https://")
	ca := write("fixture-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	credentials := func(token string) string {
		return write("fixture.tfrc", []byte(fmt.Sprintf("credentials %q { token = %q }\n", host, token)))
	}
	cliConfig := credentials(operator)
	write("main.tf", []byte(fmt.Sprintf(`
terraform {
  backend "remote" {
    hostname = %q
    organization = %q
    workspaces { name = %q }
  }
}
`, host, org.Name, f.workspace.Name)))
	cli := func(args ...string) error {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), tofu, args...) //nolint:gosec // the executable and arguments are fixed by the integration fixture
		cmd.Dir = dir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "SSL_CERT_FILE=" + ca,
			"TF_CLI_CONFIG_FILE=" + cliConfig, "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1",
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%v: %w\n%s", args, err, out)
		}
		return nil
	}
	f.seedRecoveryHold(t)
	var hold models.RunnerMutationAttempt
	if err := f.db.Take(&hold, "workspace_id = ?", f.workspace.ID).Error; err != nil {
		t.Fatal(err)
	}
	decision := models.RunnerMutationIsolation{
		HoldID: hold.ID, AuthorityID: "fixture-node", EvidenceID: "fixture-isolated",
		EvidenceDigest: make([]byte, 32), Independent: true, Observation: "original-host-fenced", ObservedAt: time.Now(), RecordedAt: time.Now(),
	}
	if err := f.db.Create(&decision).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("user_id = ? AND kind = ?", f.owner.ID, models.APIKeyKindStateRecovery).Delete(&models.APIKey{})
		f.db.Delete(&models.StatePublication{}, "workspace_id = ?", f.workspace.ID)
		f.db.Delete(&models.StateRecovery{}, "workspace_id = ?", f.workspace.ID)
		f.db.Delete(&decision)
	})
	candidate := baseState
	if changed && !firstState {
		candidate = strings.ReplaceAll(candidate, "eu-west-1", "eu-west-2")
		if !sameSerial {
			candidate = strings.Replace(candidate, `"serial":1`, `"serial":2`, 1)
		}
	}
	if switchProfile {
		candidate = strings.ReplaceAll(candidate, "eu-west-1", strings.Repeat("x", int(profiles[0].DecodedLimit())+1))
	}
	fingerprint, err := state.ParseReconciledCandidate([]byte(candidate), firstState)
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v2/workspaces/" + f.workspace.ID
	call := func(token, method, uri, body string, want int) []byte {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, uri, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/vnd.api+json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s: status %d, want %d (%s)", method, uri, rec.Code, want, rec.Body.String())
		}
		return rec.Body.Bytes()
	}
	authorize := func(resume string, generation int, profile string) stateRecoveryAuthorization {
		t.Helper()
		body := fmt.Sprintf(`{"hold_id":%q,"generation":%d,"first_state":%t,"profile":%q,"candidate_sha256":%q,"candidate_serial":%d%s}`,
			hold.ID, generation, firstState, profile, hex.EncodeToString(fingerprint.Digest[:]), fingerprint.Serial, resume)
		body = `{"data":{"type":"state-recovery-authorizations","attributes":` + body + `}}`
		var reply struct {
			Meta stateRecoveryAuthorization `json:"meta"`
		}
		if err := json.Unmarshal(call(operator, http.MethodPost, path+"/actions/authorize-state-recovery", body, http.StatusCreated), &reply); err != nil || reply.Meta.Token == "" {
			t.Fatalf("recovery authorization returned no token: %v", err)
		}
		return reply.Meta
	}
	profileName := runnercontract.PublicationStandard
	authz := authorize("", generation, profileName)
	discovery := path + "/current-state-version"
	call(operator, http.MethodGet, discovery, "", http.StatusConflict)
	call(authz.Token, http.MethodGet, discovery, "", http.StatusConflict)
	if sameSerial {
		plans := seedWaitingSavedPlans(t, f.db, f.workspace.ID)
		call(authz.Token, http.MethodPost, path+"/actions/lock", "{}", http.StatusOK)
		sum := md5.Sum([]byte(candidate)) //nolint:gosec // see the import
		body := fmt.Sprintf(`{"data":{"type":"state-versions","attributes":{"serial":1,"md5":"%x","state":%q}}}`,
			sum, base64.StdEncoding.EncodeToString([]byte(candidate)))
		call(authz.Token, http.MethodPost, path+"/state-versions", body, http.StatusCreated)
		latest, err := versions.GetLatest(f.workspace.ID)
		if err != nil || latest.Version != 2 || latest.Serial == nil || *latest.Serial != 1 {
			t.Fatalf("reading recovered version: %+v, %v", latest, err)
		}
		raw, err := stateSvc.ReadVersionObject(t.Context(), latest.ID)
		if err != nil || string(raw) != candidate {
			t.Fatalf("reading authorized state: %v", err)
		}
		checkPlansDiscardedAfterStateChange(t, f.db, plans)
		checkSavedPlanDiscardRead(t, f, plans)
		return
	}
	if err := cli("init", "-input=false", "-no-color"); err == nil || !strings.Contains(err.Error(), "pending state recovery") {
		t.Fatalf("fresh ordinary init must encounter the hold: %v", err)
	}
	var retired models.StatePublication
	if interrupted {
		call(authz.Token, http.MethodPost, path+"/actions/lock", "{}", http.StatusOK)
		oldKey, err := keys.VerifyAPIKey(authz.Token)
		if err != nil {
			t.Fatal(err)
		}
		oldRaw := []byte(strings.ReplaceAll(candidate, "cli-existing-version", "11223344-2222-4333-8444-556677889900"))
		digest := sha256.Sum256(oldRaw)
		err = versions.WithStateRecovery(t.Context(), f.workspace.ID, authz.RecoveryID, oldKey, func(tx *gorm.DB, op *models.StateRecovery, _ *models.RunnerMutationAttempt) error {
			var writer bool
			var err error
			retired, writer, err = repository.ReserveRecoveryPublication(tx, op, digest[:], int64(len(oldRaw)))
			if err == nil && !writer {
				t.Fatal("fixture did not acquire the original publication")
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		replacement := authorize(fmt.Sprintf(`,"recovery_id":%q`, authz.RecoveryID), generation, profileName)
		if err := stateSvc.VerifyStatePublication(t.Context(), &retired, oldRaw, true); err != nil {
			t.Fatalf("complete the original storage write after retiring its credential: %v", err)
		}
		call(authz.Token, http.MethodPost, path+"/state-versions", stateDocument(t, 1, "", ""), http.StatusUnauthorized)
		authz = replacement
	}
	credentials(authz.Token)
	// Init refreshes the backend before state push takes its lock. Bind this
	// operation's lock explicitly and let state push repeat it idempotently.
	call(authz.Token, http.MethodPost, path+"/actions/lock", "{}", http.StatusOK)
	if err := cli("init", "-input=false", "-no-color"); err != nil {
		t.Fatal(err)
	}
	candidateFile := write("recovered.tfstate", []byte(candidate))
	if switchProfile {
		if err := cli("state", "push", candidateFile); err == nil {
			t.Fatal("Standard unexpectedly accepted a snapshot above its decoded limit")
		}
		call(operator, http.MethodGet, discovery, "", http.StatusConflict)
		profileName = runnercontract.PublicationLarge
		larger := authorize(fmt.Sprintf(`,"recovery_id":%q`, authz.RecoveryID), generation, profileName)
		call(authz.Token, http.MethodPost, path+"/state-versions", "{}", http.StatusUnauthorized)
		authz = larger
		credentials(authz.Token)
		largeReady.Store(false)
		call(authz.Token, http.MethodPost, path+"/state-versions", "{", http.StatusServiceUnavailable)
		largeReady.Store(true)
		lease, err := capacity.Acquire(profiles[1], state.PublicationRead, 1, 0)
		if err != nil {
			t.Fatal(err)
		}
		call(authz.Token, http.MethodPost, path+"/state-versions", "{", http.StatusServiceUnavailable)
		lease()
	}
	if err := cli("state", "push", candidateFile); err != nil {
		t.Fatal(err)
	}
	call(operator, http.MethodGet, discovery, "", http.StatusConflict)
	var op models.StateRecovery
	if err := f.db.Take(&op, "id = ?", authz.RecoveryID).Error; err != nil || op.UnlockRequestedAt == nil {
		t.Fatalf("CLI unlock was not recorded: %v", err)
	}
	originalKey := op.CredentialID
	if err := f.db.Model(&models.APIKey{}).Where("id = ?", originalKey).Update("expires_at", time.Now().Add(-time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	settle := path + "/actions/settle-state-recovery"
	call(authz.Token, http.MethodPost, settle, "", http.StatusUnauthorized)
	if changed {
		generation++
	}
	rebound := authorize(fmt.Sprintf(`,"recovery_id":%q`, authz.RecoveryID), generation, profileName)
	if err := f.db.Take(&op, "id = ?", rebound.RecoveryID).Error; err != nil || op.CredentialID == originalKey {
		t.Fatalf("recovery credential was not rotated: %v", err)
	}
	if firstState && !interrupted && !switchProfile {
		version, err := versions.GetLatest(f.workspace.ID)
		if err != nil {
			t.Fatal(err)
		}
		key := version.ObjectKey()
		stored, err := f.store.Get(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.store.Delete(t.Context(), key); err != nil {
			t.Fatal(err)
		}
		var logs bytes.Buffer
		logger.InitWithOptions(logger.Options{Output: &logs})
		defer logger.Init("")
		body := call(rebound.Token, http.MethodPost, settle, "", http.StatusConflict)
		_, detail := runnercontract.DecodeError(body)
		if detail != "The state object is missing. Ask your administrator to restore it from the object storage backup." {
			t.Fatalf("settling with missing state returned %q", detail)
		}
		if owner := "Missing state object for workspace " + f.workspace.ID; strings.Count(logs.String(), key) != 1 || !strings.Contains(logs.String(), owner) {
			t.Errorf("settlement log: want one entry for %s with key %q, got %s", owner, key, logs.String())
		}
		call(operator, http.MethodGet, discovery, "", http.StatusConflict)
		var pending models.RunnerMutationAttempt
		if err := f.db.Take(&pending, "id = ?", hold.ID).Error; err != nil || pending.SettledAt != nil {
			t.Fatalf("recovery hold must remain unsettled: settled at %v, error %v", pending.SettledAt, err)
		}
		if err := f.store.Put(t.Context(), key, stored); err != nil {
			t.Fatal(err)
		}
	}
	first := call(rebound.Token, http.MethodPost, settle, "", http.StatusOK)
	second := call(rebound.Token, http.MethodPost, settle, "", http.StatusOK)
	if string(first) != string(second) || !strings.Contains(string(first), "sha256") {
		t.Fatalf("settlement did not replay the exact receipt: %s vs %s", first, second)
	}
	call(operator, http.MethodGet, discovery, "", http.StatusOK)
	var count int64
	if err := f.db.Model(&models.StateVersion{}).Where("workspace_id = ?", f.workspace.ID).Count(&count).Error; err != nil || count != int64(generation) {
		t.Fatalf("recovery left %d versions, want %d: %v", count, generation, err)
	}
	var doc struct {
		Meta stateRecoverySettlement `json:"meta"`
	}
	if err := json.Unmarshal(first, &doc); err != nil {
		t.Fatal(err)
	}
	receipt := doc.Meta
	if !changed && receipt.StateVersionID != base.ID {
		t.Fatal("unchanged recovery did not retain the original state version")
	}
	if interrupted {
		var old models.StatePublication
		if err := f.db.Take(&old, "id = ?", retired.ID).Error; err != nil || old.FinalizedAt != nil {
			t.Fatalf("delayed retired reservation became visible: %v, %v", old.FinalizedAt, err)
		}
	}
	raw, err := stateSvc.ReadVersionObject(t.Context(), receipt.StateVersionID)
	if err != nil || int64(len(raw)) != receipt.SizeBytes {
		t.Fatalf("verify the receipt against saved bytes: %v", err)
	}
	saved, err := state.ParseReconciledCandidate(raw, firstState)
	if err != nil || saved.Digest != fingerprint.Digest {
		t.Fatalf("saved state changed the authorized semantic state: %v", err)
	}
}
