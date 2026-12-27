// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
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
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/services/state/sourcegate"
)

func TestStockOpenTofuRecoversThroughTheUnchangedSourceGate(t *testing.T) {
	t.Run("retained snapshot", func(t *testing.T) { testStockOpenTofuSourceRecovery(t, false) })
	t.Run("reconciled after capture loss", func(t *testing.T) { testStockOpenTofuSourceRecovery(t, true) })
}

func testStockOpenTofuSourceRecovery(t *testing.T, reconcile bool) {
	t.Helper()
	engine, err := exec.LookPath("tofu")
	if err != nil {
		t.Skip("stock OpenTofu binary is required")
	}
	f := setupStateVersionContract(t)
	var org models.Organization
	if err := f.db.Joins("JOIN projects ON projects.organization_id = organizations.id").Where("projects.id = ?", f.workspace.ProjectID).Take(&org).Error; err != nil {
		t.Fatal(err)
	}
	overwritten := true
	workspace := models.Workspace{ProjectID: f.workspace.ProjectID, Name: f.workspace.Name + "-source", ExecutionMode: "local", ExecutionOverwritten: &overwritten}
	if err := f.db.Create(&workspace).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = f.db.Where("workspace_id = ?", workspace.ID).Delete(&models.StateVersion{}).Error
		_ = f.db.Where("workspace_id = ?", workspace.ID).Delete(&models.StateLock{}).Error
		_ = f.db.Delete(&workspace).Error
	})
	keys := apikey.NewService(repository.NewAPIKeyRepository(f.db), nil, nil, nil)
	userAuth := auth.NewService(repository.NewUserRepository(f.db))
	userAuth.SetAPIKeyService(keys)
	expires := time.Now().Add(10 * time.Minute)
	key, bearer, err := keys.CreateUserToken(f.owner.ID, "synthetic source recovery operator", &expires)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.db.Delete(key).Error })
	organizations := repository.NewOrganizationRepository(f.db)
	projects := repository.NewProjectRepository(f.db)
	workspaces := repository.NewWorkspaceRepository(f.db)
	versions := repository.NewStateVersionRepository(f.db)
	teams := repository.NewTeamRepository(f.db)
	access := rbac.NewServiceWithTeams(organizations, teams, projects)
	stateSvc := state.NewService(versions, repository.NewStateLockRepository(f.db), workspaces, f.store, state.NewMaterializer(repository.NewStateVersionOutputRepository(f.db), repository.NewStateVersionResourceRepository(f.db), nil), nil)
	const original = `{"version":4,"terraform_version":"1.0.0","serial":1,"lineage":"legacy-source-lineage","outputs":{"fixture":{"value":"original","type":"string"}},"resources":[]}`
	serial := 1
	stateVersion := &models.StateVersion{WorkspaceID: workspace.ID, Version: 1, Serial: &serial, Lineage: "legacy-source-lineage"}
	if err := f.db.Create(stateVersion).Error; err != nil {
		t.Fatal(err)
	}
	if err := stateSvc.PutStateObject(t.Context(), workspace.ID, stateVersion.Version, []byte(original)); err != nil {
		t.Fatal(err)
	}
	ws := &WorkspaceHandlerV2{
		db: f.db, workspaceRepo: workspaces, projectRepo: projects, orgRepo: organizations, teamRepo: teams,
		authService: userAuth, rbacService: access,
		runRepo: repository.NewRunRepository(f.db),
	}
	sv := NewStateVersionHandlerV2(versions, workspaces, projects, userAuth, access, stateSvc, f.store,
		repository.NewStateVersionOutputRepository(f.db), repository.NewStateVersionResourceRepository(f.db))
	router := gin.New()
	router.GET("/api/v2/ping", func(c *gin.Context) { c.Status(http.StatusNoContent) })
	api := router.Group("/api/v2", userAuth.AuthenticateMiddleware(), middleware.OrgResolutionWall(middleware.NewDBOrgResolver(f.db)))
	api.GET("/organizations/:name/entitlement-set", func(c *gin.Context) {
		c.Data(http.StatusOK, "application/vnd.api+json", []byte(`{"data":{"type":"entitlement-sets","id":"fixture","attributes":{"operations":false}}}`))
	})
	api.GET("/organizations/:name/workspaces/:workspace_name", ws.GetByOrganizationAndName)
	api.GET("/workspaces/:id", ws.GetByID)
	api.POST("/workspaces/:id/actions/lock", ws.Lock)
	api.POST("/workspaces/:id/actions/unlock", ws.Unlock)
	api.GET("/workspaces/:id/current-state-version", sv.CurrentStateVersion)
	api.POST("/workspaces/:id/state-versions", sv.Create)
	api.GET("/state-versions/:id/download", sv.Download)
	var refusePublication atomic.Bool
	var refused atomic.Int32
	publicationRoute := "/api/v2/workspaces/" + workspace.ID + "/state-versions"
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refusePublication.Load() && r.Method == http.MethodPost && r.URL.Path == publicationRoute {
			refused.Add(1)
			http.Error(w, "synthetic source publication refusal", http.StatusUnprocessableEntity)
			return
		}
		router.ServeHTTP(w, r)
	}))
	t.Cleanup(source.Close)
	front := httptest.NewUnstartedServer(nil)
	public := "https://" + front.Listener.Addr().String()
	sum := sha256.Sum256([]byte(bearer))
	guard, err := sourcegate.New(sourcegate.Config{
		Upstream: source.URL, PublicOrigin: public, Organization: org.Name, Workspace: workspace.Name,
		WorkspaceID: workspace.ID, BearerSHA256: hex.EncodeToString(sum[:]), ExpiresAt: expires,
	}, source.Client().Transport.(*http.Transport))
	if err != nil {
		t.Fatal(err)
	}
	front.Config.Handler = guard
	front.StartTLS()
	t.Cleanup(front.Close)

	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	host := strings.TrimPrefix(front.URL, "https://")
	config := write("credentials.tfrc", []byte(fmt.Sprintf("credentials %q { token = %q }\n", host, bearer)))
	ca := write("fixture-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: front.Certificate().Raw}))
	write("main.tf", []byte(fmt.Sprintf(`terraform {
  backend "remote" {
    hostname = %q
    organization = %q
    workspaces { name = %q }
  }
}
resource "terraform_data" "fixture" {
  input = "reconciled"
  provisioner "local-exec" {
    environment = {
      RESOURCE_ID = self.id
      RESOURCE_VALUE = self.output
    }
    command = "printf '%%s\\n%%s\\n' \"$RESOURCE_ID\" \"$RESOURCE_VALUE\" > observed-resource"
  }
}
output "fixture" {
  value = terraform_data.fixture.output
}
`, host, org.Name, workspace.Name)))
	runTofu := func(args ...string) (string, error) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), engine, args...) //nolint:gosec // the executable and arguments are fixed by the integration fixture
		cmd.Dir = dir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"), "SSL_CERT_FILE=" + ca,
			"TF_CLI_CONFIG_FILE=" + config, "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1",
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	tofu := func(args ...string) string {
		t.Helper()
		out, err := runTofu(args...)
		if err != nil {
			t.Fatalf("OpenTofu %s: %v\n%s", args[0], err, out)
		}
		return out
	}
	tofu("init", "-input=false", "-no-color")
	if got := tofu("state", "pull"); !strings.Contains(got, `"original"`) {
		t.Fatalf("source state was not returned through the gate: %s", got)
	}
	refusePublication.Store(true)
	applyOutput, applyErr := runTofu("apply", "-input=false", "-auto-approve", "-no-color")
	if applyErr == nil || refused.Load() == 0 || !strings.Contains(applyOutput, "Creation complete") {
		t.Fatalf("the real source mutation must complete before its save is refused: %v\n%s", applyErr, applyOutput)
	}
	path := filepath.Join(dir, "errored.tfstate")
	recovered, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(recovered, []byte(`"reconciled"`)) || !bytes.Contains(recovered, []byte(`"terraform_data"`)) {
		t.Fatalf("stock OpenTofu did not retain the changed source snapshot: %v", err)
	}
	observed, err := os.ReadFile(filepath.Join(dir, "observed-resource"))
	if err != nil {
		t.Fatal(err)
	}
	resourceID, observedValue, found := strings.Cut(strings.TrimSuffix(string(observed), "\n"), "\n")
	if !found || uuid.Validate(resourceID) != nil || observedValue != "reconciled" {
		t.Fatal("the source resource did not leave its identity and value in the fixture")
	}
	if reconcile {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		path = write("reconciled.tfstate", reconcileObservedSource(t, original, resourceID, observedValue))
	}
	if got := tofu("state", "pull"); !strings.Contains(got, `"original"`) || strings.Contains(got, `"reconciled"`) {
		t.Fatal("the failed source save changed its committed snapshot")
	}
	// The failed original command has stopped. Its lock remained on the
	// unchanged source, so the scoped operator releases that exact lock.
	locked, err := workspaces.GetByID(workspace.ID)
	if err != nil || !locked.Locked || locked.LockedBy == nil || *locked.LockedBy != f.owner.ID {
		t.Fatalf("the failed source write must leave its original lock: %v", err)
	}
	unlock, err := http.NewRequestWithContext(t.Context(), http.MethodPost, public+"/api/v2/workspaces/"+workspace.ID+"/actions/unlock", nil)
	if err != nil {
		t.Fatal(err)
	}
	unlock.Header.Set("Authorization", "Bearer "+bearer)
	unlocked, err := front.Client().Do(unlock)
	if err != nil {
		t.Fatal(err)
	}
	_ = unlocked.Body.Close()
	if unlocked.StatusCode != http.StatusOK && unlocked.StatusCode != http.StatusNoContent {
		t.Fatalf("the source gate could not release the original lock: %d", unlocked.StatusCode)
	}
	configuration, err := os.ReadFile(filepath.Join(dir, "main.tf"))
	if err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	write("main.tf", configuration)
	refusePublication.Store(false)
	tofu("init", "-input=false", "-no-color")
	tofu("state", "push", path)
	pulled := tofu("state", "pull")
	if !strings.Contains(pulled, `"reconciled"`) || !strings.Contains(pulled, resourceID) || strings.Contains(pulled, `"original"`) {
		t.Fatal("the unchanged source did not return the reconciled state")
	}
	var finalized struct {
		Serial int `json:"serial"`
	}
	if err := json.Unmarshal([]byte(pulled), &finalized); err != nil || finalized.Serial <= serial {
		t.Fatalf("stock OpenTofu did not advance the source serial: %d, %v", finalized.Serial, err)
	}
	latest, err := versions.GetLatest(workspace.ID)
	if err != nil || latest.Version != 2 || latest.Serial == nil || *latest.Serial != finalized.Serial {
		t.Fatalf("the verified source serial was not finalized: %v", err)
	}
	stored, err := stateSvc.ReadVersionObject(t.Context(), latest.ID)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, public+"/api/v2/state-versions/"+latest.ID+"/download", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	res, err := front.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != http.StatusOK || !bytes.Equal(raw, stored) {
		t.Fatalf("the gated download did not return the exact committed source bytes: %d, %v", res.StatusCode, err)
	}
}

// Reconcile only the synthetic resource whose identity and value the operator
// can observe independently of the missing capture.
func reconcileObservedSource(t *testing.T, original, resourceID, observedValue string) []byte {
	t.Helper()
	var state map[string]any
	if err := json.Unmarshal([]byte(original), &state); err != nil {
		t.Fatal(err)
	}
	value := map[string]string{"type": "string", "value": observedValue}
	state["serial"] = 2
	state["outputs"] = map[string]any{"fixture": value}
	state["resources"] = []map[string]any{{
		"mode": "managed", "type": "terraform_data", "name": "fixture", "provider": `provider["terraform.io/builtin/terraform"]`,
		"instances": []map[string]any{{
			"schema_version": 0, "sensitive_attributes": []any{},
			"attributes": map[string]any{"id": resourceID, "input": value, "output": value, "triggers_replace": nil},
		}},
	}}
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
