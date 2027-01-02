// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The state-version contract under the TFE rules (#858, D7, AC5). Creating a state version takes
// the document go-tfe's StateVersions.Create sends (StateVersionCreateOptions: type
// state-versions, md5 and serial required, state base64, a run relationship) and answers the same
// projection Get answers. It succeeds only while the workspace is locked by the caller and no
// run holds its state, which is why the Terraform CLI's remote backend locks before it pushes. The
// state of a run comes from its runner, on the runner's own route. The push conflict cases use
// go-tfe to encode the request and decode the response.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is strictly
// row-scoped (the database may be live). Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run TestStateVersionContract

//go:build integration

package terraform

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // TFE's integrity check of the state is an MD5 of it, not a security boundary
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	tfe "github.com/hashicorp/go-tfe"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"gorm.io/gorm"
)

type stateVersionFixture struct {
	db        *gorm.DB
	router    *gin.Engine
	owner     *models.User
	other     *models.User
	workspace *models.Workspace
	runID     string
	store     *storagetest.Memory
}

func setupStateVersionContract(t *testing.T) *stateVersionFixture {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dbURL, &gorm.Config{})
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("migrate state versions: %v", err)
	}
	sfx := uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: "svc-" + sfx}
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "svc-own-" + sfx, Email: "svc-own-" + sfx + "@test.local"}
	other := &models.User{ID: uuid.New(), ZitadelSubject: "svc-oth-" + sfx, Email: "svc-oth-" + sfx + "@test.local"}
	owners := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners"}
	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "proj-" + sfx}
	workspace := &models.Workspace{ID: "ws-sv" + sfx + "00000", ProjectID: project.ID, Name: "ws-" + sfx}
	run := &models.Run{ID: "run-sv" + sfx + "00000", WorkspaceID: workspace.ID, Status: models.RunStatusApplying, Operation: models.RunOperationPlanAndApply}
	for _, row := range []any{
		org, owner, other, owners, project, workspace, run,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: owner.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: other.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: owner.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: other.ID},
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		db.Exec("DELETE FROM state_version_outputs WHERE state_version_id IN (SELECT id FROM state_versions WHERE workspace_id = ?)", workspace.ID)
		db.Exec("DELETE FROM state_version_resources WHERE state_version_id IN (SELECT id FROM state_versions WHERE workspace_id = ?)", workspace.ID)
		db.Where("workspace_id = ?", workspace.ID).Delete(&models.StateVersion{})
		db.Where("workspace_id = ?", workspace.ID).Delete(&models.StateLock{})
		db.Where("id = ?", run.ID).Delete(&models.Run{})
		db.Where("id = ?", workspace.ID).Delete(&models.Workspace{})
		db.Where("id = ?", project.ID).Delete(&models.Project{})
		db.Where("team_id = ?", owners.ID).Delete(&models.TeamMember{})
		db.Where("id = ?", owners.ID).Delete(&models.Team{})
		db.Where("organization_id = ?", org.ID).Delete(&models.OrganizationMember{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
		db.Where("id IN ?", []uuid.UUID{owner.ID, other.ID}).Delete(&models.User{})
	})

	store := storagetest.NewMemory()
	return &stateVersionFixture{db: db, router: stateVersionContractRouter(db, store), owner: owner, other: other, workspace: workspace, runID: run.ID, store: store}
}

func stateVersionContractRouter(db *gorm.DB, store storage.Client) *gin.Engine {
	workspaceRepo := repository.NewWorkspaceRepository(db)
	versionRepo := repository.NewStateVersionRepository(db)
	stateService := state.NewService(versionRepo, repository.NewStateLockRepository(db), workspaceRepo, store, state.NewMaterializer(repository.NewStateVersionOutputRepository(db), repository.NewStateVersionResourceRepository(db), nil), nil)
	return stateVersionContractRouterWithService(db, store, stateService)
}

func stateVersionContractRouterWithService(db *gorm.DB, store storage.Client, stateService *state.Service) *gin.Engine {
	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	workspaceRepo := repository.NewWorkspaceRepository(db)
	versionRepo := repository.NewStateVersionRepository(db)
	h := NewStateVersionHandlerV2(versionRepo, workspaceRepo, projectRepo,
		auth.NewService(repository.NewUserRepository(db)),
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), projectRepo),
		stateService, store, repository.NewStateVersionOutputRepository(db), repository.NewStateVersionResourceRepository(db))

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		if id, err := uuid.Parse(c.GetHeader("X-Test-User")); err == nil {
			c.Set("user_id", id)
		}
		c.Next()
	})
	r.GET("/workspaces/:id/state-versions", h.ListByWorkspace)
	r.POST("/workspaces/:id/state-versions", h.Create)
	r.POST("/workspaces/:id/state-versions/remove-resource", h.RemoveResource)
	r.DELETE("/state-versions/:id", h.Delete)
	r.GET("/state-versions/:id", h.Get)
	r.GET("/state-version-outputs/:id", h.GetOutput)
	r.GET("/state-versions/:id/download", h.Download)
	r.GET("/state-versions/:id/outputs", h.GetOutputs)
	r.GET("/workspaces/:id/current-state-version", h.CurrentStateVersion)
	r.GET("/workspaces/:id/current-state-version-outputs", h.CurrentStateVersionOutputs)
	r.GET("/workspaces/:id/current-state-version-resources", h.CurrentStateVersionResources)
	return r
}

func (f *stateVersionFixture) registerRunOutputs() {
	projects := repository.NewProjectRepository(f.db)
	runs := &RunHandlerV2{
		runRepo: repository.NewRunRepository(f.db), stateVersionRepo: repository.NewStateVersionRepository(f.db),
		workspaceRepo: repository.NewWorkspaceRepository(f.db), stateOutputRepo: repository.NewStateVersionOutputRepository(f.db),
		authService: auth.NewService(repository.NewUserRepository(f.db)),
		rbacService: rbac.NewServiceWithTeams(repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), projects),
	}
	f.router.GET("/runs/:id/outputs", runs.GetOutputs)
}

func (f *stateVersionFixture) call(t *testing.T, as uuid.UUID, method, path, body string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/vnd.api+json")
	req.Header.Set("X-Test-User", as.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// lockBy sets the workspace's lock as the workspace lock action does, or clears it with nil.
func (f *stateVersionFixture) lockBy(t *testing.T, user *uuid.UUID) {
	t.Helper()
	now := time.Now()
	update := map[string]any{"locked": user != nil, "locked_by": user, "locked_at": &now}
	if user == nil {
		update["locked_at"] = nil
	}
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspace.ID).Updates(update).Error; err != nil {
		t.Fatalf("set the workspace lock: %v", err)
	}
}

// stateDocument is the document go-tfe's jsonapi encoder produces for StateVersionCreateOptions
// with State set, a serial and, when runID is not empty, the run relationship.
func stateDocument(t *testing.T, serial int, md5Override, runID string) string {
	t.Helper()
	raw := `{"version":4,"terraform_version":"1.9.0","serial":` + strconv.Itoa(serial) +
		`,"lineage":"contract-lineage","outputs":{"region":{"value":"eu-west-1","type":"string"}},"resources":[` +
		`{"mode":"managed","type":"null_resource","name":"a","provider":"provider[\"registry.opentofu.org/hashicorp/null\"]","instances":[{"attributes":{"id":"1"}}]},` +
		`{"mode":"managed","type":"null_resource","name":"b","provider":"provider[\"registry.opentofu.org/hashicorp/null\"]","instances":[{"attributes":{"id":"2"}}]}]}`
	sum := md5.Sum([]byte(raw)) //nolint:gosec // see the import
	digest := hex.EncodeToString(sum[:])
	if md5Override != "" {
		digest = md5Override
	}
	doc := map[string]any{"data": map[string]any{
		"type": "state-versions",
		"attributes": map[string]any{
			"lineage": "contract-lineage", "md5": digest, "serial": serial,
			"state": base64.StdEncoding.EncodeToString([]byte(raw)),
		},
	}}
	if runID != "" {
		doc["data"].(map[string]any)["relationships"] = map[string]any{"run": map[string]any{"data": map[string]any{"type": "runs", "id": runID}}}
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type stateVersionResource struct {
	Type          string                     `json:"type"`
	ID            string                     `json:"id"`
	Attributes    map[string]any             `json:"attributes"`
	Relationships map[string]json.RawMessage `json:"relationships"`
}

func decodeStateVersion(t *testing.T, raw []byte) stateVersionResource {
	t.Helper()
	var doc struct {
		Data stateVersionResource `json:"data"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Data.Type != "state-versions" || doc.Data.ID == "" {
		t.Fatalf("not a state-versions resource: %s", raw)
	}
	return doc.Data
}

func TestStateVersionContract_PushConflicts(t *testing.T) {
	const lineage = "contract-lineage"
	push := func(serial int64, lineage, value string, force *bool) tfe.StateVersionCreateOptions {
		raw := fmt.Sprintf(`{"version":4,"serial":%d,"lineage":%q,"outputs":{"region":{"value":%q,"type":"string"}},"resources":[]}`, serial, lineage, value)
		sum := md5.Sum([]byte(raw)) //nolint:gosec // see the import
		return tfe.StateVersionCreateOptions{
			Serial: tfe.Int64(serial), Lineage: tfe.String(lineage), Force: force,
			MD5: tfe.String(hex.EncodeToString(sum[:])), State: tfe.String(base64.StdEncoding.EncodeToString([]byte(raw))),
		}
	}
	withAttribute := func(input tfe.StateVersionCreateOptions, attr *string) tfe.StateVersionCreateOptions {
		input.Lineage = attr
		return input
	}
	withSerial := func(input tfe.StateVersionCreateOptions, serial int64) tfe.StateVersionCreateOptions {
		input.Serial = tfe.Int64(serial)
		return input
	}
	const (
		storedMD5 = iota
		storedObject
		storedDigest
		missingObject
	)
	for _, tc := range []struct {
		name       string
		input      tfe.StateVersionCreateOptions
		wantStatus int
		detail     string
		current    int
	}{
		{"older serial", push(5, lineage, "a", nil), http.StatusConflict, "incoming state serial is older than the current state version", storedMD5},
		{"forced restore", push(5, lineage, "a", tfe.Bool(true)), http.StatusCreated, "", storedMD5},
		{"different lineage", push(8, "other", "a", tfe.Bool(false)), http.StatusConflict, "incoming state lineage differs from the current state version", storedMD5},
		{"foreign lineage without attribute", withAttribute(push(8, "other", "a", nil), nil), http.StatusConflict, "incoming state lineage differs from the current state version", storedMD5},
		{"matching lineage without attribute", withAttribute(push(8, lineage, "a", nil), nil), http.StatusCreated, "", storedMD5},
		{"contradictory lineage", withAttribute(push(8, "other", "a", nil), tfe.String(lineage)), http.StatusConflict, "lineage does not match the state", storedMD5},
		{"forced contradictory lineage", withAttribute(push(8, "other", "a", tfe.Bool(true)), tfe.String(lineage)), http.StatusConflict, "lineage does not match the state", storedMD5},
		{"contradictory serial", withSerial(push(7, lineage, "b", nil), 8), http.StatusConflict, "serial does not match the state", storedMD5},
		{"forced contradictory serial", withSerial(push(3, lineage, "b", tfe.Bool(true)), 8), http.StatusConflict, "serial does not match the state", storedMD5},
		{"contradictory serial above exact float range", withSerial(push(1<<53, lineage, "b", nil), 1<<53+1), http.StatusConflict, "serial does not match the state", storedMD5},
		{"attribute only", withAttribute(push(8, "", "a", nil), tfe.String(lineage)), http.StatusCreated, "", storedMD5},
		{"forced lineage", push(8, "other", "a", tfe.Bool(true)), http.StatusCreated, "", storedMD5},
		{"same serial different content", push(7, lineage, "b", nil), http.StatusConflict, "incoming state has the same serial as the current state version but a different MD5", storedMD5},
		{"same state without stored MD5", push(7, lineage, "a", nil), http.StatusCreated, "", storedObject},
		{"changed state without stored MD5", push(7, lineage, "b", nil), http.StatusConflict, "incoming state has the same serial as the current state version but a different MD5", storedObject},
		{"same state with object digest", push(7, lineage, "a", nil), http.StatusCreated, "", storedDigest},
		{"changed state with object digest", push(7, lineage, "b", nil), http.StatusConflict, "incoming state has the same serial as the current state version but a different MD5", storedDigest},
		{"current object missing", push(7, lineage, "a", nil), http.StatusInternalServerError, "Could not read the current state for comparison. Use force only to replace it intentionally.", missingObject},
		{"forced replacement with missing current object", push(7, lineage, "a", tfe.Bool(true)), http.StatusCreated, "", missingObject},
		{"forced replacement", push(7, lineage, "b", tfe.Bool(true)), http.StatusCreated, "", storedMD5},
		{"same state", push(7, lineage, "a", nil), http.StatusCreated, "", storedMD5},
		{"empty lineage", push(8, "", "a", nil), http.StatusCreated, "", storedMD5},
		{"newer serial", push(8, lineage, "b", nil), http.StatusCreated, "", storedMD5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupStateVersionContract(t)
			f.lockBy(t, &f.owner.ID)
			var status atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					return // go-tfe probes the API for metadata before creating a version.
				}
				rec := httptest.NewRecorder()
				f.router.ServeHTTP(rec, r)
				status.Store(int32(rec.Code))
				w.WriteHeader(rec.Code)
				if _, err := w.Write(rec.Body.Bytes()); err != nil {
					t.Errorf("writing state response: %v", err)
				}
			}))
			defer server.Close()
			client, err := tfe.NewClient(&tfe.Config{
				Address: server.URL, BasePath: "/", Token: "test", HTTPClient: server.Client(),
				Headers: http.Header{"X-Test-User": {f.owner.ID.String()}},
			})
			if err != nil {
				t.Fatal(err)
			}
			initial := push(7, lineage, "a", nil)
			var firstID string
			if tc.current != storedMD5 {
				raw, err := base64.StdEncoding.DecodeString(*initial.State)
				if err != nil {
					t.Fatal(err)
				}
				serial := 7
				first := &models.StateVersion{WorkspaceID: f.workspace.ID, Version: 1, Serial: &serial, Lineage: lineage}
				if tc.current == storedDigest {
					publication := uuid.New()
					digest := sha256.Sum256(raw)
					first.PublicationID, first.ObjectDigest, first.Size = &publication, digest[:], int64(len(raw))
				}
				if err := f.db.Create(first).Error; err != nil {
					t.Fatal(err)
				}
				if tc.current != missingObject {
					if err := f.store.Put(t.Context(), first.ObjectKey(), raw); err != nil {
						t.Fatal(err)
					}
				}
				firstID = first.ID
				initial.MD5 = tfe.String("")
			} else {
				first, err := client.StateVersions.Create(t.Context(), f.workspace.ID, initial)
				if err != nil {
					t.Fatalf("creating initial state: %v", err)
				}
				firstID = first.ID
			}
			created, err := client.StateVersions.Create(t.Context(), f.workspace.ID, tc.input)
			want, wantID, wantVersion := initial, firstID, 1
			if int(status.Load()) != tc.wantStatus {
				t.Fatalf("got HTTP %d and go-tfe error %v, want HTTP %d", status.Load(), err, tc.wantStatus)
			}
			if tc.wantStatus != http.StatusCreated {
				if wantError := http.StatusText(tc.wantStatus) + "\n\n" + tc.detail; err == nil || err.Error() != wantError {
					t.Fatalf("got go-tfe error %v, want %q", err, wantError)
				}
			} else {
				if err != nil || created.Serial != *tc.input.Serial {
					t.Fatalf("creating state at serial %d: got HTTP %d, version %v, error %v", *tc.input.Serial, status.Load(), created, err)
				}
				want, wantID, wantVersion = tc.input, created.ID, 2
				if want.Lineage == nil {
					want.Lineage = tfe.String(lineage)
				}
			}
			latest, err := repository.NewStateVersionRepository(f.db).GetLatest(f.workspace.ID)
			if err != nil || latest.ID != wantID || latest.Version != wantVersion || latest.MD5 != *want.MD5 ||
				latest.Lineage != *want.Lineage || latest.Serial == nil || *latest.Serial != int(*want.Serial) {
				t.Fatalf("current version after push: %+v, error %v", latest, err)
			}
			raw, err := f.store.Get(t.Context(), latest.ObjectKey())
			if tc.current == missingObject && tc.wantStatus == http.StatusInternalServerError {
				if !errors.Is(err, storage.ErrNotFound) {
					t.Fatalf("reading missing current state: got %v, want object not found", err)
				}
				return
			}
			if err != nil || base64.StdEncoding.EncodeToString(raw) != *want.State {
				t.Fatalf("reading current state: got %s, error %v", raw, err)
			}
		})
	}
}

func TestStateVersionContract(t *testing.T) {
	f := setupStateVersionContract(t)
	path := "/workspaces/" + f.workspace.ID + "/state-versions"

	conflict := func(t *testing.T, as uuid.UUID, body string) {
		t.Helper()
		if code, raw := f.call(t, as, http.MethodPost, path, body); code != http.StatusConflict {
			t.Errorf("got %d %s, want 409", code, raw)
		}
	}

	t.Run("an unlocked workspace refuses the push", func(t *testing.T) {
		f.lockBy(t, nil)
		conflict(t, f.owner.ID, stateDocument(t, 1, "", ""))
	})

	t.Run("a workspace locked by another identity refuses the push", func(t *testing.T) {
		f.lockBy(t, &f.other.ID)
		conflict(t, f.owner.ID, stateDocument(t, 1, "", ""))
	})

	t.Run("another identity's workspace lock refuses the push even for a run that holds the state lock", func(t *testing.T) {
		f.lockBy(t, &f.other.ID)
		run := f.runID
		lock := &models.StateLock{WorkspaceID: f.workspace.ID, LockID: repository.RunStateLockID(run), Operation: "plan-and-apply", LockedBy: &run, ExpiresAt: time.Now().Add(time.Hour)}
		if err := f.db.Create(lock).Error; err != nil {
			t.Fatal(err)
		}
		defer f.db.Where("workspace_id = ?", f.workspace.ID).Delete(&models.StateLock{})
		conflict(t, f.owner.ID, stateDocument(t, 1, "", run))
	})

	t.Run("a flat state_data body is not the document", func(t *testing.T) {
		f.lockBy(t, &f.owner.ID)
		code, raw := f.call(t, f.owner.ID, http.MethodPost, path, `{"state_data":{"version":4,"serial":1}}`)
		if code != http.StatusBadRequest || !strings.Contains(string(raw), `request body must be a JSON:API document: {\"data\": {\"type\": \"state-versions\"`) {
			t.Errorf("got %d %s, want the document sentence", code, raw)
		}
	})

	t.Run("an md5 that does not match the state is refused", func(t *testing.T) {
		f.lockBy(t, &f.owner.ID)
		if code, raw := f.call(t, f.owner.ID, http.MethodPost, path, stateDocument(t, 1, "00000000000000000000000000000000", "")); code != http.StatusBadRequest || !strings.Contains(string(raw), "md5") {
			t.Errorf("got %d %s, want a 400 naming the md5", code, raw)
		}
	})

	var created stateVersionResource
	t.Run("a workspace locked by the caller takes the push and answers the projection", func(t *testing.T) {
		f.lockBy(t, &f.owner.ID)
		code, raw := f.call(t, f.owner.ID, http.MethodPost, path, stateDocument(t, 1, "", ""))
		if code != http.StatusCreated {
			t.Fatalf("got %d %s, want 201", code, raw)
		}
		created = decodeStateVersion(t, raw)
		a := created.Attributes
		if !strings.HasSuffix(a["hosted-state-download-url"].(string), "/api/v2/state-versions/"+created.ID+"/download") ||
			a["serial"] != float64(1) || a["status"] != "finalized" || a["lineage"] != "contract-lineage" {
			t.Errorf("attributes: %v", a)
		}
		for _, name := range []string{"created-at", "size", "resources-processed", "state-version", "vcs-commit-sha"} {
			if _, ok := a[name]; !ok {
				t.Errorf("attributes lack %s: %v", name, a)
			}
		}
		for _, name := range []string{"workspace", "outputs"} {
			if _, ok := created.Relationships[name]; !ok {
				t.Errorf("relationships lack %s: %v", name, created.Relationships)
			}
		}
		if _, leaked := a["workspace_id"]; leaked {
			t.Errorf("the attributes are still the database row: %v", a)
		}
	})

	t.Run("a state lock held by a run refuses the push, whether or not the document names the run", func(t *testing.T) {
		lock := &models.StateLock{WorkspaceID: f.workspace.ID, LockID: "lock-" + uuid.NewString()[:8], Operation: "apply", LockedBy: &f.runID, ExpiresAt: time.Now().Add(time.Hour)}
		if err := f.db.Create(lock).Error; err != nil {
			t.Fatalf("seed the run's state lock: %v", err)
		}
		t.Cleanup(func() { f.db.Where("id = ?", lock.ID).Delete(&models.StateLock{}) })
		for _, holder := range []*uuid.UUID{nil, &f.owner.ID} {
			f.lockBy(t, holder)
			conflict(t, f.owner.ID, stateDocument(t, 2, "", f.runID))
			conflict(t, f.owner.ID, stateDocument(t, 2, "", ""))
		}
	})

	t.Run("the caller's push names the run it belongs to", func(t *testing.T) {
		f.lockBy(t, &f.owner.ID)
		code, raw := f.call(t, f.owner.ID, http.MethodPost, path, stateDocument(t, 2, "", f.runID))
		if code != http.StatusCreated {
			t.Fatalf("got %d %s, want 201", code, raw)
		}
		var rel struct {
			Data struct{ Type, ID string } `json:"data"`
		}
		if err := json.Unmarshal(decodeStateVersion(t, raw).Relationships["run"], &rel); err != nil || rel.Data.ID != f.runID {
			t.Errorf("the run relationship does not name the run: %s", raw)
		}
	})

	t.Run("the list answers the same projection with the standard block", func(t *testing.T) {
		code, raw := f.call(t, f.owner.ID, http.MethodGet, path, "")
		if code != http.StatusOK {
			t.Fatalf("got %d %s", code, raw)
		}
		var doc struct {
			Data []stateVersionResource `json:"data"`
			Meta struct {
				Pagination map[string]any `json:"pagination"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Data) != 2 {
			t.Fatalf("list: %s", raw)
		}
		for _, v := range doc.Data {
			if v.Type != "state-versions" || v.Attributes["status"] != "finalized" || v.Attributes["hosted-state-download-url"] == nil {
				t.Errorf("a listed version is not the projection: %+v", v)
			}
		}
		if doc.Meta.Pagination["total-count"] != float64(2) {
			t.Errorf("pagination: %v", doc.Meta.Pagination)
		}
	})

	t.Run("a running apply keeps everybody out whatever the age of its state lock", func(t *testing.T) {
		hold := func(on bool) {
			t.Helper()
			status := models.RunStatusApplied
			if on {
				status = models.RunStatusApplying
			}
			if err := f.db.Model(&models.Run{}).Where("id = ?", f.runID).Updates(map[string]any{"status": status, "holds_state": on}).Error; err != nil {
				t.Fatal(err)
			}
		}
		hold(true)
		defer hold(false)
		f.lockBy(t, &f.owner.ID)
		conflict(t, f.owner.ID, stateDocument(t, 3, "", ""))
		f.lockBy(t, nil)
		if code, raw := f.call(t, f.owner.ID, http.MethodPost, path+"/remove-resource", `{"data":{"type":"state-versions","attributes":{"address":"null_resource.a"}}}`); code != http.StatusConflict {
			t.Errorf("removing a resource under a running apply: %d %s, want 409", code, raw)
		}
		if code, raw := f.call(t, f.owner.ID, http.MethodDelete, "/state-versions/"+created.ID, ""); code != http.StatusConflict {
			t.Errorf("deleting an older version under a running apply: %d %s, want 409", code, raw)
		}
	})

	t.Run("remove-resource takes a state-versions document and answers the version it wrote", func(t *testing.T) {
		f.lockBy(t, nil)
		code, raw := f.call(t, f.owner.ID, http.MethodPost, path+"/remove-resource", `{"address":"null_resource.a"}`)
		if code != http.StatusBadRequest || !strings.Contains(string(raw), `\"type\": \"state-versions\"`) {
			t.Errorf("a flat address: got %d %s, want the document sentence", code, raw)
		}
		code, raw = f.call(t, f.owner.ID, http.MethodPost, path+"/remove-resource", `{"data":{"type":"state-versions","attributes":{"address":"null_resource.a"}}}`)
		if code != http.StatusCreated {
			t.Fatalf("got %d %s, want 201", code, raw)
		}
		v := decodeStateVersion(t, raw)
		// The third version of the workspace. Its serial column stays empty: SaveState, the core
		// path the removal writes through, does not record one.
		if v.ID == created.ID || v.Attributes["state-version"] != float64(3) {
			t.Errorf("remove-resource answered %+v, want the new, third version", v)
		}
	})
}

func TestStateVersionContract_LongNamesRoundTrip(t *testing.T) {
	f := setupStateVersionContract(t)
	f.lockBy(t, &f.owner.ID)

	// Use a low-compressibility identifier that also exceeds the B-tree entry limit.
	random := rand.New(rand.NewPCG(1, 2))
	outputName := make([]byte, 4096)
	for i := range outputName {
		outputName[i] = 'a' + byte(random.IntN(26))
	}
	resourceName := strings.Repeat("resource", 40)
	resourceType := "test_" + strings.Repeat("type", 70)
	module := strings.Repeat("module.nested.", 25) + "module.leaf"
	raw := fmt.Sprintf(`{"version":4,"serial":1,"lineage":"long-names","outputs":{%q:{"value":"west","type":"string"}},"resources":[{"mode":"managed","type":%q,"name":%q,"module":%q}]}`,
		outputName, resourceType, resourceName, module)
	sum := md5.Sum([]byte(raw)) //nolint:gosec // see the import
	document := fmt.Sprintf(`{"data":{"type":"state-versions","attributes":{"serial":1,"md5":%q,"state":%q}}}`,
		hex.EncodeToString(sum[:]), base64.StdEncoding.EncodeToString([]byte(raw)))
	workspacePath := "/workspaces/" + f.workspace.ID
	code, body := f.call(t, f.owner.ID, http.MethodPost, workspacePath+"/state-versions", document)
	if code != http.StatusCreated {
		t.Fatalf("upload: got %d %s, want 201", code, body)
	}
	version := decodeStateVersion(t, body)

	for _, read := range []struct {
		name, path, resourceType string
		attributes               map[string]string
	}{
		{
			"outputs", "/state-versions/" + version.ID + "/outputs", "state-version-outputs",
			map[string]string{"name": string(outputName), "value": "west"},
		},
		{
			"resources", workspacePath + "/current-state-version-resources?mode=managed", "state-version-resources",
			map[string]string{"name": resourceName, "type": resourceType, "module": module, "address": module + "." + resourceType + "." + resourceName},
		},
	} {
		t.Run(read.name, func(t *testing.T) {
			code, body := f.call(t, f.owner.ID, http.MethodGet, read.path, "")
			if code != http.StatusOK {
				t.Fatalf("read: got %d %s, want 200", code, body)
			}
			var doc struct {
				Data []stateVersionResource `json:"data"`
			}
			if err := json.Unmarshal(body, &doc); err != nil {
				t.Fatal(err)
			}
			if len(doc.Data) != 1 || doc.Data[0].Type != read.resourceType {
				t.Fatalf("want one %s resource, got %s", read.resourceType, body)
			}
			for key, want := range read.attributes {
				if got := doc.Data[0].Attributes[key]; got != want {
					t.Errorf("%s did not round-trip: got %q, want %q", key, got, want)
				}
			}
		})
	}
}

func TestStateVersionContract_OutputTextUsesReplacementCharacters(t *testing.T) {
	f := setupStateVersionContract(t)
	f.lockBy(t, &f.owner.ID)
	raw := []byte("{\"version\":4,\"serial\":1,\"lineage\":\"output-text\",\"outputs\":{" +
		"\"text\xff\":{\"value\":{\"key\xff\":\"value\xff\xfe\"},\"type\":[\"object\",{\"key\xff\":\"string\"}]}}," +
		"\"resources\":[{\"mode\":\"managed\",\"type\":\"terraform_data\",\"name\":\"example\"}]}")
	sum := md5.Sum(raw) //nolint:gosec // see the import
	document := fmt.Sprintf(`{"data":{"type":"state-versions","attributes":{"serial":1,"md5":%q,"state":%q}}}`,
		hex.EncodeToString(sum[:]), base64.StdEncoding.EncodeToString(raw))
	workspacePath := "/workspaces/" + f.workspace.ID
	code, body := f.call(t, f.owner.ID, http.MethodPost, workspacePath+"/state-versions", document)
	if code != http.StatusCreated {
		t.Fatalf("uploading state: HTTP %d %s", code, body)
	}
	version := decodeStateVersion(t, body)
	code, body = f.call(t, f.owner.ID, http.MethodGet, "/state-versions/"+version.ID+"/outputs", "")
	if code != http.StatusOK {
		t.Fatalf("reading indexed outputs: HTTP %d %s", code, body)
	}
	for _, field := range []string{
		`"name":"text�"`, `"value":{"key�":"value��"}`, `"detailed-type":["object",{"key�":"string"}]`,
	} {
		if !bytes.Contains(body, []byte(field)) {
			t.Errorf("indexed output %s is missing %s", body, field)
		}
	}
	code, body = f.call(t, f.owner.ID, http.MethodGet, workspacePath+"/current-state-version-resources", "")
	if code != http.StatusOK || !bytes.Contains(body, []byte(`"address":"terraform_data.example"`)) {
		t.Errorf("reading indexed resources: HTTP %d %s", code, body)
	}
	code, body = f.call(t, f.owner.ID, http.MethodGet, "/state-versions/"+version.ID+"/download", "")
	if code != http.StatusOK || !bytes.Equal(body, raw) {
		t.Errorf("downloading the original bytes: HTTP %d, received %q", code, body)
	}
}

func TestStateVersionContract_FinalizedBindingServesDownloadAndRemoval(t *testing.T) {
	f := setupStateVersionContract(t)
	raw := []byte(`{"version":4,"serial":18014398509481986,"lineage":"binding-fixture","outputs":{"counter":{"type":"number","value":9007199254740993}},"resources":[{"mode":"managed","type":"terraform_data","name":"example","instances":[{"attributes":{"id":"fixture"}}]},{"module":"module.child","mode":"managed","type":"terraform_data","name":"example"},{"mode":"data","type":"terraform_data","name":"example"}]}`)
	digest := sha256.Sum256(raw)
	publication := uuid.New()
	serial := 18014398509481986
	version := &models.StateVersion{
		WorkspaceID: f.workspace.ID, Version: 1, Serial: &serial, PublicationID: &publication,
		ObjectDigest: digest[:], Size: int64(len(raw)),
	}
	if err := f.db.Create(version).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.store.Put(t.Context(), version.ObjectKey(), raw); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Put(t.Context(), models.StateObjectKey(f.workspace.ID, 1), []byte(`{"version":4,"serial":5,"resources":[]}`)); err != nil {
		t.Fatal(err)
	}
	url := "/state-versions/" + version.ID + "/download"
	if code, got := f.call(t, f.owner.ID, http.MethodGet, url, ""); code != http.StatusOK || !bytes.Equal(got, raw) {
		t.Fatalf("raw download used an unexpected object: status %d", code)
	}

	remove := "/workspaces/" + f.workspace.ID + "/state-versions/remove-resource"
	if code, body := f.call(t, f.owner.ID, http.MethodPost, remove, `{"data":{"type":"state-versions","attributes":{"address":"data.terraform_data.example"}}}`); code != http.StatusCreated {
		t.Fatalf("removing the data source from the bound state: HTTP %d (%s)", code, body)
	}
	newVersion, err := repository.NewStateVersionRepository(f.db).GetLatest(f.workspace.ID)
	if err != nil || newVersion.ID == version.ID || newVersion.Serial == nil {
		t.Fatalf("reading the data source removal successor: %+v, %v", newVersion, err)
	}
	const wantSerial = 18014398509481987
	if *newVersion.Serial != wantSerial {
		t.Errorf("stored serial = %d, want %d", *newVersion.Serial, wantSerial)
	}
	code, after := f.call(t, f.owner.ID, http.MethodGet, "/state-versions/"+newVersion.ID+"/download", "")
	var edited map[string]any
	decoder := json.NewDecoder(bytes.NewReader(after))
	decoder.UseNumber()
	if err := decoder.Decode(&edited); err != nil {
		t.Fatal(err)
	}
	if code != http.StatusOK {
		t.Fatalf("downloading the successor: HTTP %d", code)
	}
	if edited["serial"] != json.Number("18014398509481987") {
		t.Errorf("downloaded serial = %v, want %d", edited["serial"], wantSerial)
	}
	rows := state.ExtractResources(edited)
	if len(rows) != 2 || rows[0].Address != "terraform_data.example" || rows[1].Address != "module.child.terraform_data.example" {
		t.Fatalf("resource addresses in the successor: %v", rows)
	}
	if code, body := f.call(t, f.owner.ID, http.MethodPost, remove, `{"data":{"type":"state-versions","attributes":{"address":"terraform_data.example"}}}`); code != http.StatusCreated {
		t.Fatalf("removing the managed resource: HTTP %d (%s)", code, body)
	}
	current, err := repository.NewStateVersionRepository(f.db).GetLatest(f.workspace.ID)
	if err != nil || current.ID == newVersion.ID || current.Serial == nil || *current.Serial != wantSerial+1 {
		t.Fatalf("reading the managed resource removal successor: %+v, %v", current, err)
	}
	code, after = f.call(t, f.owner.ID, http.MethodGet, "/state-versions/"+current.ID+"/download", "")
	if code != http.StatusOK {
		t.Fatalf("downloading the managed resource removal successor: HTTP %d", code)
	}
	var successor struct {
		Serial    int
		Resources []struct{ Module, Mode, Name string }
		Outputs   map[string]struct{ Value json.RawMessage }
	}
	if err := json.Unmarshal(after, &successor); err != nil {
		t.Fatal(err)
	}
	if successor.Serial != wantSerial+1 || len(successor.Resources) != 1 || successor.Resources[0].Module != "module.child" ||
		successor.Resources[0].Mode != "managed" || successor.Resources[0].Name != "example" {
		t.Fatalf("downloaded successor: serial %d, resources %v", successor.Serial, successor.Resources)
	}
	if got := string(successor.Outputs["counter"].Value); got != "9007199254740993" {
		t.Errorf("counter in downloaded successor = %s, want 9007199254740993", got)
	}
	if code, after := f.call(t, f.owner.ID, http.MethodGet, url, ""); code != http.StatusOK || !bytes.Equal(after, raw) {
		t.Fatalf("resource removal changed the prior bound state: status %d", code)
	}
}

func TestStateVersionContract_RemovalAnswersItsOwnVersion(t *testing.T) {
	f := setupStateVersionContract(t)
	path := "/workspaces/" + f.workspace.ID + "/state-versions"
	f.lockBy(t, &f.owner.ID)
	if code, body := f.call(t, f.owner.ID, http.MethodPost, path, stateDocument(t, 1, "", "")); code != http.StatusCreated {
		t.Fatalf("uploading state: HTTP %d %s", code, body)
	}
	f.lockBy(t, nil)
	remove := func(address string) stateVersionResource {
		t.Helper()
		doc := fmt.Sprintf(`{"data":{"type":"state-versions","attributes":{"address":%q}}}`, address)
		code, body := f.call(t, f.owner.ID, http.MethodPost, path+"/remove-resource", doc)
		if code != http.StatusCreated {
			t.Fatalf("removing %s: HTTP %d %s", address, code, body)
		}
		return decodeStateVersion(t, body)
	}

	// Let the second request commit between the first one's write and its answer.
	var second *stateVersionResource
	startedSecond := false
	callbacks := f.db.Callback().Query()
	const hook = "test:remove-next-resource-before-answer"
	if err := callbacks.Before("gorm:query").Register(hook, func(tx *gorm.DB) {
		// The answer reads the output links after the write has committed and been processed.
		if _, inTransaction := tx.Statement.ConnPool.(gorm.TxCommitter); inTransaction || tx.Statement.Table != "state_version_outputs" || startedSecond {
			return
		}
		startedSecond = true
		version := remove("null_resource.b")
		second = &version
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := callbacks.Remove(hook); err != nil {
			t.Error(err)
		}
	})
	first := remove("null_resource.a")
	if second == nil || second.Attributes["state-version"] != float64(3) {
		t.Fatalf("second removal version = %+v, want version 3", second)
	}
	if first.Attributes["state-version"] != float64(2) || first.ID == second.ID {
		t.Fatalf("first removal returned version %v (%s), want version 2 distinct from %s", first.Attributes["state-version"], first.ID, second.ID)
	}
	if first.Attributes["resources-processed"] != true {
		t.Errorf("the first removal's version should report that its resources were processed: %+v", first.Attributes)
	}
}

// moveToAnotherProject creates a second project in the workspace's organization and returns the
// action that moves the workspace there, as a concurrent project move does.
func (f *stateVersionFixture) moveToAnotherProject(t *testing.T) func() {
	t.Helper()
	var source models.Project
	if err := f.db.Take(&source, "id = ?", f.workspace.ProjectID).Error; err != nil {
		t.Fatal(err)
	}
	destination := &models.Project{ID: uuid.New(), OrganizationID: source.OrganizationID, Name: "moved-" + f.workspace.ID}
	if err := f.db.Create(destination).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Exec("UPDATE workspaces SET project_id = ? WHERE id = ?", source.ID, f.workspace.ID)
		f.db.Where("id = ?", destination.ID).Delete(&models.Project{})
	})
	return func() {
		if err := repository.NewWorkspaceRepository(f.db).MoveProject(f.workspace.ID, source.ID, destination.ID); err != nil {
			t.Error(err)
		}
	}
}

// beforeRead runs act once, just before the first read of the wrapped reader.
type beforeRead struct {
	io.Reader
	act func()
}

func (r *beforeRead) Read(p []byte) (int, error) {
	if r.act != nil {
		r.act()
		r.act = nil
	}
	return r.Reader.Read(p)
}

func TestStateVersionContract_RemovalRefusesAProjectMoveAfterAuthorization(t *testing.T) {
	f := setupStateVersionContract(t)
	path := "/workspaces/" + f.workspace.ID + "/state-versions"
	f.lockBy(t, &f.owner.ID)
	if code, body := f.call(t, f.owner.ID, http.MethodPost, path, stateDocument(t, 1, "", "")); code != http.StatusCreated {
		t.Fatalf("uploading state: HTTP %d %s", code, body)
	}
	f.lockBy(t, nil)

	// The handler reads the request body after it has checked access.
	body := &beforeRead{Reader: strings.NewReader(`{"data":{"type":"state-versions","attributes":{"address":"null_resource.a"}}}`), act: f.moveToAnotherProject(t)}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path+"/remove-resource", body)
	req.Header.Set("Content-Type", "application/vnd.api+json")
	req.Header.Set("X-Test-User", f.owner.ID.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "workspace-project-changed") {
		t.Errorf("removal after a project move: HTTP %d %s, want the project-changed conflict", rec.Code, rec.Body)
	}
	var versions int64
	if err := f.db.Model(&models.StateVersion{}).Where("workspace_id = ?", f.workspace.ID).Count(&versions).Error; err != nil {
		t.Fatal(err)
	}
	if versions != 1 {
		t.Errorf("state versions = %d, want only the uploaded one", versions)
	}
}

func TestStateVersionContract_RemovalReportsProcessingWithoutAnotherRead(t *testing.T) {
	f := setupStateVersionContract(t)
	path := "/workspaces/" + f.workspace.ID + "/state-versions"
	f.lockBy(t, &f.owner.ID)
	if code, body := f.call(t, f.owner.ID, http.MethodPost, path, stateDocument(t, 1, "", "")); code != http.StatusCreated {
		t.Fatalf("uploading state: HTTP %d %s", code, body)
	}
	f.lockBy(t, nil)

	// Every read of a version outside a transaction fails, as a lost connection would make it.
	callbacks := f.db.Callback().Query()
	const hook = "test:fail-version-read"
	if err := callbacks.Before("gorm:query").Register(hook, func(tx *gorm.DB) {
		if _, inTransaction := tx.Statement.ConnPool.(gorm.TxCommitter); !inTransaction && tx.Statement.Table == "state_versions" {
			_ = tx.AddError(errors.New("version read unavailable"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := callbacks.Remove(hook); err != nil {
			t.Error(err)
		}
	})

	code, body := f.call(t, f.owner.ID, http.MethodPost, path+"/remove-resource", `{"data":{"type":"state-versions","attributes":{"address":"null_resource.a"}}}`)
	if code != http.StatusCreated {
		t.Fatalf("removing a resource: HTTP %d %s", code, body)
	}
	if version := decodeStateVersion(t, body); version.Attributes["resources-processed"] != true {
		t.Errorf("the processed version should say so: %+v", version.Attributes)
	}
}

func TestStateVersionContract_RemovalRefusesSerialOverflow(t *testing.T) {
	f := setupStateVersionContract(t)
	path := "/workspaces/" + f.workspace.ID + "/state-versions"
	f.lockBy(t, &f.owner.ID)
	code, body := f.call(t, f.owner.ID, http.MethodPost, path, stateDocument(t, math.MaxInt, "", ""))
	if code != http.StatusCreated {
		t.Fatalf("uploading the maximum serial: HTTP %d %s", code, body)
	}
	version := decodeStateVersion(t, body)
	f.lockBy(t, nil)

	code, body = f.call(t, f.owner.ID, http.MethodPost, path+"/remove-resource",
		`{"data":{"type":"state-versions","attributes":{"address":"null_resource.a"}}}`)
	if code != http.StatusInternalServerError || !bytes.Contains(body, []byte("state serial overflow")) {
		t.Errorf("removing with the maximum serial: HTTP %d %s, want a serial overflow error", code, body)
	}
	latest, err := repository.NewStateVersionRepository(f.db).GetLatest(f.workspace.ID)
	if err != nil || latest.ID != version.ID || latest.Serial == nil || *latest.Serial != math.MaxInt {
		t.Fatalf("reading the state after refusing the removal: %+v, %v", latest, err)
	}
}

func (f *stateVersionFixture) seedRecoveryHold(t *testing.T) {
	t.Helper()
	var project models.Project
	if err := f.db.Take(&project, "id = ?", f.workspace.ProjectID).Error; err != nil {
		t.Fatal(err)
	}
	plan := sha256.Sum256([]byte("exact plan"))
	until := time.Now().Add(time.Hour)
	hold := &models.RunnerMutationAttempt{
		WorkspaceID: f.workspace.ID, RunID: f.runID, Attempt: 1, OrganizationID: project.OrganizationID,
		AgentPoolID: uuid.New(), LauncherID: uuid.New(), PlacementKind: "docker", PlacementIdentity: "test-scope",
		InputStateAbsent: true, PlanDigest: plan[:], PublicationProfile: "standard", ReportingCredentialID: uuid.New(),
		AuthorizedAt: time.Now(), ExecutionDeadline: until, ReportDeadline: until,
	}
	if err := f.db.Create(hold).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(hold) })
}

func TestStateVersionContract_RecoveryHoldsOrdinaryRawReadsAndWrites(t *testing.T) {
	f := setupStateVersionContract(t)
	f.lockBy(t, &f.owner.ID)
	f.seedRecoveryHold(t)
	held := func(method, path, body string) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
		req.Header.Set("X-Test-User", f.owner.ID.String())
		req.Header.Set("Content-Type", "application/vnd.api+json")
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusConflict || rec.Header().Get("Cache-Control") != "private, no-store" ||
			!strings.Contains(rec.Body.String(), "state_recovery_pending") {
			t.Errorf("held %s %s: status=%d cache=%q body=%s", method, path, rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
		}
	}
	discovery := "/workspaces/" + f.workspace.ID + "/current-state-version"
	held(http.MethodGet, discovery, "")
	versions := "/workspaces/" + f.workspace.ID + "/state-versions"
	held(http.MethodPost, versions, stateDocument(t, 3, "", ""))
	for number := 1; number <= 2; number++ {
		version := &models.StateVersion{WorkspaceID: f.workspace.ID, Version: number}
		if err := f.db.Create(version).Error; err != nil {
			t.Fatal(err)
		}
		if err := f.store.Put(t.Context(), version.ObjectKey(), []byte(`{"version":4,"resources":[]}`)); err != nil {
			t.Fatal(err)
		}
		held(http.MethodGet, "/state-versions/"+version.ID+"/download", "")
		held(http.MethodDelete, "/state-versions/"+version.ID, "")
	}
	held(http.MethodGet, discovery, "")
	held(http.MethodPost, versions+"/remove-resource", `{"data":{"type":"state-versions","attributes":{"address":"null_resource.a"}}}`)
	if code, _ := f.call(t, f.owner.ID, http.MethodGet, discovery+"-outputs", ""); code != http.StatusOK {
		t.Fatalf("structured outputs during recovery returned %d", code)
	}
}

func TestStateVersionContract_OutputsOnlyGrantsKeepRawStatePrivate(t *testing.T) {
	for _, scope := range []string{"workspace", "project"} {
		t.Run(scope, func(t *testing.T) {
			f := setupStateVersionContract(t)
			f.registerRunOutputs()
			var project models.Project
			if err := f.db.Take(&project, "id = ?", f.workspace.ProjectID).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.Where("user_id = ?", f.other.ID).Delete(&models.TeamMember{}).Error; err != nil {
				t.Fatal(err)
			}
			team := &models.Team{ID: uuid.New(), OrganizationID: project.OrganizationID, Name: "outputs-reviewers"}
			userTeam := &models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: f.other.ID}
			for _, row := range []any{team, userTeam} {
				if err := f.db.Create(row).Error; err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { f.db.Delete(row) })
			}
			custom, outputs := "custom", "read-outputs"
			var grant any
			column := "state_versions"
			if scope == "workspace" {
				grant = &models.TeamWorkspaceAccess{TeamID: team.ID, WorkspaceID: f.workspace.ID, Access: &custom, StateVersions: &outputs}
			} else {
				column = "workspace_state_versions"
				grant = &models.TeamProjectAccess{TeamID: team.ID, ProjectID: project.ID, Access: &custom, WorkspaceStateVersions: &outputs}
			}
			if err := f.db.Create(grant).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Delete(grant) })

			version := &models.StateVersion{WorkspaceID: f.workspace.ID, RunID: &f.runID, Version: 1}
			if err := f.db.Create(version).Error; err != nil {
				t.Fatal(err)
			}
			raw := []byte(`{"version":4,"outputs":{},"resources":[]}`)
			if err := f.store.Put(t.Context(), version.ObjectKey(), raw); err != nil {
				t.Fatal(err)
			}
			base := "/workspaces/" + f.workspace.ID + "/current-state-version"
			rawPath := "/state-versions/" + version.ID + "/download"
			for _, path := range []string{base, rawPath} {
				if code, _ := f.call(t, f.other.ID, http.MethodGet, path, ""); code != http.StatusForbidden {
					t.Errorf("outputs-only access to %s returned %d, want 403", path, code)
				}
			}
			secret := &models.StateVersionOutput{StateVersionID: version.ID, Name: "secret", Sensitive: true, Value: `"hidden value"`}
			if err := f.db.Create(secret).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.Model(secret).Update("type", gorm.Expr(`'["ob\u006aect",{"hidden-type-' || repeat('x', ?) || '":"string"}]'`, 6<<20)).Error; err != nil {
				t.Fatal(err)
			}
			paths := []string{base + "-outputs", "/state-versions/" + version.ID + "/outputs", "/runs/" + f.runID + "/outputs"}
			for _, path := range paths {
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				code, body := f.call(t, f.other.ID, http.MethodGet, path, "")
				runtime.ReadMemStats(&after)
				if code != http.StatusOK || !bytes.Contains(body, []byte(`"type":"map"`)) ||
					!bytes.Contains(body, []byte(`"detailed-type":"dynamic"`)) ||
					bytes.Contains(body, []byte("hidden-type-")) || bytes.Contains(body, []byte("hidden value")) {
					t.Errorf("outputs-only access to %s: HTTP %d %.512s, want only the short type", path, code, body)
				}
				if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 3<<20 {
					t.Errorf("reading the short type from %s allocated %d bytes, want at most 3 MiB", path, allocated)
				}
			}
			if code, body := f.call(t, f.owner.ID, http.MethodGet, paths[0], ""); code != http.StatusUnprocessableEntity {
				t.Errorf("full-state reader with a large detailed type: HTTP %d %.512s, want 422", code, body)
			}
			if err := f.db.Delete(secret).Error; err != nil {
				t.Fatal(err)
			}
			visible := &models.StateVersionOutput{StateVersionID: version.ID, Name: "region", Value: `"west"`}
			if err := f.db.Create(visible).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.Model(visible).Update("value", gorm.Expr(`'"' || repeat('x', ?) || '"'`, 32<<20)).Error; err != nil {
				t.Fatal(err)
			}
			for _, path := range paths {
				code, body := f.call(t, f.other.ID, http.MethodGet, path, "")
				if code != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("Ask someone with permission to read the state")) ||
					bytes.Contains(body, []byte("Download the state")) {
					t.Errorf("outputs-only access to oversized %s: HTTP %d %.512s, want advice for an outputs-only caller", path, code, body)
				}
			}
			if err := f.db.Model(grant).UpdateColumn(column, "read").Error; err != nil {
				t.Fatal(err)
			}
			if code, data := f.call(t, f.other.ID, http.MethodGet, rawPath, ""); code != http.StatusOK || !bytes.Equal(data, raw) {
				t.Fatalf("full-state read returned %d instead of the exact state", code)
			}
		})
	}
}

func TestStateVersionContract_WrongEncryptionKey(t *testing.T) {
	f := setupStateVersionContract(t)
	oldKey, err := crypto.NewCryptoService([]byte(strings.Repeat("a", 32)))
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := crypto.NewCryptoService([]byte(strings.Repeat("b", 32)))
	if err != nil {
		t.Fatal(err)
	}
	svc := state.NewService(repository.NewStateVersionRepository(f.db), repository.NewStateLockRepository(f.db),
		repository.NewWorkspaceRepository(f.db), f.store, state.NewMaterializer(repository.NewStateVersionOutputRepository(f.db),
			repository.NewStateVersionResourceRepository(f.db), newKey), newKey)
	f.router = stateVersionContractRouterWithService(f.db, f.store, svc)
	version := &models.StateVersion{WorkspaceID: f.workspace.ID, Version: 1, Serial: new(int), ResourcesProcessed: new(bool)}
	*version.Serial = 1
	if err := f.db.Create(version).Error; err != nil {
		t.Fatal(err)
	}
	sealed, err := oldKey.EncryptAtRest([]byte(`{"version":4,"resources":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Put(t.Context(), version.ObjectKey(), sealed); err != nil {
		t.Fatal(err)
	}
	outputValue, err := oldKey.Encrypt(`"private output"`)
	if err != nil {
		t.Fatal(err)
	}
	output := &models.StateVersionOutput{StateVersionID: version.ID, Name: "secret_output", Sensitive: true, Value: outputValue, ValueEncrypted: true}
	if err := f.db.Create(output).Error; err != nil {
		t.Fatal(err)
	}

	current := "/workspaces/" + f.workspace.ID + "/current-state-version"
	byID := "/state-versions/" + version.ID
	for _, path := range []string{
		byID + "/download", byID, byID + "/outputs", current,
		current + "?include=outputs", current + "-outputs", current + "-resources", "/state-version-outputs/" + output.ID,
	} {
		code, body := f.call(t, f.owner.ID, http.MethodGet, path, "")
		if code != http.StatusConflict || !strings.Contains(string(body), "ENCRYPTION_KEY") ||
			strings.Contains(string(body), outputValue) || strings.Contains(string(body), "private output") ||
			strings.Contains(string(body), string(sealed)) {
			t.Errorf("%s returned %d %s, want 409 with key guidance", path, code, body)
		}
	}
	path := "/workspaces/" + f.workspace.ID + "/state-versions/remove-resource"
	code, body := f.call(t, f.owner.ID, http.MethodPost, path, `{"data":{"type":"state-versions","attributes":{"address":"null_resource.a"}}}`)
	if code != http.StatusConflict || !strings.Contains(string(body), "ENCRYPTION_KEY") {
		t.Errorf("removing a resource returned %d %s, want 409 with key guidance", code, body)
	}

	f.lockBy(t, &f.owner.ID)
	code, body = f.call(t, f.owner.ID, http.MethodPost, strings.TrimSuffix(path, "/remove-resource"), stateDocument(t, 1, "", ""))
	if code != http.StatusConflict || !strings.Contains(string(body), "ENCRYPTION_KEY") {
		t.Errorf("comparing a state upload returned %d %s, want 409 with key guidance", code, body)
	}

	var downloads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == byID+"/download" {
			downloads.Add(1)
		}
		f.router.ServeHTTP(w, r)
	}))
	defer server.Close()
	client, err := tfe.NewClient(&tfe.Config{
		Address: server.URL, BasePath: "/", Token: "test",
		HTTPClient: server.Client(), Headers: http.Header{"X-Test-User": {f.owner.ID.String()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	client.RetryServerErrors(true)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if _, err := client.StateVersions.Download(ctx, server.URL+byID+"/download"); err == nil ||
		!strings.Contains(err.Error(), "ENCRYPTION_KEY") || downloads.Load() != 1 {
		t.Errorf("go-tfe download made %d attempts and returned %v, want one attempt with key guidance", downloads.Load(), err)
	}
}

type delayedStateResponse struct {
	*httptest.ResponseRecorder
	started chan struct{}
	release chan struct{}
}

func (w *delayedStateResponse) Write(data []byte) (int, error) {
	close(w.started)
	<-w.release
	return w.ResponseRecorder.Write(data)
}

func TestStateVersionContract_FirstStartWaitsForAnAdmittedDownload(t *testing.T) {
	f := setupStateVersionContract(t)
	version := &models.StateVersion{WorkspaceID: f.workspace.ID, Version: 1}
	if err := f.db.Create(version).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.store.Put(t.Context(), version.ObjectKey(), []byte(`{"version":4}`)); err != nil {
		t.Fatal(err)
	}
	w := &delayedStateResponse{ResponseRecorder: httptest.NewRecorder(), started: make(chan struct{}), release: make(chan struct{})}
	finishWrite := sync.OnceFunc(func() { close(w.release) })
	defer finishWrite()
	readCtx, cancelRead := context.WithCancel(t.Context())
	defer cancelRead()
	req := httptest.NewRequestWithContext(readCtx, http.MethodGet, "/state-versions/"+version.ID+"/download", nil)
	req.Header.Set("X-Test-User", f.owner.ID.String())
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		f.router.ServeHTTP(w, req)
	}()
	select {
	case <-w.started:
	case <-finished:
		t.Fatalf("the download did not start its response, status %d", w.Code)
	}
	// A canceled request can still be unwinding its body write. The original
	// database connection must retain the guard until the handler returns.
	cancelRead()
	startCtx, cancelStart := context.WithTimeout(t.Context(), 250*time.Millisecond)
	err := f.db.WithContext(startCtx).Transaction(func(tx *gorm.DB) error {
		return repository.LockRunnerMutationWorkspace(tx, f.runID)
	})
	cancelStart()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("first-start did not wait for the raw response to finish: %v", err)
	}
	finishWrite()
	<-finished
	if err := f.db.WithContext(t.Context()).Transaction(func(tx *gorm.DB) error {
		return repository.LockRunnerMutationWorkspace(tx, f.runID)
	}); err != nil {
		t.Fatalf("first-start could not proceed after the raw response finished: %v", err)
	}
}

// A state version names a run of its own workspace, and a run's outputs come from the state
// version its own workspace holds.
func TestStateVersionContract_RunBelongsToTheWorkspace(t *testing.T) {
	f := setupStateVersionContract(t)
	sfx := uuid.NewString()[:8]
	sibling := &models.Workspace{ID: "ws-sb" + sfx + "00000", ProjectID: f.workspace.ProjectID, Name: "sibling-" + sfx}
	siblingRun := &models.Run{ID: "run-sb" + sfx + "00000", WorkspaceID: sibling.ID, Status: models.RunStatusApplied, Operation: models.RunOperationPlanAndApply}
	for _, row := range []any{sibling, siblingRun} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		f.db.Exec("DELETE FROM state_version_outputs WHERE state_version_id IN (SELECT id FROM state_versions WHERE workspace_id = ?)", sibling.ID)
		f.db.Where("workspace_id = ?", sibling.ID).Delete(&models.StateVersion{})
		f.db.Where("id = ?", siblingRun.ID).Delete(&models.Run{})
		f.db.Where("id = ?", sibling.ID).Delete(&models.Workspace{})
	})
	path := "/workspaces/" + f.workspace.ID + "/state-versions"
	f.lockBy(t, &f.owner.ID)
	for _, runID := range []string{siblingRun.ID, "run-doesnotexist0000"} {
		code, raw := f.call(t, f.owner.ID, http.MethodPost, path, stateDocument(t, 1, "", runID))
		if code != http.StatusNotFound || !strings.Contains(string(raw), "Run not found") {
			t.Errorf("naming run %s = %d %s, want 404", runID, code, raw)
		}
	}
	code, raw := f.call(t, f.owner.ID, http.MethodPost, path, stateDocument(t, 1, "", f.runID))
	if code != http.StatusCreated {
		t.Fatalf("naming the workspace's own run = %d %s, want 201", code, raw)
	}
	// Two rows naming the run: the other workspace's sorts first.
	stored := &models.StateVersion{ID: "sv-0" + sfx + "0000000", WorkspaceID: sibling.ID, RunID: &f.runID, Version: 1, Status: "finalized"}
	if err := f.db.Create(stored).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Create(&models.StateVersionOutput{StateVersionID: stored.ID, Name: "region", Type: `"string"`, Value: `"elsewhere"`}).Error; err != nil {
		t.Fatal(err)
	}
	f.registerRunOutputs()
	code, raw = f.call(t, f.owner.ID, http.MethodGet, "/runs/"+f.runID+"/outputs", "")
	if code != http.StatusOK || !strings.Contains(string(raw), "eu-west-1") || strings.Contains(string(raw), "elsewhere") {
		t.Errorf("the run's outputs = %d %s, want its own workspace's", code, raw)
	}
}

func TestStateVersionContract_RunOutputsUseItsNewestStateVersion(t *testing.T) {
	f := setupStateVersionContract(t)
	f.registerRunOutputs()
	outputs := repository.NewStateVersionOutputRepository(f.db)
	for i, version := range []models.StateVersion{
		{ID: "sv-a" + f.workspace.ID[5:], Version: 1, RunID: &f.runID},
		{ID: "sv-b" + f.workspace.ID[5:], Version: 2, RunID: &f.runID},
		{ID: "sv-c" + f.workspace.ID[5:], Version: 3},
	} {
		version.WorkspaceID = f.workspace.ID
		if err := f.db.Create(&version).Error; err != nil {
			t.Fatalf("storing state version %d: %v", version.Version, err)
		}
		if err := outputs.ReplaceForStateVersion(version.ID, []models.StateVersionOutput{
			{Name: "status", Type: `"string"`, Value: []string{`"checkpoint"`, `"final"`, `"unrelated"`}[i]},
		}); err != nil {
			t.Fatalf("storing outputs for version %d: %v", version.Version, err)
		}
	}

	code, body := f.call(t, f.owner.ID, http.MethodGet, "/runs/"+f.runID+"/outputs", "")
	if code != http.StatusOK {
		t.Fatalf("reading run outputs: HTTP %d %s", code, body)
	}
	var response struct {
		Data []struct {
			Attributes struct{ Value string }
		}
	}
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Data) != 1 || response.Data[0].Attributes.Value != "final" {
		t.Fatalf("run outputs = %s, want the run's final value", body)
	}
}

func TestStateVersionContract_RunOutputsStayInTheAuthorizedProject(t *testing.T) {
	f := setupStateVersionContract(t)
	f.registerRunOutputs()
	outputs := repository.NewStateVersionOutputRepository(f.db)
	publish := func(number int, value string) {
		version := models.StateVersion{ID: fmt.Sprintf("sv-%d%s", number, f.workspace.ID[5:]), WorkspaceID: f.workspace.ID, Version: number, RunID: &f.runID}
		if err := f.db.Create(&version).Error; err != nil {
			t.Fatalf("storing state version %d: %v", number, err)
		}
		if err := outputs.ReplaceForStateVersion(version.ID, []models.StateVersionOutput{{Name: "status", Type: `"string"`, Value: value}}); err != nil {
			t.Fatalf("storing outputs for version %d: %v", number, err)
		}
	}
	publish(1, `"source"`)

	// Move the workspace and publish in the destination between the access check and the selection.
	move := f.moveToAnotherProject(t)
	moved := false
	callbacks := f.db.Callback().Query()
	const hook = "test:move-before-version-selection"
	if err := callbacks.Before("gorm:query").Register(hook, func(tx *gorm.DB) {
		if tx.Statement.Table != "state_versions" || moved {
			return
		}
		moved = true
		move()
		publish(2, `"destination"`)
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := callbacks.Remove(hook); err != nil {
			t.Error(err)
		}
	})

	code, body := f.call(t, f.owner.ID, http.MethodGet, "/runs/"+f.runID+"/outputs", "")
	if !moved || code != http.StatusNotFound || strings.Contains(string(body), "destination") {
		t.Fatalf("run outputs after a project move (moved %t): HTTP %d %s, want 404", moved, code, body)
	}
}

func TestStateVersionContract_OutputLinkAllocations(t *testing.T) {
	f := setupStateVersionContract(t)
	version := &models.StateVersion{WorkspaceID: f.workspace.ID, Version: 1}
	if err := f.db.Create(version).Error; err != nil {
		t.Fatal(err)
	}
	output := &models.StateVersionOutput{
		StateVersionID: version.ID,
		Name:           "document",
		Value:          "[" + strings.Repeat("{},", 1<<19) + "{}]",
	}
	if err := f.db.Create(output).Error; err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	status, body := f.call(t, f.owner.ID, http.MethodGet, "/workspaces/"+f.workspace.ID+"/current-state-version", "")
	runtime.ReadMemStats(&after)
	if status != http.StatusOK {
		t.Fatalf("reading version with output linkage: HTTP %d %s", status, body)
	}
	versionResource := decodeStateVersion(t, body)
	var relationship struct {
		Data []struct{ ID, Type string }
	}
	if err := json.Unmarshal(versionResource.Relationships["outputs"], &relationship); err != nil {
		t.Fatal(err)
	}
	if len(relationship.Data) != 1 || relationship.Data[0].ID != output.ID || relationship.Data[0].Type != "state-version-outputs" {
		t.Fatalf("output linkage = %+v, want %s", relationship.Data, output.ID)
	}

	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > uint64(len(output.Value))/2 {
		t.Errorf("linking the output allocated %.2f times its value size, want at most 0.5", float64(allocated)/float64(len(output.Value)))
	}
}

func TestStateVersionContract_OutputResponseAdmission(t *testing.T) {
	f := setupStateVersionContract(t)
	f.registerRunOutputs()
	version := &models.StateVersion{WorkspaceID: f.workspace.ID, RunID: &f.runID, Version: 1}
	if err := f.db.Create(version).Error; err != nil {
		t.Fatal(err)
	}
	output := &models.StateVersionOutput{StateVersionID: version.ID, Name: "region", Value: `"west"`}
	if err := f.db.Create(output).Error; err != nil {
		t.Fatal(err)
	}
	paths := []string{
		"/workspaces/" + f.workspace.ID + "/current-state-version-outputs",
		"/state-versions/" + version.ID + "/outputs",
		"/runs/" + f.runID + "/outputs",
	}
	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		req.Header.Set("X-Test-User", f.owner.ID.String())
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		return rec
	}

	var capacity *state.PublicationCapacity
	release, err := capacity.AcquireOutputRead(0, (256<<20)-(256<<10))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	for _, path := range paths {
		rec := get(path)
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" ||
			!bytes.Contains(rec.Body.Bytes(), []byte("state_publication_busy")) {
			t.Errorf("%s during contention: HTTP %d, Retry-After %q, body %s", path, rec.Code, rec.Header().Get("Retry-After"), rec.Body)
		}
	}
	release()
	for _, path := range paths {
		rec := get(path)
		if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"value":"west"`)) {
			t.Errorf("%s after capacity is released: HTTP %d %s", path, rec.Code, rec.Body)
		}
	}

	second := &models.StateVersionOutput{StateVersionID: version.ID, Name: "zone"}
	if err := f.db.Create(second).Error; err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, char string }{{"plain", "x"}, {"escaped", "<"}} {
		t.Run(tc.name, func(t *testing.T) {
			for _, row := range []*models.StateVersionOutput{output, second} {
				if err := f.db.Model(row).Update("value", gorm.Expr(`'"' || repeat(?, ?) || '"'`, tc.char, 3<<20)).Error; err != nil {
					t.Fatal(err)
				}
			}
			for _, path := range paths {
				rec := get(path)
				if rec.Code != http.StatusUnprocessableEntity || rec.Header().Get("Retry-After") != "" {
					t.Errorf("%s above the ceiling: HTTP %d, Retry-After %q", path, rec.Code, rec.Header().Get("Retry-After"))
					continue
				}
				for _, want := range []string{`"status":"422"`, "302260896 bytes", "268435456 bytes", "Download the state"} {
					if !strings.Contains(rec.Body.String(), want) {
						t.Errorf("%s above the ceiling: response is missing %q in %.512s", path, want, rec.Body)
					}
				}
			}
		})
	}
}

func TestStateVersionContract_OutputRecheckUsesStoredBytes(t *testing.T) {
	f := setupStateVersionContract(t)
	version := &models.StateVersion{WorkspaceID: f.workspace.ID, Version: 1}
	if err := f.db.Create(version).Error; err != nil {
		t.Fatal(err)
	}
	output := &models.StateVersionOutput{StateVersionID: version.ID, Name: "region", Value: `"aé"`}
	if err := f.db.Create(output).Error; err != nil {
		t.Fatal(err)
	}
	repo := repository.NewStateVersionOutputRepository(f.db)
	measured, err := repo.Footprint(t.Context(), version.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	const updated = `"<>&"`
	if err := f.db.Model(output).Update("value", updated).Error; err != nil {
		t.Fatal(err)
	}
	var got string
	if err := repo.EachMaskedOutput(t.Context(), version.ID, true, measured, func(row models.StateVersionOutput) {
		got = row.Value
	}); err != nil {
		t.Fatalf("reading an output with the same stored byte length: %v", err)
	}
	if got != updated {
		t.Fatalf("reading the rechecked output: got %q, want %q", got, updated)
	}
}

func TestStateVersionContract_OutputRowsAfterAdmission(t *testing.T) {
	f := setupStateVersionContract(t)
	version := &models.StateVersion{WorkspaceID: f.workspace.ID, Version: 1}
	if err := f.db.Create(version).Error; err != nil {
		t.Fatal(err)
	}
	profile := runnercontract.PublicationProfile{Name: runnercontract.PublicationLarge, Qualification: "test"}
	capacity, err := state.NewPublicationCapacity(
		state.PublicationBudget{MemoryBytes: 32 << 30, ScratchBytes: 2 << 30, Operations: 1},
		[]runnercontract.PublicationProfile{profile}, func(runnercontract.PublicationProfile) bool { return true },
	)
	if err != nil {
		t.Fatal(err)
	}
	svc := state.NewService(repository.NewStateVersionRepository(f.db), nil, repository.NewWorkspaceRepository(f.db), f.store, nil, nil)
	svc.SetPublicationCapacity(capacity)
	f.router = stateVersionContractRouterWithService(f.db, f.store, svc)
	path := "/workspaces/" + f.workspace.ID + "/current-state-version-outputs"
	release, err := capacity.Acquire(profile, state.PublicationRead, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	code, body := f.call(t, f.owner.ID, http.MethodGet, path, "")
	release()
	if code != http.StatusServiceUnavailable {
		t.Errorf("output response with a full budget: HTTP %d with %d bytes, want 503", code, len(body))
	}

	const size = 8 << 20
	output := models.StateVersionOutput{StateVersionID: version.ID, Name: "late", Value: `"` + strings.Repeat("x", size) + `"`}
	var once sync.Once
	var before, after runtime.MemStats
	hook := func(tx *gorm.DB) {
		if tx.Statement.Table == "state_version_outputs" {
			once.Do(func() {
				if err := f.db.Create(&output).Error; err != nil {
					t.Fatal(err)
				}
				runtime.ReadMemStats(&before)
			})
		}
	}
	callbacks := f.db.Callback().Row()
	const name = "test:output-footprint"
	if err := callbacks.After("gorm:row").Register(name, hook); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := callbacks.Remove(name); err != nil {
			t.Error(err)
		}
	})
	code, body = f.call(t, f.owner.ID, http.MethodGet, path, "")
	runtime.ReadMemStats(&after)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("output response: HTTP %d with %d bytes, want 503", code, len(body))
	}
	if before.TotalAlloc == 0 || after.TotalAlloc-before.TotalAlloc > size/2 {
		t.Fatalf("measuring allocations after inserting the output: %d bytes", after.TotalAlloc-before.TotalAlloc)
	}
	code, body = f.call(t, f.owner.ID, http.MethodGet, path, "")
	if code != http.StatusOK || !bytes.Contains(body, []byte(output.ID)) {
		t.Fatalf("next output response: HTTP %d with %d bytes", code, len(body))
	}
}

func TestStateVersionContract_OutputRowsUseMeasuredSnapshot(t *testing.T) {
	f := setupStateVersionContract(t)
	version := &models.StateVersion{WorkspaceID: f.workspace.ID, Version: 1}
	if err := f.db.Create(version).Error; err != nil {
		t.Fatal(err)
	}
	output := &models.StateVersionOutput{StateVersionID: version.ID, Name: "region", Value: `"west"`}
	if err := f.db.Create(output).Error; err != nil {
		t.Fatal(err)
	}
	const updated = `"east and central"`
	var once sync.Once
	callbacks := f.db.Callback().Row()
	const name = "test:update-before-output-select"
	if err := callbacks.Before("gorm:row").Register(name, func(tx *gorm.DB) {
		if tx.Statement.Table == "state_version_outputs" && len(tx.Statement.Selects) == 1 &&
			strings.HasSuffix(tx.Statement.Selects[0], "END AS value") {
			once.Do(func() {
				if err := f.db.Model(output).Update("value", updated).Error; err != nil {
					t.Fatal(err)
				}
			})
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := callbacks.Remove(name); err != nil {
			t.Error(err)
		}
	})
	path := "/workspaces/" + f.workspace.ID + "/current-state-version-outputs"
	for _, want := range []string{output.Value, updated} {
		code, body := f.call(t, f.owner.ID, http.MethodGet, path, "")
		if code != http.StatusOK || !bytes.Contains(body, []byte(`"value":`+want)) {
			t.Fatalf("reading output: HTTP %d %s, want value %s", code, body, want)
		}
	}
}

func TestStateVersionContract_OutputFootprintAdmission(t *testing.T) {
	f := setupStateVersionContract(t)
	version := &models.StateVersion{WorkspaceID: f.workspace.ID, Version: 1}
	if err := f.db.Create(version).Error; err != nil {
		t.Fatal(err)
	}
	path := "/workspaces/" + f.workspace.ID + "/current-state-version-outputs"
	const limit = 4
	depth := 0
	var overlapped [limit]bool
	callbacks := f.db.Callback().Row()
	const name = "test:overlapping-output-measurements"
	if err := callbacks.Before("gorm:row").Register(name, func(tx *gorm.DB) {
		if tx.Statement.Table != "state_version_outputs" || len(tx.Statement.Selects) != 1 ||
			!strings.HasPrefix(tx.Statement.Selects[0], "count(*) AS rows") {
			return
		}
		if depth == limit {
			t.Error("the request beyond the footprint limit reached PostgreSQL")
			return
		}
		if overlapped[depth] {
			return
		}
		overlapped[depth] = true
		depth++
		defer func() { depth-- }()
		code, body := f.call(t, f.owner.ID, http.MethodGet, path, "")
		want := http.StatusOK
		if depth == limit {
			want = http.StatusServiceUnavailable
		}
		if code != want {
			t.Errorf("reading output with %d active measurements: HTTP %d %s, want %d", depth, code, body, want)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := callbacks.Remove(name); err != nil {
			t.Error(err)
		}
	})
	code, body := f.call(t, f.owner.ID, http.MethodGet, path, "")
	if code != http.StatusOK {
		t.Fatalf("reading output after admitting the measurements: HTTP %d %s", code, body)
	}
	if !overlapped[limit-1] {
		t.Fatal("the test did not reach four overlapping footprint queries")
	}
}

// The caller names the version it showed; another version in between means the address may hold
// something else, so nothing is removed.
func TestStateVersionContract_RemovalRefusesAChangedState(t *testing.T) {
	f := setupStateVersionContract(t)
	path := "/workspaces/" + f.workspace.ID + "/state-versions"
	upload := func(serial int) string {
		t.Helper()
		f.lockBy(t, &f.owner.ID)
		code, body := f.call(t, f.owner.ID, http.MethodPost, path, stateDocument(t, serial, "", ""))
		if code != http.StatusCreated {
			t.Fatalf("uploading state: HTTP %d %s", code, body)
		}
		f.lockBy(t, nil)
		return decodeStateVersion(t, body).ID
	}
	remove := func(version string) (int, []byte) {
		doc := fmt.Sprintf(`{"data":{"type":"state-versions","attributes":{"address":"null_resource.a","state-version-id":%q}}}`, version)
		return f.call(t, f.owner.ID, http.MethodPost, path+"/remove-resource", doc)
	}
	shown := upload(1)
	current := upload(2)
	if code, body := remove(shown); code != http.StatusConflict || !strings.Contains(string(body), "has changed") {
		t.Fatalf("removal from a replaced version: HTTP %d %s, want 409", code, body)
	}
	if code, body := remove(current); code != http.StatusCreated {
		t.Fatalf("removal from the current version: HTTP %d %s, want 201", code, body)
	}
}
