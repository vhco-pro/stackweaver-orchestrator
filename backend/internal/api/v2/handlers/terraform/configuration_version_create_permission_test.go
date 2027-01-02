// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Who may create a configuration version in a workspace: a caller who may create runs there, the
// same runs and workspace write permissions RunHandlerV2.Create checks. A run created without a
// configuration version plans the workspace's latest one, so creating one is creating what a run
// plans. A caller without those permissions is refused and no row is written.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is strictly
// row-scoped (the database may be live). Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run 'TestConfigurationVersionCreate'

//go:build integration

package terraform

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	tfe "github.com/hashicorp/go-tfe"
	tfejsonapi "github.com/hashicorp/jsonapi"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
)

func TestConfigurationVersionReadReportsProvisional(t *testing.T) {
	f := setupRunCreateScope(t)
	cvRepo := repository.NewConfigurationVersionRepository(f.db)
	version := models.ConfigurationVersion{
		WorkspaceID: f.workspace, Status: models.ConfigurationVersionStatusUploaded, Provisional: true,
	}
	require.NoError(t, cvRepo.Create(&version))
	h := NewConfigurationVersionHandlerV2(
		cvRepo, repository.NewWorkspaceRepository(f.db), f.handler.authService, nil, f.handler.rbacService,
	)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", f.ownerID) })
	router.GET("/api/v2/configuration-versions/:id", h.Get)
	router.GET("/api/v2/workspaces/:id/configuration-versions", h.ListByWorkspace)
	read := func(path string) *bytes.Buffer {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		return w.Body
	}

	var got tfe.ConfigurationVersion
	require.NoError(t, tfejsonapi.UnmarshalPayload(read("/api/v2/configuration-versions/"+version.ID), &got))
	require.True(t, got.Provisional, "the version read lost its provisional flag")

	versions, err := tfejsonapi.UnmarshalManyPayload(read("/api/v2/workspaces/"+f.workspace+"/configuration-versions"), reflect.TypeFor[*tfe.ConfigurationVersion]())
	require.NoError(t, err)
	for _, row := range versions {
		listed := row.(*tfe.ConfigurationVersion)
		if listed.ID == version.ID {
			require.True(t, listed.Provisional, "the workspace version list lost the provisional flag")
			return
		}
	}
	t.Fatalf("the workspace version list omitted %s", version.ID)
}

func TestConfigurationVersionCreate_RequiresRunPermissions(t *testing.T) {
	f := setupRunCreateScope(t)
	sfx := uuid.NewString()[:8]

	// A reader: a team with read access to the workspace's project. A bystander: a member of the
	// organization with no team access to the project.
	reader := &models.User{ID: uuid.New(), ZitadelSubject: "cvperm-r-" + sfx, Email: "cvperm-r-" + sfx + "@test.local"}
	bystander := &models.User{ID: uuid.New(), ZitadelSubject: "cvperm-b-" + sfx, Email: "cvperm-b-" + sfx + "@test.local"}
	readers := &models.Team{ID: uuid.New(), OrganizationID: f.orgA, Name: "cvperm-readers-" + sfx}
	readAccess := "read"
	for _, row := range []any{
		reader, bystander, readers,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA, UserID: reader.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA, UserID: bystander.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: readers.ID, UserID: reader.ID},
		&models.TeamProjectAccess{ID: uuid.New(), TeamID: readers.ID, ProjectID: f.projectA, Access: &readAccess},
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		// Registered after the shared fixture's cleanup, so it runs first; scoped to these rows.
		f.db.Where("team_id = ?", readers.ID).Delete(&models.TeamProjectAccess{})
		f.db.Where("team_id = ?", readers.ID).Delete(&models.TeamMember{})
		f.db.Where("id = ?", readers.ID).Delete(&models.Team{})
		f.db.Where("user_id IN ?", []uuid.UUID{reader.ID, bystander.ID}).Delete(&models.OrganizationMember{})
		f.db.Where("id IN ?", []uuid.UUID{reader.ID, bystander.ID}).Delete(&models.User{})
	})

	orgRepo := repository.NewOrganizationRepository(f.db)
	cvRepo := repository.NewConfigurationVersionRepository(f.db)
	h := NewConfigurationVersionHandlerV2(
		cvRepo, repository.NewWorkspaceRepository(f.db),
		auth.NewService(repository.NewUserRepository(f.db)), nil,
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
	)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		if id, err := uuid.Parse(c.GetHeader("X-Test-User")); err == nil {
			c.Set("user_id", id)
		}
		c.Next()
	})
	router.POST("/api/v2/workspaces/:id/configuration-versions", h.Create)

	versions := func() int64 {
		t.Helper()
		var n int64
		if err := f.db.Model(&models.ConfigurationVersion{}).Where("workspace_id = ?", f.workspace).Count(&n).Error; err != nil {
			t.Fatalf("counting configuration versions: %v", err)
		}
		return n
	}
	create := func(user uuid.UUID) *httptest.ResponseRecorder {
		body := []byte(`{"data":{"type":"configuration-versions","attributes":{"auto-queue-runs":false}}}`)
		req := httptest.NewRequest(http.MethodPost, "/api/v2/workspaces/"+f.workspace+"/configuration-versions", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		req.Header.Set("X-Test-User", user.String())
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	for _, tc := range []struct {
		name string
		user uuid.UUID
	}{
		{"reader", reader.ID},
		{"bystander", bystander.ID},
	} {
		t.Run(tc.name+" is refused", func(t *testing.T) {
			before := versions()
			if w := create(tc.user); w.Code != http.StatusForbidden {
				t.Fatalf("%s creating a configuration version: got %d, want 403\nbody: %s", tc.name, w.Code, w.Body.String())
			}
			if after := versions(); after != before {
				t.Fatalf("a refused create still wrote a configuration version: %d -> %d", before, after)
			}
		})
	}

	t.Run("admin creates", func(t *testing.T) {
		before := versions()
		w := create(f.ownerID)
		if w.Code != http.StatusCreated {
			t.Fatalf("admin creating a configuration version: got %d, want 201\nbody: %s", w.Code, w.Body.String())
		}
		var response struct {
			Data struct {
				Attributes map[string]json.RawMessage `json:"attributes"`
			} `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
			t.Fatalf("decoding configuration version: %v", err)
		}
		if value, present := response.Data.Attributes["updated-at"]; present {
			t.Errorf("create updated-at = %s, want the attribute omitted", value)
		}
		if after := versions(); after != before+1 {
			t.Fatalf("admin create: configuration versions %d -> %d, want one more", before, after)
		}
	})

	// The upload link carries its own authorization, so it goes to the caller and not to the log.
	t.Run("the upload link stays out of the log", func(t *testing.T) {
		var w *httptest.ResponseRecorder
		log := logged(t, func() { w = create(f.ownerID) })
		var doc struct {
			Data struct {
				Attributes struct {
					UploadURL string `json:"upload-url"`
				} `json:"attributes"`
			} `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
			t.Fatalf("reading the answer: %v", err)
		}
		_, token, ok := strings.Cut(doc.Data.Attributes.UploadURL, "token=")
		if !ok || token == "" {
			t.Fatalf("no upload token in %q", doc.Data.Attributes.UploadURL)
		}
		if !strings.Contains(log, "Created config version") {
			t.Error("the log does not hold the creation")
		}
		if strings.Contains(log, token) {
			t.Error("the log holds the upload token")
		}
	})

	// Whoever sends an upload without a valid token chooses its path, so the path is not logged.
	t.Run("a refused upload leaves its path out of the log", func(t *testing.T) {
		router.PUT("/api/v2/configuration-versions/:id/upload", h.Upload)
		for query, want := range map[string]int{"": http.StatusUnauthorized, "?token=the-token": http.StatusNotFound} {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPut, "/api/v2/configuration-versions/the-path/upload"+query, http.NoBody)
			log := logged(t, func() { router.ServeHTTP(w, req) })
			if w.Code != want {
				t.Errorf("upload%s: got %d, want %d", query, w.Code, want)
			}
			if strings.Contains(log, "the-path") || strings.Contains(log, "the-token") {
				t.Errorf("upload%s: the log holds what the caller sent: %q", query, log)
			}
		}

		// Of an existing version, only the upload its token admits is logged. The newest one: the
		// fixture's own version is a day old, so its upload address has expired.
		var version models.ConfigurationVersion
		if err := f.db.Where("workspace_id = ?", f.workspace).Order("created_at DESC").Take(&version).Error; err != nil {
			t.Fatal(err)
		}
		for token, admitted := range map[string]bool{"the-token": false, version.UploadToken: true} {
			req := httptest.NewRequest(http.MethodPut, "/api/v2/configuration-versions/"+version.ID+"/upload?token="+token, http.NoBody)
			w := httptest.NewRecorder()
			log := logged(t, func() { router.ServeHTTP(w, req) })
			if refused := w.Code == http.StatusUnauthorized; refused == admitted {
				t.Errorf("admitted=%v: got %d", admitted, w.Code)
			}
			if strings.Contains(log, version.ID) != admitted || strings.Contains(log, token) {
				t.Errorf("admitted=%v: the log holds %q", admitted, log)
			}
		}
	})
}

// logged returns what fn writes to the server log, which goes to os.Stdout as it is when the logger
// is initialized.
func logged(t *testing.T, fn func()) string {
	t.Helper()
	out, err := os.Create(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	restore := func() { os.Stdout = stdout; logger.Init("") }
	defer restore()
	os.Stdout = out
	logger.Init("")
	fn()
	written, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	_ = out.Close()
	return string(written)
}
