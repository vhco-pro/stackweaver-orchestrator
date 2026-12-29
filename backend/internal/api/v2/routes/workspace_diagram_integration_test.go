// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The workspace Diagram: who may see a graph, what it may carry, and what a state it cannot draw
// answers.

//go:build integration

package routes_test

import (
	"crypto/md5" //nolint:gosec // the digest a pushed legacy version records
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

const diagramSecret = "diagram-secret-canary"

type diagramFixture struct {
	*scopedTokensFixture
	router *gin.Engine
	store  *storagetest.Memory
	states *state.Service
}

func setupDiagram(t *testing.T) *diagramFixture {
	t.Helper()
	f := &diagramFixture{scopedTokensFixture: setupScopedTokens(t), store: storagetest.NewMemory()}
	db := f.h.db
	workspaces, versions, projects := repository.NewWorkspaceRepository(db), repository.NewStateVersionRepository(db), repository.NewProjectRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(f.keys)
	f.states = state.NewService(versions, repository.NewStateLockRepository(db), workspaces, f.store, nil, nil)
	h := terraform.NewStateVersionHandlerV2(versions, workspaces, projects, authService,
		rbac.NewServiceWithTeams(repository.NewOrganizationRepository(db), repository.NewTeamRepository(db), projects),
		f.states, f.store,
		repository.NewStateVersionOutputRepository(db), repository.NewStateVersionResourceRepository(db))
	r := gin.New()
	r.Use(authService.AuthenticateMiddleware())
	r.GET("/api/v2/workspaces/:id/diagram-availability", h.DiagramAvailability)
	r.GET("/api/v2/workspaces/:id/diagram", h.Diagram)
	r.GET("/api/v2/workspaces/:id/state-versions", h.ListByWorkspace)
	f.router = r
	return f
}

func (f *diagramFixture) get(t *testing.T, token, path string) (int, string) {
	t.Helper()
	mounted := f.h.router
	f.h.router = f.router
	defer func() { f.h.router = mounted }()
	rec := f.do(t, token, http.MethodGet, path, nil)
	return rec.Code, rec.Body.String()
}

type diagramAnswer struct {
	Meta struct {
		Status string `json:"status"`
		Graph  *struct {
			Nodes []struct {
				ID string `json:"id"`
			} `json:"nodes"`
		} `json:"graph"`
	} `json:"meta"`
}

// graph asks for a diagram and expects an answer with a status.
func (f *diagramFixture) graph(t *testing.T, token, query string) (diagramAnswer, string) {
	t.Helper()
	code, body := f.get(t, token, "/api/v2/workspaces/"+f.wsInP.ID+"/diagram"+query)
	if code != http.StatusOK {
		t.Fatalf("diagram%s: %d %s", query, code, body)
	}
	var answer diagramAnswer
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		t.Fatalf("diagram%s: %v", query, err)
	}
	return answer, body
}

func (f *diagramFixture) save(t *testing.T, raw string) *models.StateVersion {
	t.Helper()
	var data map[string]any
	if err := json.Unmarshal([]byte(raw), &data); err != nil {
		t.Fatal(err)
	}
	version, err := f.states.SaveState(t.Context(), f.wsInP.ID, data, nil, "", "")
	if err != nil {
		t.Fatalf("save state: %v", err)
	}
	return version
}

func diagramState(serial, resources int) string {
	items := make([]string, 0, resources)
	for i := range resources {
		items = append(items, fmt.Sprintf(`{"mode":"managed","type":"terraform_data","name":"r%d","provider":"provider[\"terraform.io/builtin/terraform\"]",`+
			`"instances":[{"attributes":{"id":%q,"input":%q},"sensitive_attributes":[[{"type":"get_attr","value":"input"}]]}]}`, i, diagramSecret, diagramSecret))
	}
	return fmt.Sprintf(`{"version":4,"serial":%d,"lineage":"diagram","outputs":{"password":{"value":%q,"type":"string","sensitive":true}},"resources":[%s]}`,
		serial, diagramSecret, strings.Join(items, ","))
}

// Only the right to read the full state opens a graph, its history and its tab.
func TestDiagramTakesFullStateAccess(t *testing.T) {
	f := setupDiagram(t)
	f.save(t, diagramState(1, 2))
	base := "/api/v2/workspaces/" + f.wsInP.ID
	paths := []string{base + "/diagram-availability", base + "/diagram", base + "/state-versions?view=diagram"}

	reader := f.teamToken(t, "read")
	for _, path := range paths {
		if code, body := f.get(t, reader, path); code != http.StatusOK || strings.Contains(body, diagramSecret) {
			t.Errorf("GET %s as a reader: %d %s", path, code, body)
		}
	}
	answer, _ := f.graph(t, reader, "")
	if answer.Meta.Status != "ready" || answer.Meta.Graph == nil || len(answer.Meta.Graph.Nodes) != 2 {
		t.Fatalf("a reader's graph: %+v", answer.Meta)
	}

	for name, token := range map[string]string{
		"outputs only": f.stateToken(t, "read-outputs"),
		"no state":     f.stateToken(t, "none"),
		"no access":    f.teamToken(t, ""),
	} {
		for _, path := range paths {
			if code, body := f.get(t, token, path); code != http.StatusForbidden || strings.Contains(body, "r0") {
				t.Errorf("GET %s with %s: %d %s, want 403", path, name, code, body)
			}
		}
	}
}

// Another organization gets the answer a missing workspace gets, at the handler and at the wall.
func TestDiagramStaysInItsOrganization(t *testing.T) {
	f := setupDiagram(t)
	f.save(t, diagramState(1, 1))
	other := models.Organization{ID: uuid.New(), Name: "diagram-other-" + uuid.NewString()[:8]}
	team := models.Team{ID: uuid.New(), OrganizationID: other.ID, Name: "owners"}
	for _, row := range []any{&other, &team} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	_, token, err := f.keys.CreateTeamToken(f.owner.ID, team.ID, other.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/diagram-availability", "/diagram", "/state-versions?view=diagram"} {
		own := "/api/v2/workspaces/" + f.wsInP.ID + path
		missingCode, missing := f.get(t, token, "/api/v2/workspaces/ws-missing000000000"+path)
		if code, body := f.get(t, token, own); code != http.StatusNotFound || code != missingCode || body != missing {
			t.Errorf("GET %s from another organization: %d %s, a missing workspace answers %d %s", own, code, body, missingCode, missing)
		}
		if rec := f.do(t, token, http.MethodGet, own, nil); rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Errorf("GET %s through the wall: %d", own, rec.Code)
		}
	}

	// A version of another workspace is not one of this workspace's.
	foreign := &models.StateVersion{WorkspaceID: f.wsInQ.ID, Version: 1}
	if err := f.h.db.Create(foreign).Error; err != nil {
		t.Fatal(err)
	}
	if code, body := f.get(t, f.teamToken(t, "read"), "/api/v2/workspaces/"+f.wsInP.ID+"/diagram?version="+foreign.ID); code != http.StatusNotFound {
		t.Errorf("a version of another workspace: %d %s", code, body)
	}
}

// A state that cannot be drawn answers why, and never with anything read from it.
func TestDiagramRefusesWhatItCannotDraw(t *testing.T) {
	f := setupDiagram(t)
	reader := f.teamToken(t, "read")
	if answer, _ := f.graph(t, reader, ""); answer.Meta.Status != "no-state" {
		t.Errorf("a workspace without state: %q", answer.Meta.Status)
	}

	expect := func(name string, version *models.StateVersion, status string) {
		t.Helper()
		answer, body := f.graph(t, reader, "?version="+version.ID)
		if answer.Meta.Status != status || (status != "ready" && answer.Meta.Graph != nil) || strings.Contains(body, diagramSecret) {
			t.Errorf("%s: %s, want status %q", name, body, status)
		}
	}

	expect("too many instances", f.save(t, diagramState(1, 2001)), "too-large")
	expect("encrypted by the engine", f.save(t, `{"serial":2,"lineage":"diagram","encryption_version":"v0","encrypted_data":"eA=="}`), "encrypted")

	// Refused on the recorded size, before anything is read: no object exists for this row.
	publication := uuid.New()
	large := &models.StateVersion{WorkspaceID: f.wsInP.ID, Version: 50, Size: 33 << 20, PublicationID: &publication, ObjectDigest: make([]byte, 32)}
	if err := f.h.db.Create(large).Error; err != nil {
		t.Fatal(err)
	}
	expect("over the byte limit", large, "too-large")

	// A version from before publications is drawn only against the digest its push recorded.
	raw := []byte(diagramState(4, 1))
	sum := md5.Sum(raw) //nolint:gosec // see the import
	legacy := func(number int, digest string) *models.StateVersion {
		t.Helper()
		version := &models.StateVersion{WorkspaceID: f.wsInP.ID, Version: number, MD5: digest, Size: int64(len(raw))}
		if err := f.h.db.Create(version).Error; err != nil {
			t.Fatal(err)
		}
		if err := f.states.PutStateObject(t.Context(), f.wsInP.ID, number, raw); err != nil {
			t.Fatal(err)
		}
		return version
	}
	expect("legacy with its digest", legacy(100, hex.EncodeToString(sum[:])), "ready")
	expect("legacy without a digest", legacy(101, ""), "unverified")
	expect("legacy with another digest", legacy(102, strings.Repeat("0", 32)), "unverified")

	// Bytes that no longer match a published version are a failure, not a graph.
	published := f.save(t, diagramState(5, 1))
	if err := f.store.Put(t.Context(), published.ObjectKey(), []byte(diagramState(5, 2))); err != nil {
		t.Fatal(err)
	}
	code, body := f.get(t, reader, "/api/v2/workspaces/"+f.wsInP.ID+"/diagram?version="+published.ID)
	if code != http.StatusServiceUnavailable || strings.Contains(body, diagramSecret) {
		t.Errorf("replaced bytes: %d %s", code, body)
	}
}

// stalledWriter is a client that stops taking its answer.
type stalledWriter struct {
	*httptest.ResponseRecorder
	writing, resume chan struct{}
}

func (w *stalledWriter) Write(p []byte) (int, error) {
	w.writing <- struct{}{}
	<-w.resume
	return w.ResponseRecorder.Write(p)
}

// The replica's one graph slot covers reading and drawing, so a slow client leaves it free.
func TestDiagramAnswerDoesNotHoldTheSlot(t *testing.T) {
	f := setupDiagram(t)
	f.save(t, diagramState(1, 1))
	reader := f.teamToken(t, "read")
	stalled := &stalledWriter{ResponseRecorder: httptest.NewRecorder(), writing: make(chan struct{}, 4), resume: make(chan struct{})}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/workspaces/"+f.wsInP.ID+"/diagram", nil)
	req.Header.Set("Authorization", "Bearer "+reader)
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.router.ServeHTTP(stalled, req)
	}()
	defer func() {
		close(stalled.resume)
		<-done
	}()
	<-stalled.writing
	if answer, _ := f.graph(t, reader, ""); answer.Meta.Status != "ready" {
		t.Errorf("a second graph while the first client stalls: %q", answer.Meta.Status)
	}
}
