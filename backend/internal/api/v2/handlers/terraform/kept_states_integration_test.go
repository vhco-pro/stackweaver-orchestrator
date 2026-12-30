// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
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
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/crypto/testdata/legacy"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// keptStateAccess is a workspace with one kept state, the mounted kept-state routes behind the
// production authentication and the org wall, and one bearer token per kind of caller.
type keptStateAccess struct {
	*stateVersionFixture
	api     *gin.Engine
	handler *KeptStateHandler
	keys    *apikey.Service
	// kept is the kept state of the fixture's workspace, and body its bytes.
	kept *models.KeptState
	body []byte

	// owner has every permission on the workspace.
	owner string
	// reader may read the full state and not write it.
	reader   string
	readerID uuid.UUID
	// outputsOnly is a member of the organization who may read the workspace and its outputs, and
	// not its full state.
	outputsOnly string
	// otherProject is a token of the same organization, held by a plain member, scoped to another
	// project.
	otherProject string
	// narrowOfOwner are tokens whose holder has every permission and whose own scope does not reach
	// the workspace: another project's, and a team's without access to it.
	narrowOfOwner []string
	// organizationToken is the organization's own token, and sameProject a key of the owner scoped
	// to the workspace's project.
	organizationToken, sameProject string
	// outsideMember and outsideOrganization are a member's token and an organization token of
	// another organization.
	outsideMember, outsideOrganization string
}

// mountKeptStateRoutes mounts the routes under test on the group, as routes.go does, and returns
// their handler.
func mountKeptStateRoutes(f *stateVersionFixture, api *gin.RouterGroup, userAuth *auth.Service) *KeptStateHandler {
	db := f.db
	access := rbac.NewServiceWithTeams(repository.NewOrganizationRepository(db), repository.NewTeamRepository(db), repository.NewProjectRepository(db))
	h := NewKeptStateHandler(db, repository.NewWorkspaceRepository(db), userAuth, access, f.store, nil, middleware.NewDBOrgResolver(db))
	api.GET("/workspaces/:id/kept-states", h.List)
	api.GET("/kept-states/:id", h.Get)
	api.GET("/kept-states/:id/download", h.Download)
	api.DELETE("/kept-states/:id", h.Delete)
	return h
}

func setupKeptStateAccess(t *testing.T) *keptStateAccess {
	t.Helper()
	f := setupStateVersionContract(t)
	a := &keptStateAccess{stateVersionFixture: f}
	db := f.db
	var project models.Project
	if err := db.Take(&project, "id = ?", f.workspace.ProjectID).Error; err != nil {
		t.Fatal(err)
	}
	org := project.OrganizationID
	sfx := uuid.NewString()[:8]
	level := func(s string) *string { return &s }

	// Another project of the organization, a team limited to outputs, a team with read access, a
	// team without any access, and another organization with its own owner.
	elsewhere := &models.Project{ID: uuid.New(), OrganizationID: org, Name: "kept-else-" + sfx}
	limited := &models.Team{ID: uuid.New(), OrganizationID: org, Name: "kept-limited-" + sfx}
	readers := &models.Team{ID: uuid.New(), OrganizationID: org, Name: "kept-readers-" + sfx}
	unrelated := &models.Team{ID: uuid.New(), OrganizationID: org, Name: "kept-unrelated-" + sfx}
	member := &models.User{ID: uuid.New(), ZitadelSubject: "kept-lim-" + sfx, Email: "kept-lim-" + sfx + "@test.local"}
	reader := &models.User{ID: uuid.New(), ZitadelSubject: "kept-read-" + sfx, Email: "kept-read-" + sfx + "@test.local"}
	plain := &models.User{ID: uuid.New(), ZitadelSubject: "kept-plain-" + sfx, Email: "kept-plain-" + sfx + "@test.local"}
	outsideOrg := &models.Organization{ID: uuid.New(), Name: "kept-out-" + sfx}
	outsideOwners := &models.Team{ID: uuid.New(), OrganizationID: outsideOrg.ID, Name: "owners"}
	outsider := &models.User{ID: uuid.New(), ZitadelSubject: "kept-out-" + sfx, Email: "kept-out-" + sfx + "@test.local"}
	for _, row := range []any{
		elsewhere, limited, readers, unrelated, member, reader, plain, outsideOrg, outsideOwners, outsider,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org, UserID: member.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org, UserID: reader.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org, UserID: plain.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: outsideOrg.ID, UserID: outsider.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: limited.ID, UserID: member.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: readers.ID, UserID: reader.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: outsideOwners.ID, UserID: outsider.ID},
		&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: limited.ID, WorkspaceID: f.workspace.ID, Runs: level("read"), Variables: level("none"), StateVersions: level("read-outputs"), SentinelMocks: level("none")},
		&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: readers.ID, WorkspaceID: f.workspace.ID, Access: level("read")},
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	users := []uuid.UUID{member.ID, reader.ID, plain.ID, outsider.ID}
	teams := []uuid.UUID{limited.ID, readers.ID, unrelated.ID, outsideOwners.ID}
	t.Cleanup(func() {
		db.Where("user_id IN ?", append(users, f.owner.ID)).Delete(&models.APIKey{})
		db.Where("workspace_id = ?", f.workspace.ID).Delete(&models.KeptState{})
		db.Where("team_id IN ?", teams).Delete(&models.TeamWorkspaceAccess{})
		db.Where("team_id IN ?", teams).Delete(&models.TeamMember{})
		db.Where("id IN ?", teams).Delete(&models.Team{})
		db.Where("user_id IN ?", users).Delete(&models.OrganizationMember{})
		db.Unscoped().Where("id = ?", elsewhere.ID).Delete(&models.Project{})
		db.Unscoped().Where("id = ?", outsideOrg.ID).Delete(&models.Organization{})
		db.Where("id IN ?", users).Delete(&models.User{})
	})

	a.keys = apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db), repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	userToken := func(user uuid.UUID) string {
		t.Helper()
		_, bearer, err := a.keys.CreateUserToken(user, "kept-"+uuid.NewString()[:8], nil)
		if err != nil {
			t.Fatal(err)
		}
		return bearer
	}
	scoped := func(user uuid.UUID, scope string) string {
		t.Helper()
		_, bearer, err := a.keys.CreateAPIKey(user, "kept-"+uuid.NewString()[:8], []string{scope}, nil)
		if err != nil {
			t.Fatalf("a token with scope %s: %v", scope, err)
		}
		return bearer
	}
	a.owner, a.reader, a.outputsOnly, a.outsideMember = userToken(f.owner.ID), userToken(reader.ID), userToken(member.ID), userToken(outsider.ID)
	a.readerID = reader.ID
	a.otherProject = scoped(plain.ID, "project:"+elsewhere.ID.String()+":admin")
	a.narrowOfOwner = []string{
		scoped(f.owner.ID, "project:"+elsewhere.ID.String()+":admin"),
		scoped(f.owner.ID, "team:"+unrelated.ID.String()+":admin"),
	}
	a.sameProject = scoped(f.owner.ID, "project:"+project.ID.String()+":admin")
	_, organizationToken, err := a.keys.CreateOrganizationToken(f.owner.ID, org, nil)
	if err != nil {
		t.Fatal(err)
	}
	a.organizationToken = organizationToken
	_, outsideToken, err := a.keys.CreateOrganizationToken(outsider.ID, outsideOrg.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	a.outsideOrganization = outsideToken

	userAuth := auth.NewService(repository.NewUserRepository(db))
	userAuth.SetAPIKeyService(a.keys)
	a.api = gin.New()
	a.handler = mountKeptStateRoutes(f, a.api.Group("/api/v2", userAuth.AuthenticateMiddleware(), middleware.OrgResolutionWall(middleware.NewDBOrgResolver(db))), userAuth)
	return a
}

// keep stores a kept state of the fixture's workspace as the upload route leaves it: its parts in
// object storage and a kept row. The fixture has no encryption key, so the parts are not sealed.
func (a *keptStateAccess) keep(t *testing.T, org uuid.UUID) {
	t.Helper()
	a.keepBody(t, org, []byte(`{"version":4,"serial":7,"lineage":"kept-`+uuid.NewString()+`"}`))
}

func (a *keptStateAccess) keepBody(t *testing.T, org uuid.UUID, body []byte) {
	t.Helper()
	a.body = body
	sum := sha256.Sum256(a.body)
	// The apply attempt the state belongs to, open, as the upload route requires. It goes with its run.
	attempt := &models.ApplyAttempt{
		ID: uuid.New(), RunID: a.runID, Attempt: 1, WorkspaceID: a.workspace.ID, OrganizationID: org, LauncherID: uuid.New(),
		StateDeadline: time.Now().Add(time.Hour),
	}
	if err := a.db.Create(attempt).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.db.Where("id = ?", attempt.ID).Delete(&models.ApplyAttempt{}) })
	states := repository.NewKeptStateRepository(a.db)
	row, _, err := states.Begin(t.Context(), &models.KeptState{
		WorkspaceID: a.workspace.ID, OrganizationID: org, RunID: a.runID, Attempt: 1, Digest: sum[:], Reason: runnercontract.ErrorCodeStateSuperseded,
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Two parts, so a download has an order to keep.
	half := len(a.body) / 2
	for part, data := range [][]byte{a.body[:half], a.body[half:]} {
		if err := a.store.Put(t.Context(), models.KeptStatePartKey(a.workspace.ID, row.ID, part), data); err != nil {
			t.Fatal(err)
		}
	}
	if a.kept, err = states.MarkKept(t.Context(), row.ID, int64(len(a.body)), 2, false, nil); err != nil {
		t.Fatal(err)
	}
}

func (a *keptStateAccess) organization(t *testing.T) uuid.UUID {
	t.Helper()
	var project models.Project
	if err := a.db.Take(&project, "id = ?", a.workspace.ProjectID).Error; err != nil {
		t.Fatal(err)
	}
	return project.OrganizationID
}

func (a *keptStateAccess) request(t *testing.T, bearer, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, "/api/v2"+path, nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	rec := httptest.NewRecorder()
	a.api.ServeHTTP(rec, req)
	return rec
}

// sameAnswer fails unless got is, byte for byte, the answer want: its status, its body and its
// content type.
func sameAnswer(t *testing.T, who string, got, want *httptest.ResponseRecorder) {
	t.Helper()
	if got.Code != want.Code || !bytes.Equal(got.Body.Bytes(), want.Body.Bytes()) || got.Header().Get("Content-Type") != want.Header().Get("Content-Type") {
		t.Errorf("%s: %d %s, want the answer for a kept state that does not exist: %d %s", who, got.Code, got.Body.String(), want.Code, want.Body.String())
	}
}

// A caller who may not read, or delete, a kept state gets the answer an unknown ID gets, on each of
// the three routes that name one, so nobody without the permission can tell that one exists (AC-06).
func TestKeptStates_WithoutThePermissionAKeptStateDoesNotExist(t *testing.T) {
	a := setupKeptStateAccess(t)
	a.keep(t, a.organization(t))
	id := a.kept.ID.String()
	routes := []struct{ method, suffix string }{
		{http.MethodGet, ""}, {http.MethodGet, "/download"}, {http.MethodDelete, ""},
	}
	callers := map[string]string{
		"a token of the same organization scoped to another project": a.otherProject,
		"an administrator's token scoped to another project":         a.narrowOfOwner[0],
		"an administrator's token scoped to an unrelated team":       a.narrowOfOwner[1],
		"a member of another organization":                           a.outsideMember,
		"another organization's token":                               a.outsideOrganization,
		"a member without full state access":                         a.outputsOnly,
	}
	for _, route := range routes {
		unknown := a.request(t, a.owner, route.method, "/kept-states/"+uuid.NewString()+route.suffix)
		if unknown.Code != http.StatusNotFound {
			t.Fatalf("%s /kept-states/<unknown>%s as the owner: %d %s, want 404", route.method, route.suffix, unknown.Code, unknown.Body.String())
		}
		for who, bearer := range callers {
			sameAnswer(t, route.method+" "+route.suffix+" as "+who, a.request(t, bearer, route.method, "/kept-states/"+id+route.suffix), unknown)
		}
		// Not an ID at all is no different from an unknown one.
		sameAnswer(t, route.method+" "+route.suffix+" for a name that is no ID", a.request(t, a.owner, route.method, "/kept-states/not-an-id"+route.suffix), unknown)
	}
	// A person who may read the full state and not write it cannot delete, and is told no more.
	unknownDelete := a.request(t, a.reader, http.MethodDelete, "/kept-states/"+uuid.NewString())
	sameAnswer(t, "DELETE as a reader of the full state", a.request(t, a.reader, http.MethodDelete, "/kept-states/"+id), unknownDelete)

	// Tokens whose scope does reach the workspace read it: the organization's own token, and a key
	// scoped to the workspace's project.
	for who, bearer := range map[string]string{"the organization's token": a.organizationToken, "a key scoped to the workspace's project": a.sameProject} {
		if rec := a.request(t, bearer, http.MethodGet, "/kept-states/"+id); rec.Code != http.StatusOK || keptStateID(t, rec) != id {
			t.Errorf("reading the kept state with %s: %d %s, want 200 and its ID", who, rec.Code, rec.Body.String())
		}
	}
	// None of that removed it, and those who may read it get it: without this, a route that is not
	// there at all would pass everything above.
	if rec := a.request(t, a.reader, http.MethodGet, "/kept-states/"+id); rec.Code != http.StatusOK || keptStateID(t, rec) != id {
		t.Errorf("reading the kept state as a reader of the full state: %d %s, want 200 and its ID", rec.Code, rec.Body.String())
	}
	rec := a.request(t, a.owner, http.MethodGet, "/kept-states/"+id+"/download")
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), a.body) {
		t.Errorf("downloading the kept state as the owner: %d with %d bytes, want 200 and the %d bytes that were kept", rec.Code, rec.Body.Len(), len(a.body))
	}
	if got := rec.Header().Get("Cache-Control"); got != "private, no-store" {
		t.Errorf("the download's Cache-Control is %q, want private, no-store", got)
	}
	if rec := a.request(t, a.owner, http.MethodDelete, "/kept-states/"+id); rec.Code != http.StatusNoContent {
		t.Errorf("deleting the kept state as the owner: %d %s, want 204", rec.Code, rec.Body.String())
	}
	if _, err := repository.NewKeptStateRepository(a.db).GetKept(t.Context(), a.kept.ID); err == nil {
		t.Error("the kept state is still kept after its owner deleted it")
	}
	// A second deletion finds nothing, like a deletion of an unknown ID.
	sameAnswer(t, "deleting a deleted kept state", a.request(t, a.owner, http.MethodDelete, "/kept-states/"+id), a.request(t, a.owner, http.MethodDelete, "/kept-states/"+uuid.NewString()))
	gone := a.request(t, a.owner, http.MethodGet, "/kept-states/"+id)
	sameAnswer(t, "reading a deleted kept state", gone, a.request(t, a.owner, http.MethodGet, "/kept-states/"+uuid.NewString()))
}

// A deleted workspace's kept states are answered to nobody, whether the workspace or its organization
// was deleted. A restore gives them back to those who may read them, and to nobody else.
func TestKeptStates_OfADeletedParentAreAnsweredToNobody(t *testing.T) {
	for _, parent := range []string{"workspace", "organization"} {
		t.Run(parent, func(t *testing.T) {
			a := setupKeptStateAccess(t)
			org := a.organization(t)
			a.keep(t, org)
			id := a.kept.ID.String()
			if err := a.db.Model(&models.Run{}).Where("workspace_id = ?", a.workspace.ID).Update("status", models.RunStatusCancelled).Error; err != nil {
				t.Fatal(err)
			}
			workspaces, organizations := repository.NewWorkspaceRepository(a.db), repository.NewOrganizationRepository(a.db)
			var removed bool
			var err error
			if parent == "workspace" {
				removed, err = workspaces.Tombstone(a.workspace.ID, a.stateVersionFixture.owner.ID)
			} else {
				removed, err = organizations.Tombstone(org, a.stateVersionFixture.owner.ID)
			}
			if err != nil || !removed {
				t.Fatalf("deleting the %s = %t, %v", parent, removed, err)
			}
			callers := map[string]string{
				"the owner": a.owner, "a reader of the full state": a.reader,
				"a member of another organization": a.outsideMember, "another organization's token": a.outsideOrganization,
			}
			for who, bearer := range callers {
				for _, route := range []struct{ method, suffix string }{{http.MethodGet, ""}, {http.MethodGet, "/download"}, {http.MethodDelete, ""}} {
					unknown := a.request(t, bearer, route.method, "/kept-states/"+uuid.NewString()+route.suffix)
					sameAnswer(t, route.method+" "+route.suffix+" as "+who, a.request(t, bearer, route.method, "/kept-states/"+id+route.suffix), unknown)
				}
				if rec := a.request(t, bearer, http.MethodGet, "/workspaces/"+a.workspace.ID+"/kept-states"); rec.Code < 400 || bytes.Contains(rec.Body.Bytes(), []byte(id)) {
					t.Errorf("listing as %s: %d %s, want a refusal that does not name the kept state", who, rec.Code, rec.Body.String())
				}
			}

			if parent == "workspace" {
				err = workspaces.Restore(a.workspace.ID, a.stateVersionFixture.owner.ID, repository.RestoreOptions{})
			} else {
				err = organizations.Restore(org, a.stateVersionFixture.owner.ID)
			}
			if err != nil {
				t.Fatalf("restoring the %s: %v", parent, err)
			}
			rec := a.request(t, a.owner, http.MethodGet, "/kept-states/"+id+"/download")
			if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), a.body) {
				t.Errorf("downloading after the restore as the owner: %d with %d bytes, want 200 and the state that was kept", rec.Code, rec.Body.Len())
			}
			for _, who := range []string{"a member of another organization", "another organization's token"} {
				unknown := a.request(t, callers[who], http.MethodGet, "/kept-states/"+uuid.NewString())
				sameAnswer(t, "after the restore as "+who, a.request(t, callers[who], http.MethodGet, "/kept-states/"+id), unknown)
			}
		})
	}
}

// A kept state is the last record of what its apply created, so a safe delete of its workspace is
// refused, and the refusal says why and where to delete the kept state. A force delete is not held up.
func TestSafeDelete_NamesTheKeptStateThatPreventsIt(t *testing.T) {
	f := setupWorkspaceByIDAuthzFixture(t)
	kept := &models.KeptState{
		ID: uuid.New(), WorkspaceID: f.workspaceID, OrganizationID: f.org.ID, RunID: "run-kept" + uuid.NewString()[:8], Attempt: 1,
		Digest: make([]byte, sha256.Size), Reason: runnercontract.ErrorCodeStateHeld, Status: models.KeptStateKept, KeptAt: new(time.Now()),
	}
	if err := f.db.Create(kept).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.KeptState{}, "id = ?", kept.ID) })
	safe := "/workspaces/" + f.workspaceID + "/actions/safe-delete"
	rec := wsAuthzRecord(t, f, http.MethodPost, safe, "", f.owner.ID)
	for _, part := range []string{kept.RunID, "left a state that did not become", "Kept states", "States tab"} {
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), part) {
			t.Fatalf("safe delete with a kept state: %d %s, want 409 that says %q", rec.Code, rec.Body.String(), part)
		}
	}
	if err := repository.NewKeptStateRepository(f.db).MarkDeleting(t.Context(), kept.ID); err != nil {
		t.Fatal(err)
	}
	if code := wsAuthzReq(t, f, http.MethodPost, safe, "", f.owner.ID); code != http.StatusNoContent {
		t.Errorf("safe delete once the kept state is deleted: %d, want 204", code)
	}
}

// An apply that ended without its executor's report is settled only by a force delete, so the refusal
// names its run and says who may force. The prefix makes the web UI offer the force delete, and the
// provider retries a refusal that says "being processed", so neither refusal says that.
func TestSafeDelete_NamesTheApplyWithAnUnknownOutcome(t *testing.T) {
	now := time.Now()
	for name, tc := range map[string]struct {
		stoppedAt *time.Time
		says      []string
		saysNot   string
	}{
		"it stopped":                {&now, []string{"Workspace is not safe to delete because ", "ended without reporting", "force delete the workspace", "organization owner"}, "Wait until"},
		"its stop is not confirmed": {nil, []string{"has not confirmed that it stopped", "Wait until it has", "If it does not", "make sure that nothing of the apply still runs"}, "ended"},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupWorkspaceByIDAuthzFixture(t)
			run := &models.Run{WorkspaceID: f.workspaceID, CreatedBy: &f.owner.ID, Status: models.RunStatusCancelled, Operation: models.RunOperationPlanAndApply, ClaimedPhase: "apply", Attempt: 1, ApplyStartedAt: &now, CompletedAt: &now}
			if err := f.db.Create(run).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Unscoped().Delete(&models.Run{}, "id = ?", run.ID) })
			if err := f.db.Create(&models.ApplyAttempt{
				ID: uuid.New(), RunID: run.ID, Attempt: 1, WorkspaceID: f.workspaceID, OrganizationID: f.org.ID, LauncherID: uuid.New(), StateDeadline: now.Add(-time.Hour), StoppedAt: tc.stoppedAt,
			}).Error; err != nil {
				t.Fatal(err)
			}
			rec := wsAuthzRecord(t, f, http.MethodPost, "/workspaces/"+f.workspaceID+"/actions/safe-delete", "", f.owner.ID)
			for _, part := range append(tc.says, run.ID) {
				if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), part) {
					t.Fatalf("safe delete after an apply without a report: %d %s, want 409 that says %q", rec.Code, rec.Body.String(), part)
				}
			}
			for _, word := range []string{"being processed", "locked", tc.saysNot} {
				if strings.Contains(rec.Body.String(), word) {
					t.Errorf("the refusal says %q: %s", word, rec.Body.String())
				}
			}
			if code := wsAuthzReq(t, f, http.MethodDelete, "/workspaces/"+f.workspaceID+"?force=true", "", f.owner.ID); code != http.StatusNoContent {
				t.Errorf("force delete by the owner: %d, want 204", code)
			}
		})
	}
}

// keptStateID is the ID of the kept state a read answered with.
func keptStateID(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var doc struct {
		Data struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || doc.Data.Type != "kept-states" {
		return ""
	}
	return doc.Data.ID
}

// The list of a workspace's kept states answers a caller who may not read the full state the same
// whether the workspace has kept states or not (AC-06).
func TestKeptStates_TheListSaysNothingWithoutFullStateRead(t *testing.T) {
	a := setupKeptStateAccess(t)
	path := "/workspaces/" + a.workspace.ID + "/kept-states"
	listed := func(rec *httptest.ResponseRecorder) []string {
		var doc struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &doc)
		ids := make([]string, 0, len(doc.Data))
		for _, row := range doc.Data {
			ids = append(ids, row.ID)
		}
		return ids
	}
	callers := map[string]string{
		"a member without full state access":                         a.outputsOnly,
		"a token of the same organization scoped to another project": a.otherProject,
		"an administrator's token scoped to another project":         a.narrowOfOwner[0],
		"an administrator's token scoped to an unrelated team":       a.narrowOfOwner[1],
	}
	before := make(map[string]*httptest.ResponseRecorder, len(callers))
	for who, bearer := range callers {
		before[who] = a.request(t, bearer, http.MethodGet, path)
	}
	if rec := a.request(t, a.reader, http.MethodGet, path); rec.Code != http.StatusOK || len(listed(rec)) != 0 {
		t.Fatalf("the list of a workspace without kept states, as a reader of the full state: %d %s, want 200 and none", rec.Code, rec.Body.String())
	}

	a.keep(t, a.organization(t))
	for who, bearer := range callers {
		got := a.request(t, bearer, http.MethodGet, path)
		if got.Code != before[who].Code || !bytes.Equal(got.Body.Bytes(), before[who].Body.Bytes()) {
			t.Errorf("%s: %d %s once the workspace has a kept state, and %d %s before", who, got.Code, got.Body.String(), before[who].Code, before[who].Body.String())
		}
		if got.Code == http.StatusOK {
			t.Errorf("%s: the list answered 200 %s, want a refusal", who, got.Body.String())
		}
	}
	rec := a.request(t, a.reader, http.MethodGet, path)
	if ids := listed(rec); rec.Code != http.StatusOK || len(ids) != 1 || ids[0] != a.kept.ID.String() {
		t.Errorf("the list as a reader of the full state: %d %s, want 200 and the kept state", rec.Code, rec.Body.String())
	}
	// Another organization is stopped by the wall, as on the workspace's other routes.
	for who, bearer := range map[string]string{"a member of another organization": a.outsideMember, "another organization's token": a.outsideOrganization} {
		if got := a.request(t, bearer, http.MethodGet, path); got.Code == http.StatusOK {
			t.Errorf("%s: the list answered 200 %s", who, got.Body.String())
		}
	}
}

// recordedEvents is an audit recorder that keeps what it was given.
type recordedEvents struct {
	coreaudit.Recorder
	events []coreaudit.Event
	err    error // answered to every write when set
}

func (r *recordedEvents) Record(_ context.Context, ev coreaudit.Event) error {
	if r.err != nil {
		return r.err
	}
	r.events = append(r.events, ev)
	return nil
}

func (r *recordedEvents) WithTx(*gorm.DB) coreaudit.Recorder { return r }

// A kept state is not downloaded or deleted without its audit event: when the event cannot be
// written, a download ends before its first byte and a deletion does not happen (AC-06, AC-07).
func TestKeptStates_NothingLeavesWithoutItsAuditEvent(t *testing.T) {
	a := setupKeptStateAccess(t)
	a.keep(t, a.organization(t))
	a.handler.recorder = &recordedEvents{err: errors.New("test: the audit log takes no event")}
	path := "/kept-states/" + a.kept.ID.String()

	if rec := a.request(t, a.owner, http.MethodGet, path+"/download"); rec.Code != http.StatusInternalServerError || bytes.Contains(rec.Body.Bytes(), a.body[:16]) {
		t.Errorf("a download without its audit event: %d with %d bytes, want 500 and none of the state", rec.Code, rec.Body.Len())
	}
	if rec := a.request(t, a.owner, http.MethodDelete, path); rec.Code != http.StatusInternalServerError {
		t.Errorf("a deletion without its audit event: %d, want 500", rec.Code)
	}
	if rec := a.request(t, a.owner, http.MethodGet, path); rec.Code != http.StatusOK {
		t.Errorf("the kept state after a deletion that failed: %d, want it still there", rec.Code)
	}
}

// The permission to delete is checked in the workspace's project. When the workspace moves to
// another project after that check, the deletion is refused: nobody checked it there (AC-06).
func TestKeptStates_ADeletionDoesNotFollowAMovedWorkspace(t *testing.T) {
	a := setupKeptStateAccess(t)
	org := a.organization(t)
	a.keep(t, org)
	other := &models.Project{ID: uuid.New(), OrganizationID: org, Name: "kept-moved-" + uuid.NewString()[:8]}
	if err := a.db.Create(other).Error; err != nil {
		t.Fatal(err)
	}
	home := a.workspace.ProjectID
	outside := a.db.Session(&gorm.Session{NewDB: true, SkipHooks: true})
	moveTo := func(project uuid.UUID) {
		if err := outside.Exec("UPDATE workspaces SET project_id = ? WHERE id = ?", project, a.workspace.ID).Error; err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() {
		moveTo(home)
		a.db.Unscoped().Delete(&models.Project{}, "id = ?", other.ID)
	})

	// The move lands on the first statement after the permission check: the guard's lock, or the
	// second read of the kept state.
	var moved atomic.Bool
	var reads atomic.Int32
	move := func() {
		if moved.CompareAndSwap(false, true) {
			moveTo(other.ID)
		}
	}
	const name = "test:move-after-check"
	if err := a.db.Callback().Raw().Before("gorm:raw").Register(name, func(tx *gorm.DB) {
		if strings.Contains(tx.Statement.SQL.String(), "pg_advisory_xact_lock") {
			move()
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.db.Callback().Query().Before("gorm:query").Register(name, func(tx *gorm.DB) {
		if _, ok := tx.Statement.Dest.(*models.KeptState); ok && reads.Add(1) == 2 {
			move()
		}
	}); err != nil {
		t.Fatal(err)
	}
	rec := a.request(t, a.owner, http.MethodDelete, "/kept-states/"+a.kept.ID.String())
	if err := errors.Join(a.db.Callback().Raw().Remove(name), a.db.Callback().Query().Remove(name)); err != nil {
		t.Fatal(err)
	}
	if !moved.Load() {
		t.Fatal("the workspace was not moved during the deletion")
	}
	if rec.Code != http.StatusNotFound {
		t.Errorf("a deletion whose workspace moved after the check: %d, want 404", rec.Code)
	}
	var row models.KeptState
	if err := a.db.Take(&row, "id = ?", a.kept.ID).Error; err != nil || row.Status != models.KeptStateKept {
		t.Errorf("the kept state is %q (%v), want it still kept", row.Status, err)
	}
}

// A download is the bytes that were kept or it is not a complete file: a changed part, two parts
// swapped and a missing part each end it short of the length it announced (AC-07).
func TestKeptStates_ADownloadIsTheKeptBytesOrBreaks(t *testing.T) {
	a := setupKeptStateAccess(t)
	a.keep(t, a.organization(t))
	path := "/kept-states/" + a.kept.ID.String() + "/download"
	key := func(part int) string { return models.KeptStatePartKey(a.workspace.ID, a.kept.ID, part) }
	part := func(n int) []byte {
		t.Helper()
		data, err := a.store.Get(t.Context(), key(n))
		if err != nil {
			t.Fatal(err)
		}
		return bytes.Clone(data)
	}
	put := func(n int, data []byte) {
		t.Helper()
		if err := a.store.Put(t.Context(), key(n), data); err != nil {
			t.Fatal(err)
		}
	}
	first, second := part(0), part(1)
	broken := func(what string) {
		t.Helper()
		rec := a.request(t, a.owner, http.MethodGet, path)
		announced := rec.Header().Get("Content-Length")
		length, _ := strconv.Atoi(announced)
		short := rec.Code == http.StatusOK && announced != "" && rec.Body.Len() < length
		failed := rec.Code == http.StatusInternalServerError
		if !short && !failed {
			t.Errorf("%s: the download answered %d with %d bytes of an announced %q, want 500 or an answer that ends short of its length", what, rec.Code, rec.Body.Len(), announced)
		}
	}

	changed := bytes.Clone(second)
	changed[0] ^= 0xff
	put(1, changed)
	broken("a changed part")

	put(0, second)
	put(1, first)
	broken("two parts swapped")

	put(0, first)
	if err := a.store.Delete(t.Context(), key(1)); err != nil {
		t.Fatal(err)
	}
	broken("a missing part")

	put(1, second)
	rec := a.request(t, a.owner, http.MethodGet, path)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), a.body) || rec.Header().Get("Content-Length") != strconv.Itoa(len(a.body)) {
		t.Errorf("the download of the restored parts: %d with %d bytes, want 200 and the %d bytes that were kept", rec.Code, rec.Body.Len(), len(a.body))
	}
}

func TestKeptStates_LegacyPartOpensWithTheHeldKey(t *testing.T) {
	a := setupKeptStateAccess(t)
	value := legacy.Values(t)["kept state parts"]
	keyring := legacy.Keyring(t)
	second := bytes.Repeat([]byte{' '}, len(value.Plaintext))
	a.keepBody(t, a.organization(t), append([]byte(value.Plaintext), second...))
	a.handler.crypto = keyring
	current, err := keyring.EncryptAtRest(second)
	if err != nil {
		t.Fatal("sealing the second part of the fixture")
	}
	for part, data := range [][]byte{[]byte(value.Ciphertext), current} {
		key := models.KeptStatePartKey(a.workspace.ID, a.kept.ID, part)
		if err := a.store.Put(t.Context(), key, data); err != nil {
			t.Fatal("storing the kept state part")
		}
	}
	reply := a.request(t, a.owner, http.MethodGet, "/kept-states/"+a.kept.ID.String()+"/download")
	if reply.Code != http.StatusOK || !bytes.Equal(reply.Body.Bytes(), a.body) {
		t.Fatalf("the legacy part did not download unchanged, status %d, length %d", reply.Code, reply.Body.Len())
	}
}

func TestKeptStates_WrongEncryptionKey(t *testing.T) {
	a := setupKeptStateAccess(t)
	a.keep(t, a.organization(t))
	oldKey, err := crypto.NewCryptoService([]byte(strings.Repeat("a", 32)))
	if err != nil {
		t.Fatal(err)
	}
	a.handler.crypto, err = crypto.NewCryptoService([]byte(strings.Repeat("b", 32)))
	if err != nil {
		t.Fatal(err)
	}
	key := models.KeptStatePartKey(a.workspace.ID, a.kept.ID, 0)
	part, err := a.store.Get(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := oldKey.EncryptAtRest(part)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.Put(t.Context(), key, sealed); err != nil {
		t.Fatal(err)
	}
	rec := a.request(t, a.owner, http.MethodGet, "/kept-states/"+a.kept.ID.String()+"/download")
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "ENCRYPTION_KEY") {
		t.Errorf("kept state returned %d %s, want 409 with key guidance", rec.Code, rec.Body.String())
	}
}

// A download and a deletion of a kept state are written to the audit log with the caller, and a
// refused request writes nothing (AC-06, AC-07).
func TestKeptStates_DownloadsAndDeletionsAreAudited(t *testing.T) {
	a := setupKeptStateAccess(t)
	a.keep(t, a.organization(t))
	events := &recordedEvents{}
	a.handler.recorder = events
	id := a.kept.ID.String()

	for _, bearer := range []string{a.outputsOnly, a.otherProject, a.outsideOrganization} {
		a.request(t, bearer, http.MethodGet, "/kept-states/"+id+"/download")
		a.request(t, bearer, http.MethodDelete, "/kept-states/"+id)
	}
	a.request(t, a.reader, http.MethodDelete, "/kept-states/"+id)
	if len(events.events) != 0 {
		t.Fatalf("%d audit events after refused requests, want none: %+v", len(events.events), events.events)
	}

	if rec := a.request(t, a.reader, http.MethodGet, "/kept-states/"+id+"/download"); rec.Code != http.StatusOK {
		t.Fatalf("the reader's download: %d", rec.Code)
	}
	if rec := a.request(t, a.owner, http.MethodDelete, "/kept-states/"+id); rec.Code != http.StatusNoContent {
		t.Fatalf("the owner's deletion: %d", rec.Code)
	}
	if len(events.events) != 2 {
		t.Fatalf("%d audit events, want the download and the deletion", len(events.events))
	}
	org := a.organization(t)
	for i, want := range []struct {
		action string
		user   uuid.UUID
	}{{"download", a.readerID}, {"delete", a.stateVersionFixture.owner.ID}} {
		ev := events.events[i]
		if ev.Action != want.action || ev.ResourceType != "kept_state" || ev.ResourceRef == nil || *ev.ResourceRef != id {
			t.Errorf("event %d is %s of %s %v, want %s of kept_state %s", i, ev.Action, ev.ResourceType, ev.ResourceRef, want.action, id)
		}
		if ev.Meta.UserID == nil || *ev.Meta.UserID != want.user || ev.Meta.TokenID == nil {
			t.Errorf("event %d names user %v and token %v, want user %s and the token used", i, ev.Meta.UserID, ev.Meta.TokenID, want.user)
		}
		if ev.OrganizationID == nil || *ev.OrganizationID != org || ev.Details["workspace_id"] != a.workspace.ID || ev.Details["run_id"] != a.runID {
			t.Errorf("event %d is for organization %v with %v, want the kept state's organization, workspace and run", i, ev.OrganizationID, ev.Details)
		}
	}
}

// Downloads have their own room, two per organization in one API process: a third is told to come
// back, and is served once one ended.
func TestKeptStates_DownloadsHaveTheirOwnRoom(t *testing.T) {
	a := setupKeptStateAccess(t)
	org := a.organization(t)
	a.keep(t, org)
	path := "/kept-states/" + a.kept.ID.String() + "/download"
	first, err := a.handler.downloads.Acquire(org)
	if err != nil {
		t.Fatal(err)
	}
	second, err := a.handler.downloads.Acquire(org)
	if err != nil {
		t.Fatal(err)
	}
	rec := a.request(t, a.owner, http.MethodGet, path)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Errorf("a third download of the organization: %d %s, want 503 with a time to come back", rec.Code, rec.Body.String())
	}
	first()
	second()
	if rec := a.request(t, a.owner, http.MethodGet, path); rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), a.body) {
		t.Errorf("the download after the others ended: %d with %d bytes, want 200 and the kept bytes", rec.Code, rec.Body.Len())
	}
}

// stalledReads is a store whose reads never answer: they end when their context does.
type stalledReads struct {
	storage.Client
	stall atomic.Bool
}

func (s *stalledReads) Get(ctx context.Context, key string) ([]byte, error) {
	if s.stall.Load() {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return s.Client.Get(ctx, key)
}

// A download whose storage read never answers ends with the download's time and gives its room
// back: the time bounds the reads, not only the writes to the client.
func TestKeptStates_ADownloadWhoseStorageStallsEndsInItsTime(t *testing.T) {
	a := setupKeptStateAccess(t)
	a.keep(t, a.organization(t))
	path := "/kept-states/" + a.kept.ID.String() + "/download"
	store := &stalledReads{Client: a.handler.storageClient}
	a.handler.storageClient = store
	keptStateDownloadTime = 300 * time.Millisecond
	t.Cleanup(func() { keptStateDownloadTime = models.KeptStateUploadTime })

	store.stall.Store(true)
	done := make(chan int, 1)
	go func() { done <- a.request(t, a.owner, http.MethodGet, path).Code }()
	select {
	case code := <-done:
		if code != http.StatusInternalServerError {
			t.Errorf("the stalled download answered %d, want 500", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the download was still waiting for storage long after its time")
	}
	store.stall.Store(false)
	if rec := a.request(t, a.owner, http.MethodGet, path); rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), a.body) {
		t.Errorf("the download after the stalled one: %d with %d bytes, want 200 and the kept bytes", rec.Code, rec.Body.Len())
	}
}
