// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The launch-pools read (#1376) tells someone who may launch in a project which pools a launch there
// may use and which one it takes by default: the organization's hosted pool and every customer pool
// that lets the project use it, never a pool of another organization or one that does not. For an
// inventory it answers for the project a Run Command on that inventory runs under, which for an
// organization-scoped inventory is the organization's default project. It needs launch,
// ad hoc or template permission in the project, not pool management.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run 'TestLaunchPools'

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

type launchPoolsDoc struct {
	Data []struct {
		ID         string `json:"id"`
		Type       string `json:"type"`
		Attributes struct {
			Name    string `json:"name"`
			Kind    string `json:"kind"`
			Default bool   `json:"default"`
		} `json:"attributes"`
	} `json:"data"`
	Meta struct {
		DefaultSource string `json:"default-source"`
	} `json:"meta"`
}

func (f *launchPolicyFixture) mountLaunchPools(t *testing.T) {
	t.Helper()
	h := NewLaunchPoolsHandler(f.db,
		auth.NewService(repository.NewUserRepository(f.db)),
		rbac.NewServiceWithTeams(repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)))
	f.router.GET("/api/v2/projects/:id/ansible/launch-pools", h.ForProject)
	f.router.GET("/api/v2/ansible/inventories/:id/launch-pools", h.ForInventory)
}

func (f *launchPolicyFixture) launchPools(t *testing.T, path string, as uuid.UUID) (int, launchPoolsDoc, []byte) {
	t.Helper()
	code, body := storedAsSentCall(t, f.router, http.MethodGet, path, as, "")
	var doc launchPoolsDoc
	if code == http.StatusOK {
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatalf("decoding %s: %v", body, err)
		}
	}
	return code, doc, body
}

func ids(doc launchPoolsDoc) []string {
	out := make([]string, 0, len(doc.Data))
	for _, d := range doc.Data {
		out = append(out, d.ID)
	}
	return out
}

func defaultOf(doc launchPoolsDoc) string {
	for _, d := range doc.Data {
		if d.Attributes.Default {
			return d.ID
		}
	}
	return ""
}

func TestLaunchPools_ListsThePoolsAProjectMayUse(t *testing.T) {
	f := setupLaunchPolicy(t)
	f.mountLaunchPools(t)

	code, doc, body := f.launchPools(t, "/api/v2/projects/"+f.project+"/ansible/launch-pools", f.member)
	if code != http.StatusOK {
		t.Fatalf("a project member with launch permission: %d %s, want 200", code, body)
	}
	got := ids(doc)
	for _, want := range []string{f.hosted.String(), f.poolOK.ID.String(), f.poolAlt.ID.String()} {
		if !slices.Contains(got, want) {
			t.Errorf("the list %v lacks %s", got, want)
		}
	}
	for _, never := range []string{f.poolNo.ID.String(), f.otherPool} {
		if slices.Contains(got, never) {
			t.Errorf("the list %v names %s, which the project may not use", got, never)
		}
	}
	if defaultOf(doc) != f.poolOK.ID.String() || doc.Meta.DefaultSource != string(models.AgentPoolSourceProject) {
		t.Errorf("default %s from %q, want the project's default %s from %q", defaultOf(doc), doc.Meta.DefaultSource, f.poolOK.ID, models.AgentPoolSourceProject)
	}
	for _, d := range doc.Data {
		if d.Type != "ansible-launch-pools" || (d.ID == f.hosted.String()) != (d.Attributes.Kind == models.AgentPoolKindHosted) {
			t.Errorf("entry %+v: want type ansible-launch-pools and kind hosted only for the hosted pool", d)
		}
	}
}

func TestLaunchPools_OrganizationScopedInventory(t *testing.T) {
	f := setupLaunchPolicy(t)
	f.mountLaunchPools(t)
	defaultProject := &models.Project{ID: uuid.New(), OrganizationID: f.org, Name: "renamed"}
	if err := repository.NewProjectRepository(f.db).Create(defaultProject); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Exec("DELETE FROM agent_pool_allowed_projects WHERE project_id = ?", defaultProject.ID)
		f.db.Where("project_id = ?", defaultProject.ID).Delete(&models.TeamProjectAccess{})
		f.db.Where("id = ?", defaultProject.ID).Delete(&models.Project{})
	})
	f.allow(t, f.poolAlt, defaultProject.ID)
	f.setProjectDefault(t, defaultProject.ID, f.poolAlt, nil)
	// The member may run commands in the default project too.
	var team models.TeamProjectAccess
	if err := f.db.Where("project_id = ?", f.projectID).First(&team).Error; err != nil {
		t.Fatal(err)
	}
	admin := "admin"
	if err := f.db.Create(&models.TeamProjectAccess{ID: uuid.New(), TeamID: team.TeamID, ProjectID: defaultProject.ID, Access: &admin}).Error; err != nil {
		t.Fatal(err)
	}

	code, doc, body := f.launchPools(t, "/api/v2/ansible/inventories/"+f.inventory.String()+"/launch-pools", f.member)
	if code != http.StatusOK {
		t.Fatalf("an organization-scoped inventory: %d %s, want 200", code, body)
	}
	got := ids(doc)
	if !slices.Contains(got, f.poolAlt.ID.String()) || slices.Contains(got, f.poolOK.ID.String()) || !slices.Contains(got, f.hosted.String()) {
		t.Errorf("the default project's list is %v, want the hosted pool and %s, not %s", got, f.poolAlt.ID, f.poolOK.ID)
	}
	if defaultOf(doc) != f.poolAlt.ID.String() || doc.Meta.DefaultSource != string(models.AgentPoolSourceProject) {
		t.Errorf("default %s from %q, want the default project's %s from %q", defaultOf(doc), doc.Meta.DefaultSource, f.poolAlt.ID, models.AgentPoolSourceProject)
	}
}

func TestLaunchPools_NeedsLaunchPermissionNotPoolManagement(t *testing.T) {
	f := setupLaunchPolicy(t)
	f.mountLaunchPools(t)

	// A user who may launch in the project through a team that is not the owners team, so they
	// do not manage the organization's agent pools.
	sfx := uuid.NewString()[:8]
	executor := &models.User{ID: uuid.New(), ZitadelSubject: "lpools-exec-" + sfx, Email: "lpools-exec-" + sfx + "@test.local"}
	team := &models.Team{ID: uuid.New(), OrganizationID: f.org, Name: "lpools-exec-" + sfx}
	write := "write"
	rows := []any{
		executor, team,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org, UserID: executor.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: executor.ID},
		&models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: f.projectID, Access: &write},
	}
	for _, row := range rows {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamProjectAccess{})
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamMember{})
		f.db.Where("user_id = ?", executor.ID).Delete(&models.OrganizationMember{})
		f.db.Where("id = ?", team.ID).Delete(&models.Team{})
		f.db.Where("id = ?", executor.ID).Delete(&models.User{})
	})
	if ok, err := rbac.NewServiceWithTeams(repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)).
		CheckOrgManageAgentPools(t.Context(), executor.ID, f.org); err != nil || ok {
		t.Fatalf("the executor manages agent pools (%v, %v); the test needs one who does not", ok, err)
	}
	if code, doc, body := f.launchPools(t, "/api/v2/projects/"+f.project+"/ansible/launch-pools", executor.ID); code != http.StatusOK || !slices.Contains(ids(doc), f.poolOK.ID.String()) {
		t.Errorf("a user who may launch but not manage pools: %d %s, want 200 with the project's pools", code, body)
	}

	// The same user on an organization-scoped inventory, whose launch project is the organization's
	// default project, where their team may also launch.
	defaultProject := &models.Project{ID: uuid.New(), OrganizationID: f.org, Name: "renamed"}
	if err := repository.NewProjectRepository(f.db).Create(defaultProject); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Exec("DELETE FROM agent_pool_allowed_projects WHERE project_id = ?", defaultProject.ID)
		f.db.Where("project_id = ?", defaultProject.ID).Delete(&models.TeamProjectAccess{})
		f.db.Where("id = ?", defaultProject.ID).Delete(&models.Project{})
	})
	f.allow(t, f.poolAlt, defaultProject.ID)
	f.setProjectDefault(t, defaultProject.ID, f.poolAlt, nil)
	if err := f.db.Create(&models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: defaultProject.ID, Access: &write}).Error; err != nil {
		t.Fatal(err)
	}
	if code, doc, body := f.launchPools(t, "/api/v2/ansible/inventories/"+f.inventory.String()+"/launch-pools", executor.ID); code != http.StatusOK || defaultOf(doc) != f.poolAlt.ID.String() {
		t.Errorf("a user who may launch but not manage pools, on an organization-scoped inventory: %d %s, want 200 with the default project's pool as default", code, body)
	}

	outsider := &models.User{ID: uuid.New(), ZitadelSubject: "lpools-out-" + uuid.NewString()[:8], Email: "lpools-out-" + uuid.NewString()[:8] + "@test.local"}
	if err := f.db.Create(outsider).Error; err != nil {
		t.Fatal(err)
	}
	member := &models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org, UserID: outsider.ID}
	if err := f.db.Create(member).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("id = ?", member.ID).Delete(&models.OrganizationMember{})
		f.db.Where("id = ?", outsider.ID).Delete(&models.User{})
	})
	for _, path := range []string{
		"/api/v2/projects/" + f.project + "/ansible/launch-pools",
		"/api/v2/ansible/inventories/" + f.inventory.String() + "/launch-pools",
	} {
		if code, _, body := f.launchPools(t, path, outsider.ID); code != http.StatusForbidden && code != http.StatusNotFound {
			t.Errorf("%s for a member with no launch permission: %d %s, want 403 or 404", path, code, body)
		}
	}
}
