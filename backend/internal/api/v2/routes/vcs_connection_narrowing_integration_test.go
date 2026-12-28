// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func TestVCSConnectionNarrowing(t *testing.T) {
	f := setupVCSInstallAuthz(t)
	db := f.h.db
	conn := models.VCSConnection{OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub, AccountName: "narrow", InstallationID: "939"}
	readable := models.Project{OrganizationID: f.org.ID, Name: "readable"}
	hidden := models.Project{OrganizationID: f.org.ID, Name: "hidden"}
	var manager models.Team
	if err := db.First(&manager, "organization_id = ? AND name = ?", f.org.ID, "vcs-admins").Error; err != nil {
		t.Fatal(err)
	}
	role := "read"
	seed := func(rows ...any) {
		t.Helper()
		for _, row := range rows {
			if err := db.Create(row).Error; err != nil {
				t.Fatalf("seeding %T: %v", row, err)
			}
		}
	}
	seed(&conn, &readable, &hidden)
	seed(&models.TeamProjectAccess{TeamID: manager.ID, ProjectID: readable.ID, Access: &role})
	path := "/api/v2/vcs-connections/" + conn.ID.String()
	rel := path + "/relationships/allowed-projects"
	empty := `{"data":{"type":"vcs-connections","attributes":{"organization-scoped":false},"relationships":{"allowed-projects":{"data":[]}}}}`
	entry := fmt.Sprintf(`{"id":%q,"type":"projects"}`, readable.ID.String())
	set := strings.Replace(empty, "[]", "["+entry+"]", 1)
	request := func(method, path, body string, status int) string {
		t.Helper()
		rec := f.doBody(t, method, path, f.manager, body)
		if rec.Code != status {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, rec.Code, status, rec.Body)
		}
		return rec.Body.String()
	}
	state := func(orgScoped bool, projects int) {
		t.Helper()
		var row models.VCSConnection
		if err := db.Preload("AllowedProjects").First(&row, "id = ?", conn.ID).Error; err != nil {
			t.Fatal(err)
		}
		if row.IsOrganizationScoped() != orgScoped || len(row.AllowedProjects) != projects {
			t.Fatalf("stored scope = %v with %d projects, want %v with %d", row.IsOrganizationScoped(), len(row.AllowedProjects), orgScoped, projects)
		}
	}
	checkConflict := func(body string, counts map[string]int, named int) {
		t.Helper()
		var doc struct {
			Meta struct {
				Counts map[string]int
				Users  []struct{ Kind, ID, Name, Project string }
			}
		}
		if err := json.Unmarshal([]byte(body), &doc); err != nil {
			t.Fatal(err)
		}
		for kind, want := range counts {
			if doc.Meta.Counts[kind] != want {
				t.Errorf("%s count = %d, want %d: %s", kind, doc.Meta.Counts[kind], want, body)
			}
		}
		if len(doc.Meta.Users) != named || strings.Contains(body, hidden.ID.String()) || strings.Contains(body, "hidden-workspace") {
			t.Fatalf("want %d readable references and no hidden references: %s", named, body)
		}
		for _, user := range doc.Meta.Users {
			if user.ID == "" || user.Kind == "" || user.Name == "" || user.Kind == "workspaces" && user.Project != readable.ID.String() {
				t.Errorf("incomplete readable reference: %+v", user)
			}
		}
	}
	ws := models.Workspace{ProjectID: readable.ID, Name: "workspace", VCSConnectionID: &conn.ID}
	playbook := models.AnsiblePlaybook{ProjectID: readable.ID, Name: "playbook", VCSConnectionID: &conn.ID}
	inventory := models.AnsibleInventory{OrganizationID: f.org.ID, Name: "inventory", Type: models.InventoryTypeVCS, VCSConnectionID: &conn.ID}
	module := models.Module{OrganizationID: f.org.ID, Name: "module", Provider: "test", VCSConnectionID: &conn.ID}
	credential := models.GitCredential{OrganizationID: f.org.ID, Name: "credential", Kind: models.GitCredentialKindGitHubApp, Global: true, VCSConnectionID: &conn.ID}
	seed(&ws, &playbook, &inventory, &module, &credential)
	body := request(http.MethodPatch, path, empty, http.StatusConflict)
	checkConflict(body, map[string]int{"workspaces": 1, "ansible-playbooks": 1, "ansible-inventories": 1, "modules": 1, "git-credentials": 1}, 4)
	state(true, 0)
	detach := func(model any, id any) {
		t.Helper()
		if err := db.Model(model).Where("id = ?", id).Update("vcs_connection_id", nil).Error; err != nil {
			t.Fatal(err)
		}
	}
	detach(&playbook, playbook.ID)
	detach(&inventory, inventory.ID)
	detach(&module, module.ID)
	detach(&credential, credential.ID)
	request(http.MethodPatch, path, set, http.StatusOK)
	for i := 1; i < 25; i++ {
		project, name := readable.ID, "workspace"
		if i >= 20 {
			project, name = hidden.ID, "hidden-workspace"
		}
		seed(&models.Workspace{ProjectID: project, Name: fmt.Sprintf("%s-%02d", name, i), VCSConnectionID: &conn.ID})
	}
	// The rows that already need the connection do not prevent a widening.
	widen := `{"data":{"type":"vcs-connections","attributes":{"organization-scoped":true}}}`
	request(http.MethodPatch, path, widen, http.StatusOK)
	state(true, 1)
	// The conflict counts every reference, but loads at most 20 readable workspace rows.
	queries := db.Callback().Query()
	const sampleCheck = "vcs-narrowing-workspace-sample"
	if err := queries.After("gorm:query").Register(sampleCheck, func(tx *gorm.DB) {
		if tx.Statement.Table == "workspaces" && tx.RowsAffected > 20 {
			t.Errorf("narrowing loaded %d workspace rows, want at most 20", tx.RowsAffected)
		}
	}); err != nil {
		t.Fatal(err)
	}
	checkConflict(request(http.MethodPatch, path, empty, http.StatusConflict), map[string]int{"workspaces": 25}, 20)
	if err := queries.Remove(sampleCheck); err != nil {
		t.Fatal(err)
	}
	state(true, 1)
	extra := models.Workspace{ProjectID: readable.ID, Name: "workspace-26", VCSConnectionID: &conn.ID}
	seed(&extra)
	checkConflict(request(http.MethodPatch, path, empty, http.StatusConflict), map[string]int{"workspaces": 26}, 20)
	detach(&extra, extra.ID)

	// Bring both projects into scope before exercising the relationship delete.
	both := strings.Replace(set, entry, entry+fmt.Sprintf(`,{"id":%q,"type":"projects"}`, hidden.ID), 1)
	request(http.MethodPatch, path, both, http.StatusOK)
	checkConflict(request(http.MethodDelete, rel, `{"data":[`+entry+`]}`, http.StatusConflict), map[string]int{"workspaces": 20}, 20)
	state(false, 2)
	if err := db.Model(&models.Workspace{}).Where("vcs_connection_id = ?", conn.ID).Update("vcs_connection_id", nil).Error; err != nil {
		t.Fatal(err)
	}
	request(http.MethodDelete, rel, `{"data":[`+entry+`]}`, http.StatusNoContent)
	state(false, 1)
	checkEmpty := func() {
		t.Helper()
		state(false, 0)
		list := "/api/v2/organizations/" + f.org.Name + "/vcs-connections"
		manager := f.do(t, http.MethodGet, list, f.manager)
		member := f.do(t, http.MethodGet, list, f.member)
		if manager.Code != http.StatusOK || !strings.Contains(manager.Body.String(), conn.ID.String()) ||
			member.Code != http.StatusOK || strings.Contains(member.Body.String(), conn.ID.String()) {
			t.Fatalf("empty limited connection visibility: manager %d %s, member %d %s", manager.Code, manager.Body, member.Code, member.Body)
		}

		scope := repository.NewVCSConnectionRepository(db).OrganizationScope().WithContext(t.Context())
		if _, err := scope.VCSConnection(conn.ID, f.org.ID); err == nil {
			t.Fatal("organization lookup returned an empty limited connection")
		}
		if _, err := scope.VCSConnectionForProject(conn.ID, readable.ID); err == nil {
			t.Fatal("project lookup returned an empty limited connection")
		}
	}
	request(http.MethodPatch, path, empty, http.StatusOK)
	checkEmpty()
	request(http.MethodPatch, path, set, http.StatusOK)
	request(http.MethodDelete, rel, `{"data":[`+entry+`]}`, http.StatusNoContent)
	checkEmpty()
	// Use a clean project so the cascade only has to remove the grant.
	cascade := models.Project{OrganizationID: f.org.ID, Name: "cascade"}
	seed(&cascade)
	request(http.MethodPatch, path, strings.ReplaceAll(set, readable.ID.String(), cascade.ID.String()), http.StatusOK)
	if err := db.Delete(&cascade).Error; err != nil {
		t.Fatal(err)
	}
	checkEmpty()
}

func TestVCSConnectionNarrowingCountsRetainedReferences(t *testing.T) {
	f := setupVCSInstallAuthz(t)
	db := f.h.db
	conn := models.VCSConnection{OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub, AccountName: "retained", InstallationID: "939"}
	allowed := models.Project{OrganizationID: f.org.ID, Name: "allowed"}
	project := models.Project{OrganizationID: f.org.ID, Name: "retained"}
	seed := func(rows ...any) {
		t.Helper()
		for _, row := range rows {
			if err := db.Create(row).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	seed(&conn, &allowed, &project)
	ws := models.Workspace{ProjectID: project.ID, Name: "retained-workspace", VCSConnectionID: &conn.ID}
	seed(&ws)
	if err := db.Model(&ws).UpdateColumn("deleted_at", time.Now()).Error; err != nil {
		t.Fatal(err)
	}
	checkConflict := func(want map[string]int, hidden ...string) {
		t.Helper()
		body := fmt.Sprintf(`{"data":{"type":"vcs-connections","attributes":{"organization-scoped":false},"relationships":{"allowed-projects":{"data":[{"type":"projects","id":%q}]}}}}`, allowed.ID)
		resp := f.doBody(t, http.MethodPatch, "/api/v2/vcs-connections/"+conn.ID.String(), f.manager, body)
		if resp.Code != http.StatusConflict {
			t.Fatalf("narrowing the connection = %d: %s", resp.Code, resp.Body)
		}
		var doc struct {
			Meta struct {
				Counts         map[string]int
				RetainedCounts map[string]int `json:"retained-counts"`
			}
		}
		if err := json.Unmarshal(resp.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if !maps.Equal(doc.Meta.Counts, want) || !maps.Equal(doc.Meta.RetainedCounts, want) {
			t.Errorf("narrowing the connection returned incorrect counts: %s", resp.Body)
		}
		for _, value := range hidden {
			if strings.Contains(resp.Body.String(), value) {
				t.Errorf("narrowing the connection disclosed a deleted resource: %s", resp.Body)
			}
		}
	}
	checkConflict(map[string]int{"workspaces": 1}, ws.Name, ws.ID)

	child := models.Workspace{ProjectID: project.ID, Name: "retained-child", VCSConnectionID: &conn.ID}
	playbook := models.AnsiblePlaybook{ProjectID: project.ID, Name: "retained-playbook", VCSConnectionID: &conn.ID}
	inventory := models.AnsibleInventory{OrganizationID: f.org.ID, ProjectID: &project.ID, Name: "retained-inventory", Type: models.InventoryTypeVCS, VCSConnectionID: &conn.ID}
	credential := models.GitCredential{OrganizationID: f.org.ID, Name: "retained-credential", Kind: models.GitCredentialKindGitHubApp, VCSConnectionID: &conn.ID}
	seed(&child, &playbook, &inventory, &credential)
	seed(&models.GitCredentialWorkspace{GitCredentialID: credential.ID, WorkspaceID: ws.ID},
		&models.GitCredentialProject{GitCredentialID: credential.ID, ProjectID: project.ID})
	dbtest.Retain(t, db, &project)
	checkConflict(map[string]int{"workspaces": 2, "ansible-playbooks": 1, "ansible-inventories": 1, "git-credentials": 1}, ws.Name, ws.ID, project.ID.String(), child.Name, child.ID, playbook.Name, inventory.Name)
}

func TestVCSConnectionEditsAfterProjectPurge(t *testing.T) {
	f := setupVCSInstallAuthz(t)
	db := f.h.db
	allowed := models.Project{OrganizationID: f.org.ID, Name: "allowed"}
	purged := models.Project{OrganizationID: f.org.ID, Name: "purged"}
	for _, row := range []*models.Project{&allowed, &purged} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	limited := false
	conn := models.VCSConnection{
		OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub, AccountName: "purge", InstallationID: "939",
		OrganizationScoped: &limited, AllowedProjects: []models.Project{allowed, purged},
	}
	if err := db.Create(&conn).Error; err != nil {
		t.Fatal(err)
	}
	ws := models.Workspace{ProjectID: allowed.ID, Name: "allowed-workspace"}
	if err := db.Create(&ws).Error; err != nil {
		t.Fatal(err)
	}
	cred := models.GitCredential{OrganizationID: f.org.ID, Name: "purge", Kind: models.GitCredentialKindGitHubApp, Host: "github.com", VCSConnectionID: &conn.ID}
	credentials := repository.NewGitCredentialRepository(db)
	if err := credentials.CreateWithGrants(t.Context(), &cred, nil, []uuid.UUID{allowed.ID, purged.ID}); err != nil {
		t.Fatal(err)
	}
	dbtest.Retain(t, db, &purged)
	if removed, err := repository.NewProjectRepository(db).Purge(purged.ID, true); !removed || err != nil {
		t.Fatalf("purging the project = %v, %v", removed, err)
	}
	grants, err := credentials.ProjectGrants(t.Context(), cred.ID)
	if err != nil || len(grants) != 1 || grants[0] != allowed.ID {
		t.Errorf("project grants after purge = %v, %v, want only %v", grants, err, allowed.ID)
	}

	// Recreate the orphan a previous purge could leave behind.
	if err := credentials.GrantProjects(t.Context(), cred.ID, []uuid.UUID{purged.ID}); err != nil {
		t.Fatal(err)
	}
	grantPath := "/api/v2/git-credentials/" + cred.ID + "/relationships/workspaces"
	grantBody := fmt.Sprintf(`{"data":[{"type":"workspaces","id":%q}]}`, ws.ID)
	if resp := f.doBody(t, http.MethodPost, grantPath, f.manager, grantBody); resp.Code != http.StatusNoContent {
		t.Errorf("granting the credential to an allowed workspace = %d, want 204: %s", resp.Code, resp.Body)
	}
	path := "/api/v2/vcs-connections/" + conn.ID.String()
	widen := `{"data":{"type":"vcs-connections","attributes":{"organization-scoped":true}}}`
	if resp := f.doBody(t, http.MethodPatch, path, f.manager, widen); resp.Code != http.StatusOK {
		t.Fatalf("widening the connection = %d, want 200: %s", resp.Code, resp.Body)
	}
	narrow := fmt.Sprintf(`{"data":{"type":"vcs-connections","attributes":{"organization-scoped":false},"relationships":{"allowed-projects":{"data":[{"type":"projects","id":%q}]}}}}`, allowed.ID)
	if resp := f.doBody(t, http.MethodPatch, path, f.manager, narrow); resp.Code != http.StatusOK {
		t.Errorf("narrowing the connection after purge = %d, want 200: %s", resp.Code, resp.Body)
	}
}

func TestVCSConnectionNarrowingCountsGlobalCredentialWithoutRetainedReference(t *testing.T) {
	f := setupVCSInstallAuthz(t)
	db := f.h.db
	conn := models.VCSConnection{OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub, AccountName: "global", InstallationID: "939"}
	project := models.Project{OrganizationID: f.org.ID, Name: "retained"}
	for _, row := range []any{&conn, &project} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	create := fmt.Sprintf(`{"data":{"type":"git-credentials","attributes":{"name":"global","kind":"github-app","host":"github.com","global":true},"relationships":{"vcs-connection":{"data":{"type":"vcs-connections","id":%q}},"projects":{"data":[{"type":"projects","id":%q}]}}}}`, conn.ID, project.ID)
	if resp := f.doBody(t, http.MethodPost, vcsInstallPath(f.org.Name, "/git-credentials"), f.manager, create); resp.Code != http.StatusCreated {
		t.Fatalf("creating a global credential with a project grant = %d, want 201: %s", resp.Code, resp.Body)
	}
	dbtest.Retain(t, db, &project)
	path := "/api/v2/vcs-connections/" + conn.ID.String()
	narrow := `{"data":{"type":"vcs-connections","attributes":{"organization-scoped":false},"relationships":{"allowed-projects":{"data":[]}}}}`
	resp := f.doBody(t, http.MethodPatch, path, f.manager, narrow)
	if resp.Code != http.StatusConflict {
		t.Fatalf("narrowing the connection = %d, want 409: %s", resp.Code, resp.Body)
	}
	var doc struct {
		Meta struct {
			Counts         map[string]int
			RetainedCounts map[string]int `json:"retained-counts"`
		}
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(doc.Meta.Counts, map[string]int{"git-credentials": 1}) || len(doc.Meta.RetainedCounts) != 0 {
		t.Errorf("narrowing with a global credential returned incorrect counts: %s", resp.Body)
	}
}
