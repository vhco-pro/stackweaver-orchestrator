// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func TestVCSConnectionScopeRoutes(t *testing.T) {
	f := setupVCSInstallAuthz(t)
	p := models.Project{OrganizationID: f.org.ID, Name: "allowed"}
	foreign := models.Project{OrganizationID: f.otherOrg.ID, Name: "foreign"}
	for _, project := range []*models.Project{&p, &foreign} {
		if err := f.h.db.Create(project).Error; err != nil {
			t.Fatal(err)
		}
	}
	create := f.doBody(t, http.MethodPost, "/api/v2/organizations/"+f.org.Name+"/vcs-connections", f.manager,
		`{"data":{"type":"vcs-connections","attributes":{"provider":"github","account_name":"scope","account_type":"organization","access_token":"fake"}}}`)
	if create.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", create.Code, create.Body)
	}
	var doc struct {
		Data struct {
			ID         string
			Attributes struct {
				OrganizationScoped *bool `json:"organization-scoped"`
			}
			Relationships struct {
				AllowedProjects struct {
					Data []struct{ ID string }
				} `json:"allowed-projects"`
			}
		}
	}
	decode := func(body []byte) {
		t.Helper()
		doc.Data.Attributes.OrganizationScoped = nil
		doc.Data.Relationships.AllowedProjects.Data = nil
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
	}
	checkScope := func(scoped bool, ids ...uuid.UUID) {
		t.Helper()
		flag := doc.Data.Attributes.OrganizationScoped
		items := doc.Data.Relationships.AllowedProjects.Data
		if flag == nil || *flag != scoped || items == nil || len(items) != len(ids) {
			t.Fatalf("expected organization-scoped=%t and %v, got %+v", scoped, ids, doc.Data)
		}
		for i, id := range ids {
			if items[i].ID != id.String() {
				t.Fatalf("project = %s, want %s", items[i].ID, id)
			}
		}
	}
	decode(create.Body.Bytes())
	path := "/api/v2/vcs-connections/" + doc.Data.ID
	rel := path + "/relationships/allowed-projects"
	call := func(method, path, body string, status int) string {
		t.Helper()
		rec := f.doBody(t, method, path, f.manager, body)
		if rec.Code != status {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, rec.Code, status, rec.Body)
		}
		return rec.Body.String()
	}
	read := func(scoped bool, ids ...uuid.UUID) {
		t.Helper()
		decode([]byte(call(http.MethodGet, path, "", http.StatusOK)))
		checkScope(scoped, ids...)
	}
	entry := func(id uuid.UUID) string {
		return fmt.Sprintf(`{"id":%q,"type":"projects"}`, id.String())
	}
	patch := func(organizationScoped bool, entries string) string {
		return fmt.Sprintf(`{"data":{"type":"vcs-connections","attributes":{"organization-scoped":%t},"relationships":{"allowed-projects":{"data":[%s]}}}}`, organizationScoped, entries)
	}

	call(http.MethodPatch, path, patch(false, entry(p.ID)), http.StatusOK)
	read(false, p.ID)
	call(http.MethodPatch, path, patch(false, ""), http.StatusOK)
	read(false)
	for range 2 {
		call(http.MethodPost, rel, `{"data":[`+entry(p.ID)+`]}`, http.StatusNoContent)
		read(false, p.ID)
	}
	for range 2 {
		call(http.MethodDelete, rel, `{"data":[`+entry(p.ID)+`]}`, http.StatusNoContent)
		read(false)
	}
	for _, invalid := range []uuid.UUID{foreign.ID, uuid.New()} {
		for _, action := range []struct{ method, path, body string }{
			{http.MethodPatch, path, patch(true, entry(invalid))},
			{http.MethodPost, rel, `{"data":[` + entry(invalid) + `]}`},
			{http.MethodDelete, rel, `{"data":[` + entry(invalid) + `]}`},
		} {
			body := call(action.method, action.path, action.body, http.StatusUnprocessableEntity)
			if !strings.Contains(body, invalid.String()) {
				t.Fatalf("422 does not name project %s: %s", invalid, body)
			}
			read(false)
		}
	}
	decode(create.Body.Bytes())
	checkScope(true)
}

func TestVCSConnectionScopeDoesNotRestoreDeletedProject(t *testing.T) {
	f := setupVCSInstallAuthz(t)
	db := f.h.db
	project := models.Project{OrganizationID: f.org.ID, Name: "deleted-between-read-and-write"}
	connection := models.VCSConnection{OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub, AccountName: "scope-edit"}
	for _, row := range []any{&project, &connection} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}

	repo := repository.NewVCSConnectionRepository(db)
	_, err := repo.UpdateScope(t.Context(), connection.ID, f.org.ID, func(_ *gorm.DB, edit *models.VCSConnection) error {
		limited := false
		edit.OrganizationScoped = &limited
		edit.AllowedProjects = []models.Project{project}
		// Commit the project deletion on a separate connection after the edit resolved the project.
		dbtest.Retain(t, db, &project)
		return nil
	})
	if err == nil {
		t.Error("scope edit accepted a project deleted before it was written")
	}
	if err := db.Take(&project, "id = ?", project.ID).Error; !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Errorf("reading the deleted project = %v, want record not found", err)
	}
	stored, err := repo.GetInOrganization(t.Context(), connection.ID, f.org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !stored.IsOrganizationScoped() || len(stored.AllowedProjects) != 0 {
		t.Errorf("scope after a refused edit = organization-wide %t, %d grants", stored.IsOrganizationScoped(), len(stored.AllowedProjects))
	}
}

func TestVCSConnectionScopePatchPreservesRetainedProjects(t *testing.T) {
	f := setupVCSInstallAuthz(t)
	db := f.h.db
	conn := models.VCSConnection{OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub, AccountName: "retained", OrganizationScoped: new(false)}
	retained := models.Project{OrganizationID: f.org.ID, Name: "retained"}
	added := models.Project{OrganizationID: f.org.ID, Name: "added"}
	for _, row := range []any{&conn, &retained, &added} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Model(&conn).Association("AllowedProjects").Append(&retained); err != nil {
		t.Fatal(err)
	}
	ws := models.Workspace{ProjectID: retained.ID, Name: "retained", VCSConnectionID: &conn.ID}
	if err := db.Create(&ws).Error; err != nil {
		t.Fatal(err)
	}
	dbtest.Retain(t, db, &ws, &retained)

	path := "/api/v2/vcs-connections/" + conn.ID.String()
	body := fmt.Sprintf(`{"data":{"type":"vcs-connections","relationships":{"allowed-projects":{"data":[{"type":"projects","id":%q}]}}}}`, added.ID)
	resp := f.doBody(t, http.MethodPatch, path, f.manager, body)
	if resp.Code != http.StatusOK || strings.Contains(resp.Body.String(), retained.ID.String()) {
		t.Fatalf("widening a connection with a retained project = %d: %s", resp.Code, resp.Body)
	}
	var count int64
	if err := db.Table("vcs_connection_allowed_projects").Where("vcs_connection_id = ? AND project_id IN ?", conn.ID, []uuid.UUID{retained.ID, added.ID}).Count(&count).Error; err != nil || count != 2 {
		t.Errorf("stored project grants = %d, want 2: %v", count, err)
	}
}

func TestVCSConnectionScopeAuditsChanges(t *testing.T) {
	f := setupVCSInstallAuthz(t)
	db := f.h.db
	conn := models.VCSConnection{OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub, AccountName: "audit", OrganizationScoped: new(false)}
	before := models.Project{OrganizationID: f.org.ID, Name: "before"}
	after := models.Project{OrganizationID: f.org.ID, Name: "after"}
	for _, row := range []any{&conn, &before, &after} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Model(&conn).Association("AllowedProjects").Append(&before); err != nil {
		t.Fatal(err)
	}
	path := "/api/v2/vcs-connections/" + conn.ID.String()
	body := fmt.Sprintf(`{"data":{"type":"vcs-connections","attributes":{"organization-scoped":true},"relationships":{"allowed-projects":{"data":[{"type":"projects","id":%q}]}}}}`, after.ID)
	for range 2 {
		if resp := f.doBody(t, http.MethodPatch, path, f.manager, body); resp.Code != http.StatusOK {
			t.Fatalf("editing connection scope = %d: %s", resp.Code, resp.Body)
		}
	}
	var events []models.AuditLog
	if err := db.Where("organization_id = ? AND resource_type = ? AND resource_ref = ?", f.org.ID, "vcs_connection", conn.ID.String()).Find(&events).Error; err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 {
		t.Fatalf("scope audit events = %d, want flag update, project addition and project removal", len(events))
	}
	for _, event := range events {
		if event.Action != "update" || event.UserID == nil {
			t.Errorf("event did not record the actor and action: %+v", event)
		}
		switch {
		case event.ProjectID == nil:
			if event.Details["old_organization_scoped"] != false || event.Details["organization_scoped"] != true {
				t.Errorf("flag update = %v", event.Details)
			}
		case *event.ProjectID == before.ID:
			if event.Details["grant_action"] != "revoke" {
				t.Errorf("project removal = %v", event.Details)
			}
		case *event.ProjectID == after.ID:
			if event.Details["grant_action"] != "grant" {
				t.Errorf("project addition = %v", event.Details)
			}
		default:
			t.Errorf("unexpected project event: %+v", event)
		}
	}
}

func TestVCSConnectionScopeProjectLockConflict(t *testing.T) {
	f := setupVCSInstallAuthz(t)
	db := f.h.db
	conn := models.VCSConnection{OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub, AccountName: "project-lock"}
	project := models.Project{OrganizationID: f.org.ID, Name: "locked"}
	for _, row := range []any{&conn, &project} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	path := "/api/v2/vcs-connections/" + conn.ID.String() + "/relationships/allowed-projects"
	body := fmt.Sprintf(`{"data":[{"type":"projects","id":%q}]}`, project.ID)
	tx := db.Begin()
	if err := tx.Error; err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tx.Exec("SELECT id FROM projects WHERE id = ? FOR NO KEY UPDATE", project.ID).Error; err != nil {
		t.Fatal(err)
	}
	resp := f.doBody(t, http.MethodPost, path, f.manager, body)
	if resp.Code != http.StatusConflict || !strings.Contains(resp.Body.String(), "try again") {
		t.Errorf("adding a locked project = %d: %s", resp.Code, resp.Body)
	}
	if err := tx.Rollback().Error; err != nil {
		t.Fatal(err)
	}
	if resp := f.doBody(t, http.MethodPost, path, f.manager, body); resp.Code != http.StatusNoContent {
		t.Errorf("retrying the scope edit = %d: %s", resp.Code, resp.Body)
	}
}
