// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func TestPortedWriterFailures(t *testing.T) {
	f := newWriterFixture(t)
	orgName := "writer-faults-" + uuid.NewString()[:8]
	const orgs = "/api/v2/organizations"
	orgPath := orgs + "/" + orgName
	orgBody := func(name string) string {
		return `{"data":{"type":"organizations","attributes":{"name":"` + name + `","email":"faults@test.local"}}}`
	}
	if w := f.send(t, http.MethodPost, orgs, orgBody(orgName)); w.Code != http.StatusCreated {
		t.Fatalf("creating organization: %d %s", w.Code, w.Body.String())
	}
	var org models.Organization
	if err := f.db.Take(&org, "name = ?", orgName).Error; err != nil {
		t.Fatal(err)
	}
	project := models.Project{OrganizationID: org.ID, Name: "faults"}
	if err := f.db.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	projectPath := "/api/v2/projects/" + project.ID.String()
	workspaces := orgPath + "/workspaces"
	const workspaceName = "faults-workspace"
	wsPath := workspaces + "/" + workspaceName
	workspaceBody := `{"data":{"type":"workspaces","attributes":{"name":"` + workspaceName + `"},"relationships":{"project":{"data":{"type":"projects","id":"` + project.ID.String() + `"}}}}}`
	exec := func(t *testing.T, stmt string) {
		t.Helper()
		if err := f.af.Exec(f.name, audittest.App, stmt); err != nil {
			t.Fatal(err)
		}
	}

	var ws models.Workspace
	t.Run("a committed workspace create whose response reload fails", func(t *testing.T) {
		const hook = "writer-test:workspace-reload"
		created := false
		creates := f.db.Callback().Create()
		if err := creates.After("gorm:create").Register(hook, func(tx *gorm.DB) {
			if tx.Statement.Table == "workspaces" && tx.Error == nil {
				created = true
			}
		}); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := creates.Remove(hook); err != nil {
				t.Error(err)
			}
		}()
		queries := f.db.Callback().Query()
		reloads := 0
		if err := queries.Before("gorm:query").Register(hook, func(tx *gorm.DB) {
			if created && tx.Statement.Table == "workspaces" && reloads == 0 {
				reloads++
				_ = tx.AddError(errors.New("refusing the workspace response reload"))
			}
		}); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := queries.Remove(hook); err != nil {
				t.Error(err)
			}
		}()

		w := f.send(t, http.MethodPost, workspaces, workspaceBody)
		if reloads != 1 || w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "Failed to retrieve created workspace") {
			t.Fatalf("create with %d refused reloads: %d %s", reloads, w.Code, w.Body.String())
		}
		if err := f.db.Take(&ws, "project_id = ? AND name = ?", project.ID, workspaceName).Error; err != nil {
			t.Fatal(err)
		}
		events := f.events(t, "resource_ref = ? AND action = 'create' AND resource_type = 'workspace'", ws.ID)
		if len(events) != 1 || str(events[0].ProjectID) != project.ID.String() {
			t.Fatalf("workspace create events: %+v", events)
		}
		f.assertHandlerMapping(t, events[0], "/api/v2/organizations/:name/workspaces", "workspace", org.ID, "<null>")
	})

	// A sequence advance survives the rollback, so an unrelated 500 cannot satisfy the test.
	exec(t, `CREATE FUNCTION refuse_writer_test() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			PERFORM nextval(TG_ARGV[0]::regclass);
			RAISE EXCEPTION 'writer test refused the write';
		END $$`)
	refuse := func(t *testing.T, table, operation, sequence string) {
		t.Helper()
		exec(t, "CREATE SEQUENCE "+sequence)
		exec(t, fmt.Sprintf("CREATE TRIGGER refuse_writer_test BEFORE %s ON %s FOR EACH ROW EXECUTE FUNCTION refuse_writer_test('%s')", operation, table, sequence))
		t.Cleanup(func() {
			for _, stmt := range []string{"DROP TRIGGER refuse_writer_test ON " + table, "DROP SEQUENCE " + sequence} {
				if err := f.af.Exec(f.name, audittest.App, stmt); err != nil {
					t.Error(err)
				}
			}
		})
	}
	assertRefused := func(t *testing.T, sequence string) {
		t.Helper()
		var attempts int
		if err := f.db.Raw("SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM " + sequence).Scan(&attempts).Error; err != nil {
			t.Fatal(err)
		}
		if attempts != 1 {
			t.Errorf("%s refused %d writes, want 1", sequence, attempts)
		}
	}
	const writeSequence = "refused_write"
	for _, tc := range []struct {
		name, table, operations, method, path, body string
		session                                     bool
	}{
		{"organization update", "organizations", "UPDATE", http.MethodPatch, orgPath, `{"data":{"type":"organizations","attributes":{"description":"refused"}}}`, false},
		{"organization delete", "organizations", "UPDATE", http.MethodDelete, orgPath, "", false},
		{"project update", "projects", "UPDATE", http.MethodPatch, projectPath, `{"data":{"type":"projects","attributes":{"description":"refused"}}}`, false},
		{"project delete", "projects", "UPDATE", http.MethodDelete, projectPath, "", false},
		{"workspace update", "workspaces", "UPDATE", http.MethodPatch, wsPath, `{"data":{"type":"workspaces","attributes":{"description":"refused"}}}`, false},
		{"workspace delete", "workspaces", "UPDATE", http.MethodDelete, wsPath, "", false},
		{"key create", "api_keys", "INSERT", http.MethodPost, "/api/v2/settings/api-keys", `{"data":{"type":"api-keys","attributes":{"name":"refused key","scopes":["org:` + org.ID.String() + `:read"]}}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refuse(t, tc.table, tc.operations, writeSequence)
			before := len(f.events(t, "true"))
			send := f.send
			if tc.session {
				send = f.sendSession
			}
			w := send(t, tc.method, tc.path, tc.body)
			if w.Code != http.StatusInternalServerError {
				t.Fatalf("refused write: %d %s", w.Code, w.Body.String())
			}
			assertRefused(t, writeSequence)
			if got := len(f.events(t, "true")); got != before {
				t.Fatalf("refused write recorded %d events", got-before)
			}
			for _, row := range []struct {
				dst any
				id  any
			}{
				{&models.Organization{}, org.ID}, {&models.Project{}, project.ID}, {&models.Workspace{}, ws.ID},
			} {
				if err := f.db.Take(row.dst, "id = ? AND description IS DISTINCT FROM 'refused'", row.id).Error; err != nil {
					t.Fatalf("%T did not survive unchanged: %v", row.dst, err)
				}
			}
			if tc.name == "key create" {
				var residue int64
				if err := f.db.Model(&models.APIKey{}).Where("name = ?", "refused key").Count(&residue).Error; err != nil || residue != 0 {
					t.Fatalf("failed create left %d key rows: %v", residue, err)
				}
			}
		})
	}

	for _, tc := range []struct {
		name        string
		denyCleanup bool
		wantRows    int64
	}{
		{"organization bootstrap with successful cleanup", false, 0},
		{"organization bootstrap with refused cleanup", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const cleanupSequence = "refused_cleanup"
			refuse(t, "teams", "INSERT", writeSequence)
			name := orgName + "-bootstrap"
			if tc.denyCleanup {
				name += "-retained"
				refuse(t, "organizations", "DELETE", cleanupSequence)
			}
			before := len(f.events(t, "true"))
			if w := f.send(t, http.MethodPost, orgs, orgBody(name)); w.Code != http.StatusInternalServerError {
				t.Fatalf("refused bootstrap: %d %s", w.Code, w.Body.String())
			}
			assertRefused(t, writeSequence)
			if tc.denyCleanup {
				assertRefused(t, cleanupSequence)
			}
			var residue int64
			if err := f.db.Unscoped().Model(&models.Organization{}).Where("name = ?", name).Count(&residue).Error; err != nil || residue != tc.wantRows {
				t.Fatalf("bootstrap left %d organization rows, want %d: %v", residue, tc.wantRows, err)
			}
			if got := len(f.events(t, "true")); got != before {
				t.Fatalf("refused bootstrap recorded %d events", got-before)
			}
		})
	}

	t.Run("a failed project tag replacement rolls back the edit and records nothing", func(t *testing.T) {
		body := func(description, value string) string {
			return `{"data":{"type":"projects","attributes":{"description":"` + description + `"},"relationships":{"tag-bindings":{"data":[{"type":"tag-bindings","attributes":{"key":"env","value":"` + value + `"}}]}}}}`
		}
		if w := f.send(t, http.MethodPatch, projectPath, body("stored", "prod")); w.Code != http.StatusOK {
			t.Fatalf("seeding project tags: %d %s", w.Code, w.Body.String())
		}
		refuse(t, "tag_bindings", "INSERT", writeSequence)
		before := len(f.events(t, "project_id = ? AND action = 'update'", project.ID))
		if w := f.send(t, http.MethodPatch, projectPath, body("refused", "dev")); w.Code != http.StatusInternalServerError {
			t.Fatalf("refused tag replacement: %d %s", w.Code, w.Body.String())
		}
		assertRefused(t, writeSequence)
		var tags []models.TagBinding
		if err := f.db.Find(&tags, "project_id = ?", project.ID).Error; err != nil {
			t.Fatal(err)
		}
		if err := f.db.Take(&project, "id = ?", project.ID).Error; err != nil {
			t.Fatal(err)
		}
		if project.Description != "stored" || len(tags) != 1 || tags[0].Value != "prod" {
			t.Fatalf("after rollback: description %q, tags %+v", project.Description, tags)
		}
		if got := len(f.events(t, "project_id = ? AND action = 'update'", project.ID)); got != before {
			t.Fatalf("the rolled-back edit recorded %d events", got-before)
		}
	})

	t.Run("a project's retirement at workspace update commit keeps the audit scope", func(t *testing.T) {
		// A deferred trigger makes the project disappear from live reads at the commit boundary.
		exec(t, `CREATE FUNCTION retire_project_at_commit() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN UPDATE projects SET deleted_at = now() WHERE id = NEW.project_id; RETURN NEW; END $$`)
		exec(t, `CREATE CONSTRAINT TRIGGER retire_project_at_commit AFTER UPDATE ON workspaces
			DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION retire_project_at_commit()`)
		observer, err := f.af.Open(f.name, audittest.App)
		if err != nil {
			t.Fatal(err)
		}
		const hook = "writer-test:observe-commit-before-audit"
		inserts := 0
		raw := f.db.Callback().Raw()
		if err := raw.Before("gorm:raw").Register(hook, func(tx *gorm.DB) {
			if !strings.HasPrefix(tx.Statement.SQL.String(), "INSERT INTO "+(models.AuditLog{}).TableName()+" ") {
				return
			}
			inserts++
			var edited models.Workspace
			if err := observer.Take(&edited, "id = ?", ws.ID).Error; err != nil || edited.Description != "committed" {
				t.Errorf("workspace description at audit insert = %q, want committed: %v", edited.Description, err)
			}
			var retired models.Project
			if err := observer.Unscoped().Take(&retired, "id = ?", project.ID).Error; err != nil || !retired.DeletedAt.Valid {
				t.Errorf("project retirement was not visible at audit insert: %v", err)
			}
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := raw.Remove(hook); err != nil {
				t.Error(err)
			}
		})
		w := f.send(t, http.MethodPatch, wsPath, `{"data":{"type":"workspaces","attributes":{"description":"committed"}}}`)
		if w.Code != http.StatusOK {
			t.Fatalf("workspace update: %d %s", w.Code, w.Body.String())
		}
		if inserts != 1 {
			t.Fatalf("observed %d audit inserts, want 1", inserts)
		}
		events := f.events(t, "resource_ref = ? AND action = 'update' AND resource_type = 'workspace'", ws.ID)
		if len(events) != 1 || str(events[0].ProjectID) != project.ID.String() || str(events[0].OrganizationID) != org.ID.String() {
			t.Fatalf("workspace update events: %+v", events)
		}
	})
}

func TestPortedDeleteRaces(t *testing.T) {
	f := newWriterFixture(t)
	orgName := "writer-races-" + uuid.NewString()[:8]
	orgPath := "/api/v2/organizations/" + orgName
	if w := f.send(t, http.MethodPost, "/api/v2/organizations", `{"data":{"type":"organizations","attributes":{"name":"`+orgName+`","email":"races@test.local"}}}`); w.Code != http.StatusCreated {
		t.Fatalf("creating organization: %d %s", w.Code, w.Body.String())
	}
	var org models.Organization
	if err := f.db.Take(&org, "name = ?", orgName).Error; err != nil {
		t.Fatal(err)
	}
	project := models.Project{OrganizationID: org.ID, Name: "races"}
	namedProject := models.Project{OrganizationID: org.ID, Name: "races-by-name"}
	ws := models.Workspace{ID: "ws-" + uuid.NewString()[:12], Name: "races-workspace", OrganizationID: &org.ID}
	if err := f.db.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Create(&namedProject).Error; err != nil {
		t.Fatal(err)
	}
	ws.ProjectID = project.ID
	if err := f.db.Create(&ws).Error; err != nil {
		t.Fatal(err)
	}
	other, err := f.af.Open(f.name, audittest.App)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		label, resource, table, id, path string
	}{
		{"workspace", "workspace", "workspaces", ws.ID, orgPath + "/workspaces/" + ws.Name},
		{"project by ID", "project", "projects", project.ID.String(), "/api/v2/projects/" + project.ID.String()},
		{"project by name", "project", "projects", namedProject.ID.String(), orgPath + "/projects/" + namedProject.Name},
		{"organization", "organization", "organizations", org.ID.String(), orgPath},
	} {
		t.Run(tc.label, func(t *testing.T) {
			const hook = "writer-test:lose-tombstone"
			queries := f.db.Callback().Query()
			winner := false
			if err := queries.Before("gorm:query").Register(hook, func(tx *gorm.DB) {
				lock, _ := tx.Statement.Clauses["FOR"].Expression.(clause.Locking)
				if winner || tx.Statement.Table != tc.table || lock.Strength != "UPDATE" {
					return
				}
				res := other.Exec("UPDATE "+tc.table+" SET deleted_at = now() WHERE id = ? AND deleted_at IS NULL", tc.id)
				if res.Error != nil || res.RowsAffected != 1 {
					t.Fatalf("competing retirement changed %d rows: %v", res.RowsAffected, res.Error)
				}
				winner = true
			}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := queries.Remove(hook); err != nil {
					t.Error(err)
				}
			})
			w := f.send(t, http.MethodDelete, tc.path, "")
			if !winner || w.Code != http.StatusNotFound {
				t.Fatalf("lost race (winner %t): %d %s", winner, w.Code, w.Body.String())
			}
			if events := f.events(t, "action = 'delete' AND resource_type = ? AND resource_ref = ?", tc.resource, tc.id); len(events) != 0 {
				t.Fatalf("losing delete recorded %+v", events)
			}
		})
	}

	for _, tc := range []struct {
		label      string
		read, want int
	}{
		{"before the service reads the key", 1, http.StatusInternalServerError},
		{"after the service reads the key", 2, http.StatusNoContent},
	} {
		t.Run(tc.label, func(t *testing.T) {
			key, _, err := f.keys.CreateUserToken(f.user.ID, "raced key", nil)
			if err != nil {
				t.Fatal(err)
			}
			const hook = "writer-test:lose-key-revoke"
			queries := f.db.Callback().Query()
			reads := 0
			winner := false
			if err := queries.After("gorm:query").Register(hook, func(tx *gorm.DB) {
				found, ok := tx.Statement.Dest.(*models.APIKey)
				if !ok || found.ID != key.ID || tx.Error != nil {
					return
				}
				reads++
				if reads != tc.read {
					return
				}
				res := other.Exec("DELETE FROM api_keys WHERE id = ?", key.ID)
				if res.Error != nil || res.RowsAffected != 1 {
					t.Fatalf("competing revoke removed %d keys: %v", res.RowsAffected, res.Error)
				}
				winner = true
			}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := queries.Remove(hook); err != nil {
					t.Error(err)
				}
			})
			w := f.sendSession(t, http.MethodDelete, "/api/v2/settings/api-keys/"+key.ID.String(), "")
			if !winner || w.Code != tc.want {
				t.Fatalf("lost key race after %d reads (winner %t): %d %s, want %d", reads, winner, w.Code, w.Body.String(), tc.want)
			}
			if events := f.events(t, "action = 'delete' AND resource_type = 'api_key' AND resource_id = ?", key.ID.String()); len(events) != 0 {
				t.Fatalf("losing key revoke recorded %+v", events)
			}
		})
	}
}
