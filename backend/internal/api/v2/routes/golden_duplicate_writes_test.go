// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/openapi/errorcases"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var duplicateWriteCases = []errorCase{
	{
		route: "POST /api/v2/admin/terraform-versions", name: "duplicate-version",
		summary: "The Terraform version is already registered.", status: http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			req := func() *http.Request { return duplicateVersionRequest(t, w, "0.0.0-"+w.org()) }
			w.mustSend(t, req())
			return req()
		},
	},
	{
		route: "PATCH /api/v2/admin/terraform-versions/:id", name: "duplicate-version",
		summary: "Another Terraform version already uses the requested version.", status: http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			taken := "0.0.1-" + w.org()
			w.mustSend(t, duplicateVersionRequest(t, w, taken))
			other := dataID(t, w.mustSend(t, duplicateVersionRequest(t, w, "0.0.2-"+w.org())))
			return w.jsonRequest(t, http.MethodPatch, "/api/v2/admin/terraform-versions/"+other,
				document("terraform-versions", map[string]any{"version": taken}))
		},
	},
	{
		route: "POST /api/registry/:registry/v2/gpg-keys", name: "duplicate-key",
		summary: "The organization already has this GPG key.", status: http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			infraCreateGPGKey(t, w)
			return w.jsonRequest(t, http.MethodPost, w.path("/api/registry/:registry/v2/gpg-keys"),
				document("gpg-keys", map[string]any{"namespace": w.org(), "ascii-armor": infraGPGPublicKey}))
		},
	},
	duplicateRegistryProviderCase("private"),
	duplicateRegistryProviderCase("public"),
	{
		route: "POST /api/v2/workspaces/:id/run-triggers", name: "duplicate-source",
		summary: "The source already triggers this workspace.", status: http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			source := duplicateSourceWorkspace(t, w)
			req := func() *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/workspaces/:id/run-triggers"),
					related(document("run-triggers", nil), "sourceable", "workspaces", source))
			}
			w.mustSend(t, req())
			return req()
		},
	},
	{
		route: "POST /api/v2/workspaces/:id/tasks", name: "duplicate-attachment",
		summary: "The run task is already attached to this workspace.", status: http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			workspaceAttachTask(t, w)
			return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/workspaces/:id/tasks"), related(
				document("workspace-tasks", map[string]any{"enforcement-level": "mandatory", "stages": []string{"post_plan"}}),
				"task", "tasks", w.id("tasks")))
		},
	},
	duplicateTeamGrantCase("POST /api/v2/team-workspaces"),
	duplicateTeamGrantCase("POST /api/v2/workspaces/:id/relationships/team-access"),
}

const attachmentMoveDestination = "golden-task-attachment-destination"

var attachmentMoveCase = errorCase{
	route: "POST /api/v2/workspaces/:id/tasks", name: "workspace-project-changed",
	summary: "The workspace moved after this request authorized access. Reload the workspace before retrying.",
	status:  http.StatusConflict,
	prepare: func(t *testing.T, w *writeRun) *http.Request {
		var workspace models.Workspace
		if err := w.db.Preload("Project").Take(&workspace, "id = ?", w.id("workspaces")).Error; err != nil {
			t.Fatalf("finding the workspace before its move: %v", err)
		}
		destination := models.Project{OrganizationID: workspace.Project.OrganizationID, Name: attachmentMoveDestination}
		if err := w.db.Create(&destination).Error; err != nil {
			t.Fatalf("creating the destination project: %v", err)
		}
		// The handler has already authorized the workspace when it first reads the task.
		// Move the workspace before the attachment transaction locks it.
		const callback = "golden:move_before_task_attach"
		queries := w.db.Callback().Query()
		if err := queries.Before("gorm:query").Register(callback, func(tx *gorm.DB) {
			if tx.Statement.Table == "run_tasks" {
				err := w.db.Model(&models.Workspace{}).Where("id = ?", workspace.ID).
					Update("project_id", destination.ID).Error
				if err != nil {
					t.Errorf("moving the authorized workspace: %v", err)
				}
			}
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := queries.Remove(callback); err != nil {
				t.Errorf("removing the project move callback: %v", err)
			}
		})
		return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/workspaces/:id/tasks"), related(
			document("workspace-tasks", map[string]any{"enforcement-level": "advisory"}),
			"task", "tasks", w.id("tasks")))
	},
}

func init() {
	registerErrorCases(duplicateWriteCases...)
	registerErrorCases(duplicateNameAndInsertCases...)
	registerErrorCases(attachmentMoveCase)
}

var duplicateNameAndInsertCases = []errorCase{
	duplicateNameCase(http.MethodPost, "", "/git-credentials", "git-credentials", "Git credential", duplicateGitCredentialDocument),
	duplicateNameCase(http.MethodPatch, "", "/git-credentials", "git-credentials", "Git credential", duplicateGitCredentialDocument),
	duplicateNameCase(http.MethodPost, "", "/ssh-keys", "ssh-keys", "SSH key", duplicateSSHKeyDocument),
	duplicateNameCase(http.MethodPatch, "", "/ssh-keys", "ssh-keys", "SSH key", duplicateSSHKeyDocument),
	duplicateNameCase(http.MethodPost, "/ansible", "/inventories", "ansible-inventories", "inventory", duplicateInventoryDocument),
	duplicateNameCase(http.MethodPatch, "/ansible", "/inventories", "ansible-inventories", "inventory", duplicateInventoryDocument),
	duplicateNameCase(http.MethodPost, "/ansible", "/credentials", "ansible-credentials", "Ansible credential", duplicateCredentialDocument),
	duplicateNameCase(http.MethodPatch, "/ansible", "/credentials", "ansible-credentials", "Ansible credential", duplicateCredentialDocument),
	duplicateNameCase(http.MethodPost, "/ansible", "/notification-templates", "ansible-notification-templates", "notification template", duplicateNotificationDocument),
	duplicateNameCase(http.MethodPatch, "/ansible", "/notification-templates", "ansible-notification-templates", "notification template", duplicateNotificationDocument),
	duplicateUpdateCase("/api/v2/organizations/:name/teams/:teamName", "teams", "team", "golden-race-by-name"),
	duplicateUpdateCase("/api/v2/teams/:id", "teams", "team", "golden-race-by-id"),
	duplicateUpdateCase("/api/v2/organizations/:name/projects/:project_name", "projects", "project", "golden-race-by-name"),
	duplicateUpdateCase("/api/v2/projects/:id", "projects", "project", "golden-race-by-id"),
	duplicateRegistryModuleCase(false),
	duplicateRegistryModuleCase(true),
	{
		route: "PATCH /api/v2/ansible/job-templates/:id/vars/:variable_id", name: "duplicate-key",
		summary: "The job template already has a variable with this key.", status: http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			path := w.path("/api/v2/ansible/job-templates/:id/vars")
			ansibleCreated(t, w, path, document("vars", map[string]any{"key": "region", "value": "east"}))
			id := ansibleCreated(t, w, path, document("vars", map[string]any{"key": "zone", "value": "west"}))
			return w.jsonRequest(t, http.MethodPatch, path+"/"+id, document("vars", map[string]any{"key": "region"}))
		},
	},
	{
		route: "POST " + registryModulesPath + "/:module_name/:provider/versions", name: "duplicate-version",
		summary: "The module already has this version.", status: http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			const name, provider, version = "golden-module-version", "aws", "1.2.0"
			create := w.jsonRequest(t, http.MethodPost, w.path(registryModulesPath), document("registry-modules", map[string]any{
				"name": name, "provider": provider, "auto_publish_tags": false,
			}))
			id := dataID(t, w.mustSend(t, create))
			moduleVersion := models.ModuleVersion{ModuleID: uuid.MustParse(id), Version: version}
			// Seed the published row. The duplicate lookup precedes any object storage write.
			if err := w.db.Create(&moduleVersion).Error; err != nil {
				t.Fatalf("creating the published module version: %v", err)
			}
			path := w.path(registryModulesPath) + "/" + name + "/" + provider + "/versions"
			return infraMultipartRequest(t, w, path, map[string]string{"version": version},
				infraFile{"file", "module-1.2.0.tar.gz", tinyConfigArchive(t)})
		},
	},
	duplicateInsertCase(registryModulesPath, "modules", "The organization already has a module with this name and provider.",
		func(_ *writeRun) map[string]any {
			return document("registry-modules", map[string]any{
				"name": "golden-module-insert", "provider": "aws", "auto_publish_tags": false,
			})
		}),
	duplicateInsertCase("/api/v2/organizations/:name/teams", "teams", "The organization already has a team with this name.",
		func(_ *writeRun) map[string]any {
			return document("teams", map[string]any{"name": "golden-duplicate-team"})
		}),
	duplicateInsertCase("/api/v2/workspaces/:id/vars", "variables", "The workspace already has a variable with this key.",
		func(_ *writeRun) map[string]any {
			return document("vars", map[string]any{"key": "golden_duplicate", "category": "terraform", "value": "example"})
		}),
	duplicateInsertCase("/api/v2/team-projects", "team_project_accesses", "The team already has access to this project.",
		func(w *writeRun) map[string]any {
			return related(duplicateProjectGrantDocument(w), "project", "projects", w.id("projects"))
		}),
	duplicateInsertCase("/api/v2/projects/:id/relationships/team-access", "team_project_accesses", "The team already has access to this project.",
		duplicateProjectGrantDocument),
}

func duplicateGitCredentialDocument(_ *testing.T, name string) map[string]any {
	return document("git-credentials", map[string]any{
		"name": name, "kind": models.GitCredentialKindHTTPSToken,
		"host": "git.example.com", "username": "deploy", "token": "golden-write-git-token",
	})
}

func duplicateSSHKeyDocument(t *testing.T, name string) map[string]any {
	return document("ssh-keys", map[string]any{"name": name, "value": gitCredentialPrivateKey(t)})
}

func duplicateInventoryDocument(_ *testing.T, name string) map[string]any {
	return document("ansible-inventories", map[string]any{"name": name, "inventory-type": "static"})
}

func duplicateCredentialDocument(_ *testing.T, name string) map[string]any {
	return document("ansible-credentials", map[string]any{"name": name, "credential-type": "ssh", "username": "deploy", "password": "test-password"})
}

func duplicateNotificationDocument(_ *testing.T, name string) map[string]any {
	return document("ansible-notification-templates", map[string]any{
		"name": name, "notification-type": "webhook", "config": map[string]any{"url": "https://hooks.example.com/"},
	})
}

func duplicateUpdateCase(path, resourceType, noun, taken string) errorCase {
	return errorCase{
		route: "PATCH " + path, name: "duplicate-update",
		summary: "The organization already has a " + noun + " with this name.", status: http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			// A create claims the name after the rename has passed its lookup.
			const callback = "golden:win_before_duplicate_update"
			updates := w.db.Callback().Update()
			fired := false
			attributes := document(resourceType, map[string]any{"name": taken})
			if err := updates.Before("gorm:update").Register(callback, func(tx *gorm.DB) {
				if tx.Statement.Table == resourceType && !fired {
					fired = true
					createPath := w.path("/api/v2/organizations/:name/" + resourceType)
					w.mustSend(t, w.jsonRequest(t, http.MethodPost, createPath, attributes))
				}
			}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := updates.Remove(callback); err != nil {
					t.Errorf("removing the winning write callback: %v", err)
				}
				if !fired {
					t.Error("the rename did not reach its update")
				}
			})
			return w.jsonRequest(t, http.MethodPatch, w.path(path), attributes)
		},
	}
}

const registryModulesPath = "/api/v2/organizations/:name/registry/modules"

func duplicateRegistryModuleCase(genericGit bool) errorCase {
	caseName := "duplicate-module"
	if genericGit {
		caseName = "duplicate-git-module"
	}
	return errorCase{
		route: "POST " + registryModulesPath, name: caseName,
		summary: "The organization already has a module with this name and provider.", status: http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			attrs := map[string]any{"name": caseName, "provider": "aws", "auto_publish_tags": false}
			if genericGit {
				var org models.Organization
				if err := w.db.Take(&org, "name = ?", w.org()).Error; err != nil {
					t.Fatalf("finding the fixture organization: %v", err)
				}
				conn := models.VCSConnection{OrganizationID: org.ID, Provider: models.VCSProviderGit, AccountName: caseName}
				if err := w.db.Create(&conn).Error; err != nil {
					t.Fatalf("creating the Git connection: %v", err)
				}
				attrs["vcs_connection_id"] = conn.ID.String()
				attrs["vcs_repository"] = "example/module"
			}
			request := func() *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path(registryModulesPath), document("registry-modules", attrs))
			}
			w.mustSend(t, request())
			return request()
		},
	}
}

func duplicateNameCase(method, prefix, collection, resourceType, noun string, createDoc func(*testing.T, string) map[string]any) errorCase {
	createPath := "/api/v2/organizations/:name" + prefix + collection
	path := createPath
	if method == http.MethodPatch {
		path = "/api/v2" + prefix + collection + "/:id"
	}
	return errorCase{
		route: method + " " + path, name: "duplicate-name",
		summary: "The " + noun + " name is already in use in this organization.", status: http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			taken := "golden-duplicate-" + resourceType
			if method == http.MethodPatch {
				taken += "-rename"
			}
			create := func(name string) *http.Request {
				doc := createDoc(t, name)
				if resourceType == "ansible-inventories" || resourceType == "ansible-credentials" {
					doc = related(doc, "project", "projects", w.id("projects"))
				}
				return w.jsonRequest(t, http.MethodPost, w.path(createPath), doc)
			}
			w.mustSend(t, create(taken))
			if method == http.MethodPost {
				return create(taken)
			}
			id := dataID(t, w.mustSend(t, create(taken+"-other")))
			return w.jsonRequest(t, http.MethodPatch, strings.Replace(path, ":id", id, 1),
				document(resourceType, map[string]any{"name": taken}))
		},
	}
}

func duplicateProjectGrantDocument(w *writeRun) map[string]any {
	return related(document("team-projects", map[string]any{"access": "read"}), "team", "teams", w.id("teams"))
}

func duplicateInsertCase(path, table, summary string, doc func(*writeRun) map[string]any) errorCase {
	return errorCase{
		route: "POST " + path, name: "duplicate-insert", summary: summary, status: http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			request := func() *http.Request { return w.jsonRequest(t, http.MethodPost, w.path(path), doc(w)) }
			// Let the first request pass its lookup, then send the winning request before
			// the first INSERT. The losing request then hits the real unique index.
			if table == "team_project_accesses" {
				// The write recorder's teams already have access to every project, which the lookup would find.
				if err := w.db.Where("team_id = ? AND project_id = ?", w.id("teams"), w.id("projects")).Delete(&models.TeamProjectAccess{}).Error; err != nil {
					t.Fatalf("clearing the seeded project grant: %v", err)
				}
			}
			const callback = "golden:win_before_duplicate_insert"
			creates := w.db.Callback().Create()
			fired := false
			if err := creates.Before("gorm:create").Register(callback, func(tx *gorm.DB) {
				if tx.Statement.Table == table && !fired {
					fired = true
					w.mustSend(t, request())
				}
			}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := creates.Remove(callback); err != nil {
					t.Errorf("removing the winning insert callback: %v", err)
				}
				if !fired {
					t.Error("the request did not reach its insert")
				}
			})
			return request()
		},
	}
}

func duplicateVersionRequest(t *testing.T, w *writeRun, version string) *http.Request {
	return w.jsonRequest(t, http.MethodPost, "/api/v2/admin/terraform-versions",
		document("terraform-versions", map[string]any{"version": version, "beta": true}))
}

func duplicateRegistryProviderCase(registry string) errorCase {
	const path = "/api/v2/organizations/:name/registry-providers"
	return errorCase{
		route: "POST " + path, name: "duplicate-" + registry + "-provider",
		summary: "The " + registry + " registry provider already exists.", status: http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			namespace := ""
			if registry == "public" {
				namespace = "example"
			}
			req := func() *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path(path),
					document("registry-providers", map[string]any{
						"name": "golden-write", "namespace": namespace, "registry-name": registry,
					}))
			}
			w.mustSend(t, req())
			return req()
		},
	}
}

func duplicateSourceWorkspace(t *testing.T, w *writeRun) string {
	t.Helper()
	var source models.Workspace
	err := w.db.Model(&models.Workspace{}).
		Joins("JOIN projects ON projects.id = workspaces.project_id AND projects.deleted_at IS NULL").
		Joins("JOIN organizations ON organizations.id = projects.organization_id AND organizations.deleted_at IS NULL").
		Where("organizations.name = ? AND workspaces.name = ?", w.org(), "payments-prod").Take(&source).Error
	if err != nil {
		t.Fatalf("finding the source workspace: %v", err)
	}
	return source.ID
}

func duplicateTeamGrantCase(route string) errorCase {
	return errorCase{
		route: route, name: "duplicate-team-grant",
		summary: "The team already has access to this workspace.", status: http.StatusUnprocessableEntity,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			_, path, _ := strings.Cut(route, " ")
			workspace := w.id("workspaces")
			if strings.Contains(path, ":id") {
				path = strings.Replace(path, ":id", workspace, 1)
			}
			req := func(access string) *http.Request {
				doc := related(document("team-workspaces", map[string]any{"access": access}),
					"team", "teams", w.id("teams"))
				if path == "/api/v2/team-workspaces" {
					doc = related(doc, "workspace", "workspaces", workspace)
				}
				return w.jsonRequest(t, http.MethodPost, path, doc)
			}
			w.mustSend(t, req("read"))
			return req("write")
		},
	}
}

// These cases use the regular golden comparison and can be recorded with -update.
// They run through the production router with the test database and an API token.
func TestGoldenDuplicateWrites(t *testing.T) {
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Fatal("TEST_DATABASE_URL is not set")
	}
	t.Setenv("STORAGE_BACKEND", "disabled")
	t.Setenv("ENCRYPTION_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	f := setupPlatformTokenFixture(t)
	project := models.Project{OrganizationID: f.orgA.ID, Name: "duplicate-writes"}
	playbook := models.AnsiblePlaybook{Name: "duplicate-writes"}
	inventory := models.AnsibleInventory{OrganizationID: f.orgA.ID, Name: "duplicate-writes"}
	template := models.AnsibleJobTemplate{Name: "duplicate-writes"}
	target := models.Workspace{Name: "duplicate-writes-target"}
	source := models.Workspace{Name: "payments-prod"}
	team := models.Team{OrganizationID: f.orgA.ID, Name: "duplicate-writes-team"}
	task := models.RunTask{OrganizationID: f.orgA.ID, Name: "duplicate-writes-task", URL: "https://tasks.example.invalid/", Category: "task"}
	seed := func(row any) {
		t.Helper()
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("creating %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		for _, row := range []struct {
			model  any
			filter string
			args   []any
		}{
			{&models.TeamWorkspaceAccess{}, "team_id = ?", []any{team.ID}},
			{&models.TeamProjectAccess{}, "team_id = ?", []any{team.ID}},
			{&models.Variable{}, "workspace_id = ?", []any{target.ID}},
			{&models.GitCredential{}, "organization_id = ?", []any{f.orgA.ID}},
			{&models.AnsibleJobTemplateVariable{}, "job_template_id = ?", []any{template.ID}},
			{&models.AnsibleJobTemplate{}, "id = ?", []any{template.ID}},
			{&models.AnsiblePlaybook{}, "id = ?", []any{playbook.ID}},
			{&models.AnsibleInventory{}, "organization_id = ?", []any{f.orgA.ID}},
			{&models.AnsibleCredential{}, "organization_id = ?", []any{f.orgA.ID}},
			{&models.AnsibleNotificationTemplate{}, "organization_id = ?", []any{f.orgA.ID}},
			{&models.WorkspaceTask{}, "task_id = ?", []any{task.ID}},
			{&models.RunTrigger{}, "workspace_id = ?", []any{target.ID}},
			{&models.RunTask{}, "id = ?", []any{task.ID}},
			{&models.Workspace{}, "id IN ?", []any{[]string{target.ID, source.ID}}},
			{&models.Project{}, "id = ?", []any{project.ID}},
			{&models.Project{}, "organization_id = ? AND name IN ?", []any{f.orgA.ID, []string{attachmentMoveDestination, "golden-race-by-name", "golden-race-by-id"}}},
			{&models.Team{}, "id = ? OR (organization_id = ? AND name IN ?)", []any{team.ID, f.orgA.ID, []string{"golden-duplicate-team", "golden-race-by-name", "golden-race-by-id"}}},
			{&models.Module{}, "organization_id = ?", []any{f.orgA.ID}},
			{&models.VCSConnection{}, "organization_id = ? AND account_name = ?", []any{f.orgA.ID, "duplicate-git-module"}},
			{&models.GPGKey{}, "organization_id IN (?, ?)", []any{f.orgA.ID, f.orgB.ID}},
			{&models.Provider{}, "organization_id = ?", []any{f.orgA.ID}},
			{&models.TofuVersion{}, "version IN ?", []any{[]string{
				"0.0.0-" + f.orgA.Name, "0.0.1-" + f.orgA.Name, "0.0.2-" + f.orgA.Name,
			}}},
		} {
			if err := f.db.Unscoped().Where(row.filter, row.args...).Delete(row.model).Error; err != nil {
				t.Errorf("cleaning up %T: %v", row.model, err)
			}
		}
	})
	seed(&project)
	playbook.ProjectID, inventory.ProjectID = project.ID, &project.ID
	seed(&playbook)
	seed(&inventory)
	template.ProjectID, template.PlaybookID, template.InventoryID = project.ID, playbook.ID, inventory.ID
	seed(&template)
	target.ProjectID, source.ProjectID = project.ID, project.ID
	seed(&target)
	seed(&source)
	seed(&team)
	seed(&task)

	resolve := &goldenHarness{
		families: map[string]string{
			"organizations": f.orgA.Name, "workspaces": target.ID,
			"teams": team.ID.String(), "tasks": task.ID, "projects": project.ID.String(),
			"job-templates": template.ID.String(),
		},
		named: map[string]string{"registry": "private", "teamName": team.Name, "project_name": project.Name},
	}
	t.Run("concurrent GPG registration", func(t *testing.T) {
		w := &writeRun{token: f.tokens["owner"]["plain"]}
		body := document("gpg-keys", map[string]any{"namespace": f.orgB.Name, "ascii-armor": infraGPGPublicKey})
		var statuses [2]int
		var calls sync.WaitGroup
		holder := f.db.Begin()
		if holder.Error != nil {
			t.Fatal(holder.Error)
		}
		defer func() {
			holder.Rollback()
			calls.Wait()
		}()
		var org models.Organization
		if err := holder.Clauses(clause.Locking{Strength: "NO KEY UPDATE"}).Take(&org, "id = ?", f.orgB.ID).Error; err != nil {
			t.Fatalf("locking the fixture organization: %v", err)
		}
		holderPID := dbtest.BackendPID(t, holder)
		done := make(chan struct{}, len(statuses))
		for i := range statuses {
			req := w.jsonRequest(t, http.MethodPost, "/api/registry/private/v2/gpg-keys", body)
			calls.Go(func() {
				defer func() { done <- struct{}{} }()
				rec := httptest.NewRecorder()
				f.router.ServeHTTP(rec, req)
				statuses[i] = rec.Code
			})
		}
		waitForGPGRequests(t, f.db, holderPID, done)
		if err := holder.Commit().Error; err != nil {
			t.Fatalf("releasing the fixture organization lock: %v", err)
		}
		calls.Wait()
		slices.Sort(statuses[:])
		if statuses != [2]int{http.StatusCreated, http.StatusConflict} {
			t.Fatalf("concurrent registrations answered %v, want [201 409]", statuses)
		}
		var count int64
		if err := f.db.Model(&models.GPGKey{}).Where("organization_id = ? AND key_id = ?", f.orgB.ID, infraGPGKeyID).
			Count(&count).Error; err != nil || count != 1 {
			t.Fatalf("found %d GPG keys after concurrent registration, want 1 (%v)", count, err)
		}
	})
	t.Run("notification create database error", func(t *testing.T) {
		w := &writeRun{t: t, router: f.router, token: f.tokens["owner"]["plain"], resolve: resolve, guard: newIdentityGuard()}
		// PostgreSQL refuses a NUL byte in text without a uniqueness violation. A name that is too long
		// no longer reaches the database: the handler refuses it with 422 (TestAnsibleWriteFieldLengths).
		rec := w.send(w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/notification-templates"),
			duplicateNotificationDocument(t, "golden\x00channel")))
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("notification create answered %d, want 500: %s", rec.Code, rec.Body.String())
		}
	})
	listed := goldenListed(t)
	for _, ec := range slices.Concat(duplicateWriteCases, duplicateNameAndInsertCases, []errorCase{attachmentMoveCase}) {
		t.Run(ec.label(), func(t *testing.T) {
			if ec.name == "duplicate-team-grant" {
				t.Cleanup(func() {
					if err := f.db.Where("team_id = ? AND workspace_id = ?", team.ID, target.ID).
						Delete(&models.TeamWorkspaceAccess{}).Error; err != nil {
						t.Errorf("cleaning up the team grant: %v", err)
					}
				})
			}
			if ec.route == "POST "+registryModulesPath+"/:module_name/:provider/versions" {
				t.Cleanup(func() {
					modules := f.db.Model(&models.Module{}).Select("id").Where("organization_id = ? AND name = ?", f.orgA.ID, "golden-module-version")
					if err := f.db.Where("module_id IN (?)", modules).Delete(&models.ModuleVersion{}).Error; err != nil {
						t.Errorf("cleaning up the published module version: %v", err)
					}
				})
			}
			if ec.route == "POST /api/v2/team-projects" || ec.route == "POST /api/v2/projects/:id/relationships/team-access" {
				t.Cleanup(func() {
					if err := f.db.Where("team_id = ? AND project_id = ?", team.ID, project.ID).
						Delete(&models.TeamProjectAccess{}).Error; err != nil {
						t.Errorf("cleaning up the project grant: %v", err)
					}
				})
			}
			token := f.tokens["owner"]["plain"]
			if strings.Contains(ec.route, " /api/v2/admin/") {
				token = f.tokens["admin"]["platform"]
			}
			w := &writeRun{t: t, db: f.db, router: f.router, token: token, resolve: resolve, guard: newIdentityGuard()}
			req, err := caseRequest(t, w, ec)
			if err != nil {
				t.Fatal(err)
			}
			rec := w.send(req)
			_, data, err := checkCaseResponse(ec, rec.Code, rec.Body.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			method, path, _ := strings.Cut(ec.route, " ")
			name := errorcases.CaseFileName(method, path, ec.name)
			if *updateGolden {
				if err := writeGoldenCaseFile(name, data); err != nil {
					t.Fatal(err)
				}
				return
			}
			raw, err := readGoldenCaseFile(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := compareCase(ec, name, raw, data, listed); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Wait for both requests to queue behind the fixture's organization row. The second may
// wait on the first request's tuple lock, so follow the chain of blocking backends.
func waitForGPGRequests(t *testing.T, db *gorm.DB, holderPID int, done <-chan struct{}) {
	t.Helper()
	deadline := time.NewTimer(15 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(20 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case <-done:
			t.Fatal("a GPG request finished before the organization lock was released")
		case <-deadline.C:
			t.Fatal("both GPG requests did not wait for the organization lock")
		case <-poll.C:
			var waiting int
			err := db.Raw(`WITH RECURSIVE blocked(pid) AS (
				SELECT ?::integer
				UNION
				SELECT activity.pid FROM pg_stat_activity activity JOIN blocked
					ON blocked.pid = ANY(pg_blocking_pids(activity.pid))
				WHERE activity.datname = current_database() AND activity.wait_event_type = 'Lock'
			) SELECT count(*) - 1 FROM blocked`, holderPID).Scan(&waiting).Error
			if err != nil {
				t.Fatalf("reading organization lock waits: %v", err)
			}
			if waiting == 2 {
				return
			}
		}
	}
}
