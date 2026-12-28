// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestGitCredentialConnectionProjectScope(t *testing.T) {
	f := setupGitCredFixture(t)
	allowed := f.projectA
	denied := &models.Project{OrganizationID: f.orgA.ID, Name: "denied"}
	deniedWorkspace := &models.Workspace{ProjectID: uuid.New(), Name: "denied-ws"}
	wide := &models.VCSConnection{OrganizationID: f.orgA.ID, Provider: models.VCSProviderGitHub, InstallationID: "789", AccountName: "wide"}
	for _, row := range []any{denied, wide} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	deniedWorkspace.ProjectID = denied.ID
	if err := f.db.Create(deniedWorkspace).Error; err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		"UPDATE vcs_connections SET organization_scoped = false WHERE id = ?",
		"INSERT INTO vcs_connection_allowed_projects (vcs_connection_id, project_id) VALUES (?, ?)",
	} {
		args := []any{f.appConn.ID}
		if strings.HasPrefix(query, "INSERT") {
			args = append(args, allowed.ID)
		}
		if err := f.db.Exec(query, args...).Error; err != nil {
			t.Fatal(err)
		}
	}

	relationship := func(kind, id string) map[string]any {
		return map[string]any{"data": []map[string]string{{"type": kind, "id": id}}}
	}
	connection := func(id uuid.UUID) map[string]any {
		return map[string]any{"data": map[string]string{"type": "vcs-connections", "id": id.String()}}
	}
	doc := func(attrs, rels map[string]any) map[string]any {
		return map[string]any{"data": map[string]any{"type": "git-credentials", "attributes": attrs, "relationships": rels}}
	}
	base := "/api/v2/organizations/" + f.orgA.Name + "/git-credentials"
	expect := func(method, path string, body any, status int) {
		t.Helper()
		rec := authzRequest(t, f.router, method, path, f.owner.ID, body)
		if rec.Code != status || status == http.StatusNotFound && !strings.Contains(rec.Body.String(), "VCS connection not found") {
			t.Errorf("%s %s got %d %s, want %d", method, path, rec.Code, rec.Body.String(), status)
		}
	}
	expect(http.MethodPost, base, doc(map[string]any{"name": "global-limited", "kind": "github-app", "host": "github.com", "global": true},
		map[string]any{"vcs-connection": connection(f.appConn.ID)}), http.StatusNotFound)
	expect(http.MethodPost, base, doc(map[string]any{"name": "granted-limited", "kind": "github-app", "host": "github.com"},
		map[string]any{"vcs-connection": connection(f.appConn.ID), "projects": relationship("projects", denied.ID.String())}), http.StatusNotFound)

	cred := f.createAs(t, f.owner.ID, doc(map[string]any{"name": "scoped", "kind": "github-app", "host": "github.com"},
		map[string]any{"vcs-connection": connection(f.appConn.ID), "projects": relationship("projects", allowed.ID.String())}))
	path := "/api/v2/git-credentials/" + cred.ID
	expect(http.MethodPatch, path, doc(map[string]any{"global": true}, nil), http.StatusNotFound)
	expect(http.MethodPost, path+"/relationships/projects", relationship("projects", denied.ID.String()), http.StatusNotFound)
	expect(http.MethodPost, path+"/relationships/workspaces", relationship("workspaces", deniedWorkspace.ID), http.StatusNotFound)
	expect(http.MethodPost, path+"/relationships/workspaces", relationship("workspaces", f.workspaceA.ID), http.StatusNoContent)
	expect(http.MethodPatch, path, doc(nil, map[string]any{"projects": relationship("projects", denied.ID.String())}), http.StatusNotFound)

	expect(http.MethodPatch, path, doc(nil, map[string]any{
		"vcs-connection": connection(wide.ID),
		"projects":       relationship("projects", denied.ID.String()),
		"workspaces":     map[string]any{"data": []any{}},
	}), http.StatusOK)
	expect(http.MethodPatch, path, doc(nil, map[string]any{"vcs-connection": connection(f.appConn.ID)}), http.StatusNotFound)

	// The same connection can look available in the picker once the grant's project is deleted.
	dbtest.Retain(t, f.db, denied)
	retainedConflict := "A grant to a deleted project or workspace is outside this VCS connection's scope."
	res := authzRequest(t, f.router, http.MethodPatch, path, f.owner.ID,
		doc(nil, map[string]any{"vcs-connection": connection(f.appConn.ID)}))
	if res.Code != http.StatusNotFound || !strings.Contains(res.Body.String(), retainedConflict) {
		t.Errorf("repointing with a retained project grant: %d %s", res.Code, res.Body)
	}

	repo := repository.NewGitCredentialRepository(f.db)
	got, err := repo.GetByID(t.Context(), cred.ID)
	if err != nil || got.VCSConnectionID == nil || *got.VCSConnectionID != wide.ID || got.Global {
		t.Fatalf("stored credential did not keep the accepted state: %v", err)
	}
	projects, err := repo.ProjectGrants(t.Context(), cred.ID)
	if err != nil || len(projects) != 1 || projects[0] != denied.ID {
		t.Errorf("stored project grants = %v, %v", projects, err)
	}
	workspaces, err := repo.WorkspaceGrants(t.Context(), cred.ID)
	if err != nil || len(workspaces) != 0 {
		t.Errorf("stored workspace grants = %v, %v", workspaces, err)
	}
}

type gitCredentialAuditRecorder struct {
	coreaudit.Recorder
	events []coreaudit.Event
}

func (r *gitCredentialAuditRecorder) Record(_ context.Context, event coreaudit.Event) error {
	r.events = append(r.events, event)
	return nil
}

func (r *gitCredentialAuditRecorder) RecordAll(_ context.Context, events []coreaudit.Event) error {
	r.events = append(r.events, events...)
	return nil
}

func TestGitCredentialPatchAuditsGrantChanges(t *testing.T) {
	recorder := &gitCredentialAuditRecorder{}
	f := setupGitCredFixtureWithAudit(t, recorder)
	cred := f.createAs(t, f.owner.ID, httpsBody("audit-grants"))
	repo := repository.NewGitCredentialRepository(f.db)
	if err := repo.GrantWorkspacesInOrganization(t.Context(), f.orgA.ID, cred.ID, []string{f.workspaceA.ID}); err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"data": map[string]any{
		"type": "git-credentials",
		"relationships": map[string]any{
			"workspaces": map[string]any{"data": []any{}},
			"projects": map[string]any{"data": []map[string]string{
				{"type": "projects", "id": f.projectA.ID.String()},
				{"type": "projects", "id": f.projectA.ID.String()},
			}},
		},
	}}
	path := "/api/v2/git-credentials/" + cred.ID
	for range 2 {
		res := authzRequest(t, f.router, http.MethodPatch, path, f.owner.ID, body)
		if res.Code != http.StatusOK {
			t.Fatalf("replacing grants: %d %s", res.Code, res.Body)
		}
	}
	if len(recorder.events) != 5 {
		t.Fatalf("audit events = %d, want create, two updates and two grant changes", len(recorder.events))
	}
	workspace, project := recorder.events[2], recorder.events[3]
	if workspace.Details["grant_action"] != "revoke" || workspace.Details["workspace_id"] != f.workspaceA.ID {
		t.Errorf("workspace revocation has the wrong scope or action: %v", workspace.Details)
	}
	if project.Details["grant_action"] != "grant" || project.ProjectID == nil || *project.ProjectID != f.projectA.ID {
		t.Errorf("project grant has the wrong scope or action: %+v", project)
	}
	for _, event := range []coreaudit.Event{recorder.events[1], recorder.events[4]} {
		if event.Details["workspace_id"] != nil || event.Details["project_id"] != nil || event.Details["grant_action"] != nil {
			t.Errorf("organization-wide update exposed grant details: %v", event.Details)
		}
	}
}

func TestGitCredentialRevokesGrantsAfterConnectionDeletion(t *testing.T) {
	f := setupGitCredFixture(t)
	repo := repository.NewGitCredentialRepository(f.db)
	cred := &models.GitCredential{
		OrganizationID: f.orgA.ID, Name: "revocable",
		Kind: models.GitCredentialKindGitHubApp, Host: "github.com", VCSConnectionID: &f.appConn.ID,
	}
	if err := repo.CreateWithGrants(t.Context(), cred, []string{f.workspaceA.ID}, []uuid.UUID{f.projectA.ID}); err != nil {
		t.Fatal(err)
	}
	// Only an uninstalled GitHub App takes a connection away from a credential that uses it.
	if _, err := repository.NewVCSConnectionRepository(f.db).DeleteByInstallationID(f.appConn.InstallationID); err != nil {
		t.Fatal(err)
	}
	for kind, id := range map[string]string{"workspaces": f.workspaceA.ID, "projects": f.projectA.ID.String()} {
		path := "/api/v2/git-credentials/" + cred.ID + "/relationships/" + kind
		body := map[string]any{"data": []map[string]string{{"type": kind, "id": id}}}
		res := authzRequest(t, f.router, http.MethodDelete, path, f.owner.ID, body)
		if res.Code != http.StatusNoContent {
			t.Errorf("revoking %s: %d %s", kind, res.Code, res.Body)
		}
	}
	workspaces, err := repo.WorkspaceGrants(t.Context(), cred.ID)
	if err != nil || len(workspaces) != 0 {
		t.Errorf("workspace grants = %v, %v", workspaces, err)
	}
	projects, err := repo.ProjectGrants(t.Context(), cred.ID)
	if err != nil || len(projects) != 0 {
		t.Errorf("project grants = %v, %v", projects, err)
	}
}

func TestGitCredentialPatchRevokesGrantsAfterConnectionDeletion(t *testing.T) {
	f := setupGitCredFixture(t)
	repo := repository.NewGitCredentialRepository(f.db)
	cred := &models.GitCredential{
		OrganizationID: f.orgA.ID, Name: "before", Global: true,
		Kind: models.GitCredentialKindGitHubApp, Host: "github.com", VCSConnectionID: &f.appConn.ID,
	}
	if err := repo.CreateWithGrants(t.Context(), cred, []string{f.workspaceA.ID}, []uuid.UUID{f.projectA.ID}); err != nil {
		t.Fatal(err)
	}
	// Only an uninstalled GitHub App takes a connection away from a credential that uses it.
	if _, err := repository.NewVCSConnectionRepository(f.db).DeleteByInstallationID(f.appConn.InstallationID); err != nil {
		t.Fatal(err)
	}
	path := "/api/v2/git-credentials/" + cred.ID
	res := authzRequest(t, f.router, http.MethodPatch, path, f.vcsManager.ID,
		json.RawMessage(`{"data":{"type":"git-credentials","attributes":{"name":"after","global":false},"relationships":{"projects":{"data":[]},"workspaces":{"data":[]}}}}`))
	if res.Code != http.StatusOK {
		t.Fatalf("renaming and revoking grants with a deleted connection: %d %s", res.Code, res.Body)
	}
	for _, body := range []any{
		json.RawMessage(`{"data":{"type":"git-credentials","attributes":{"global":true}}}`),
		map[string]any{"data": map[string]any{
			"type": "git-credentials",
			"relationships": map[string]any{"projects": map[string]any{"data": []map[string]string{
				{"type": "projects", "id": f.projectA.ID.String()},
			}}},
		}},
	} {
		res := authzRequest(t, f.router, http.MethodPatch, path, f.vcsManager.ID, body)
		if res.Code != http.StatusNotFound || !strings.Contains(res.Body.String(), "VCS connection not found") {
			t.Errorf("expanding access with a deleted connection: %d %s", res.Code, res.Body)
		}
	}
	stored, err := repo.GetByID(t.Context(), cred.ID)
	if err != nil || stored.Name != "after" || stored.Global {
		t.Fatalf("stored credential = %+v, %v", stored, err)
	}
	workspaces, err := repo.WorkspaceGrants(t.Context(), cred.ID)
	if err != nil || len(workspaces) != 0 {
		t.Errorf("workspace grants = %v, %v", workspaces, err)
	}
	projects, err := repo.ProjectGrants(t.Context(), cred.ID)
	if err != nil || len(projects) != 0 {
		t.Errorf("project grants = %v, %v", projects, err)
	}
}

func TestGitCredentialPatchPreservesRetainedGrants(t *testing.T) {
	f := setupGitCredFixture(t)
	repo := repository.NewGitCredentialRepository(f.db)
	retainedProject := models.Project{OrganizationID: f.orgA.ID, Name: "retained-grant"}
	if err := f.db.Create(&retainedProject).Error; err != nil {
		t.Fatal(err)
	}
	retainedWorkspace := models.Workspace{ProjectID: f.projectA.ID, Name: "retained-grant"}
	if err := f.db.Create(&retainedWorkspace).Error; err != nil {
		t.Fatal(err)
	}
	cred := &models.GitCredential{OrganizationID: f.orgA.ID, Name: "retained-grants", Kind: models.GitCredentialKindHTTPSToken, Host: "example.com"}
	if err := repo.CreateWithGrants(t.Context(), cred, []string{retainedWorkspace.ID}, []uuid.UUID{retainedProject.ID}); err != nil {
		t.Fatal(err)
	}
	dbtest.Retain(t, f.db, &retainedWorkspace)
	dbtest.Retain(t, f.db, &retainedProject)
	path := "/api/v2/git-credentials/" + cred.ID
	for _, tc := range []struct {
		kind, retained, live string
	}{
		{"workspaces", retainedWorkspace.ID, f.workspaceA.ID},
		{"projects", retainedProject.ID.String(), f.projectA.ID.String()},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			body := map[string]any{"data": map[string]any{
				"type": "git-credentials",
				"relationships": map[string]any{tc.kind: map[string]any{"data": []map[string]string{
					{"type": tc.kind, "id": tc.retained}, {"type": tc.kind, "id": tc.live},
				}}},
			}}
			res := authzRequest(t, f.router, http.MethodPatch, path, f.owner.ID, body)
			if res.Code != http.StatusOK {
				t.Fatalf("adding a grant alongside a retained %s grant: %d %s", tc.kind, res.Code, res.Body)
			}
		})
	}
	workspaces, err := repo.WorkspaceGrants(t.Context(), cred.ID)
	if err != nil || len(workspaces) != 2 || !slices.Contains(workspaces, retainedWorkspace.ID) || !slices.Contains(workspaces, f.workspaceA.ID) {
		t.Errorf("workspace grants = %v, %v", workspaces, err)
	}
	projects, err := repo.ProjectGrants(t.Context(), cred.ID)
	if err != nil || len(projects) != 2 || !slices.Contains(projects, retainedProject.ID) || !slices.Contains(projects, f.projectA.ID) {
		t.Errorf("project grants = %v, %v", projects, err)
	}
}

func TestGitHubAppCredentialGrantsWithRetainedProject(t *testing.T) {
	f := setupGitCredFixture(t)
	repo := repository.NewGitCredentialRepository(f.db)
	retained := models.Project{OrganizationID: f.orgA.ID, Name: "retained-app-grant"}
	if err := f.db.Create(&retained).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Exec("UPDATE vcs_connections SET organization_scoped = false WHERE id = ?", f.appConn.ID).Error; err != nil {
		t.Fatal(err)
	}
	for _, projectID := range []uuid.UUID{retained.ID, f.projectA.ID} {
		if err := f.db.Exec("INSERT INTO vcs_connection_allowed_projects (vcs_connection_id, project_id) VALUES (?, ?)", f.appConn.ID, projectID).Error; err != nil {
			t.Fatal(err)
		}
	}
	cred := &models.GitCredential{OrganizationID: f.orgA.ID, Name: "retained-app", Kind: models.GitCredentialKindGitHubApp, Host: "github.com", VCSConnectionID: &f.appConn.ID}
	if err := repo.CreateWithGrants(t.Context(), cred, nil, []uuid.UUID{retained.ID}); err != nil {
		t.Fatal(err)
	}
	dbtest.Retain(t, f.db, &retained)
	path := "/api/v2/git-credentials/" + cred.ID + "/relationships/workspaces"
	body := map[string]any{"data": []map[string]string{{"type": "workspaces", "id": f.workspaceA.ID}}}
	res := authzRequest(t, f.router, http.MethodPost, path, f.owner.ID, body)
	if res.Code != http.StatusNoContent {
		t.Fatalf("adding an allowed workspace alongside a retained project grant: %d %s", res.Code, res.Body)
	}
	grants, err := repo.WorkspaceGrants(t.Context(), cred.ID)
	if err != nil || !slices.Equal(grants, []string{f.workspaceA.ID}) {
		t.Errorf("workspace grants = %v, %v", grants, err)
	}
}
