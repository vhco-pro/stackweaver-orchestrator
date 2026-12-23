// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What a workspace's VCS settings promise about runs. The TFE API has no auto-queue-runs, so a
// workspace created or linked through it says nothing about the attribute and must react to pushes
// and pull requests, as it does in Terraform Enterprise. A tags-regex would make it run on tags
// alone; Stackweaver starts no run from a tag, so the setting is refused instead of stored.

//go:build integration

package terraform

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// vcsRepo is the vcs-repo block go-tfe sends for a repository on a GitHub App connection that the
// fixture's organization holds.
func (f *workspaceBooleansFixture) vcsRepo(t *testing.T) map[string]any {
	t.Helper()
	var project models.Project
	if err := f.db.First(&project, "id = ?", f.projectID).Error; err != nil {
		t.Fatal(err)
	}
	conn := &models.VCSConnection{
		ID: uuid.New(), OrganizationID: project.OrganizationID, Provider: models.VCSProviderGitHub,
		InstallationID: "wsvcs-" + uuid.NewString()[:8], AccountName: "acme",
	}
	if err := f.db.Create(conn).Error; err != nil {
		t.Fatalf("seed connection: %v", err)
	}
	t.Cleanup(func() {
		f.db.Where("vcs_connection_id = ?", conn.ID).Delete(&models.Workspace{})
		f.db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{})
	})
	return map[string]any{"identifier": "acme/infra", "branch": "main", "oauth-token-id": conn.ID.String()}
}

func assertAutoQueue(t *testing.T, where string, attrs map[string]any, want bool) {
	t.Helper()
	if got, ok := attrs["auto-queue-runs"].(bool); !ok || got != want {
		t.Errorf("%s: auto-queue-runs = %v, want %t", where, attrs["auto-queue-runs"], want)
	}
}

func TestWorkspaceCreate_AutoQueueRunsFollowsTheRepository(t *testing.T) {
	f := setupWorkspaceBooleans(t)
	repo := f.vcsRepo(t)
	for _, tt := range []struct {
		name  string
		attrs map[string]any
		want  bool
	}{
		{"a repository and no attribute", map[string]any{"vcs-repo": repo}, true},
		{"a repository and false", map[string]any{"vcs-repo": repo, "auto-queue-runs": false}, false},
		{"no repository", nil, false},
		{"no repository and true", map[string]any{"auto-queue-runs": true}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, _, attrs := f.create(t, tt.attrs)
			assertAutoQueue(t, "create", attrs, tt.want)
		})
	}
}

// updatePaths are the two update routes of one workspace.
func (f *workspaceBooleansFixture) updatePaths(id, name string) map[string]string {
	return map[string]string{
		"by id":   "/api/v2/workspaces/" + id,
		"by name": "/api/v2/organizations/" + f.orgName + "/workspaces/" + name,
	}
}

func TestWorkspaceUpdate_LinkingARepositoryQueuesItsRuns(t *testing.T) {
	f := setupWorkspaceBooleans(t)
	repo := f.vcsRepo(t)
	for _, route := range []string{"by id", "by name"} {
		t.Run(route, func(t *testing.T) {
			patch := func(id, name, step string, attrs map[string]any, want bool) {
				t.Helper()
				code, _, got := f.do(t, http.MethodPatch, f.updatePaths(id, name)[route], attrs)
				if code != http.StatusOK {
					t.Fatalf("%s = %d, want 200", step, code)
				}
				assertAutoQueue(t, step, got, want)
			}
			id, name, _ := f.create(t, nil)
			patch(id, name, "linking a repository", map[string]any{"vcs-repo": repo}, true)
			patch(id, name, "turning it off", map[string]any{"auto-queue-runs": false}, false)
			patch(id, name, "sending the same repository again", map[string]any{"vcs-repo": repo}, false)

			id, name, _ = f.create(t, nil)
			patch(id, name, "linking a repository with false", map[string]any{"vcs-repo": repo, "auto-queue-runs": false}, false)
		})
	}
}

func TestWorkspace_TagsRegexIsRefused(t *testing.T) {
	f := setupWorkspaceBooleans(t)
	plain, tagged := f.vcsRepo(t), f.vcsRepo(t)
	tagged["tags-regex"] = `^v\d+`

	name := "wsbool-" + uuid.NewString()[:8]
	code, _, _ := f.do(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/workspaces",
		map[string]any{"name": name, "project-id": f.projectID.String(), "vcs-repo": tagged})
	if code != http.StatusUnprocessableEntity {
		t.Errorf("create with a tags-regex = %d, want 422", code)
	}
	var stored int64
	f.db.Model(&models.Workspace{}).Where("name = ?", name).Count(&stored)
	if stored != 0 {
		t.Error("a refused create stored the workspace")
	}

	id, name, _ := f.create(t, map[string]any{"vcs-repo": plain})
	for route, path := range f.updatePaths(id, name) {
		t.Run(route, func(t *testing.T) {
			if code, _, _ := f.do(t, http.MethodPatch, path, map[string]any{"description": "changed", "vcs-repo": tagged}); code != http.StatusUnprocessableEntity {
				t.Errorf("update with a tags-regex = %d, want 422", code)
			}
			// A value stored before the refusal goes when the configuration no longer names one.
			if err := f.db.Model(&models.Workspace{}).Where("id = ?", id).Update("vcs_tags_regex", "^old").Error; err != nil {
				t.Fatal(err)
			}
			plain["tags-regex"] = ""
			if code, _, _ := f.do(t, http.MethodPatch, path, map[string]any{"vcs-repo": plain}); code != http.StatusOK {
				t.Fatalf("update with an empty tags-regex = %d, want 200", code)
			}
			var ws models.Workspace
			if err := f.db.First(&ws, "id = ?", id).Error; err != nil {
				t.Fatal(err)
			}
			if ws.VCSTagsRegex != "" || ws.Description != "" {
				t.Errorf("stored tags-regex %q and description %q, want neither", ws.VCSTagsRegex, ws.Description)
			}
		})
	}
}
