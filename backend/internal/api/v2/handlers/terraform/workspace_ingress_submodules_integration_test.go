// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// vcs-repo.ingress-submodules (#1628, AC-11) is optional in a request, as in go-tfe: an update that
// leaves it out, or sends null, keeps the stored value on both update routes, so a client that only
// changes the branch does not turn the submodules off. Cleanup is row-scoped. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run 'TestWorkspaceIngressSubmodules'

//go:build integration

package terraform

import (
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

func TestWorkspaceIngressSubmodules_Update(t *testing.T) {
	f := setupWorkspaceBooleans(t)
	repo := func(members map[string]any) map[string]any {
		out := map[string]any{"identifier": "acme/network", "branch": "main"}
		for k, v := range members {
			out[k] = v
		}
		return map[string]any{"vcs-repo": out}
	}
	stored := func(id string) bool {
		t.Helper()
		var ws models.Workspace
		if err := f.db.First(&ws, "id = ?", id).Error; err != nil {
			t.Fatal(err)
		}
		return ws.VCSIngressSubmodules
	}

	id, _, _ := f.create(t, repo(nil))
	if stored(id) {
		t.Error("a workspace created without the member includes submodules")
	}

	id, name, _ := f.create(t, repo(map[string]any{"ingress-submodules": true}))
	if !stored(id) {
		t.Fatal("a workspace created with true does not include submodules")
	}
	for route, path := range map[string]string{
		"by id":   "/api/v2/workspaces/" + id,
		"by name": "/api/v2/organizations/" + f.orgName + "/workspaces/" + name,
	} {
		for _, step := range []struct {
			name    string
			members map[string]any
			want    bool
		}{
			{"true", map[string]any{"ingress-submodules": true}, true},
			{"left out", map[string]any{"branch": "next"}, true},
			{"null", map[string]any{"ingress-submodules": nil}, true},
			{"false", map[string]any{"ingress-submodules": false}, false},
			{"left out after false", nil, false},
		} {
			if code, _, _ := f.do(t, http.MethodPatch, path, repo(step.members)); code != http.StatusOK {
				t.Fatalf("%s, %s: PATCH = %d", route, step.name, code)
			}
			if got := stored(id); got != step.want {
				t.Errorf("%s, %s: ingress-submodules = %v, want %v", route, step.name, got, step.want)
			}
		}
	}
}
