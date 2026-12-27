// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	tfe "github.com/hashicorp/go-tfe"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestWorkspaceVCSWrites(t *testing.T) {
	f := setupWorkspaceBooleans(t)
	conn := models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgID, Provider: models.VCSProviderGitHub, AccountName: "acme"}
	if err := f.db.Create(&conn).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&conn) })

	stored := func(t *testing.T, id string) models.Workspace {
		t.Helper()
		var ws models.Workspace
		if err := f.db.Take(&ws, "id = ?", id).Error; err != nil {
			t.Fatal(err)
		}
		return ws
	}

	t.Run("create without a branch", func(t *testing.T) {
		id, _, attrs := f.create(t, map[string]any{"vcs-repo": map[string]any{"identifier": "acme/infra"}})
		if got := stored(t, id).VCSBranch; got != "" {
			t.Errorf("stored branch = %q, want empty", got)
		}
		if repo, ok := attrs["vcs-repo"].(map[string]any); !ok || repo["branch"] != "" {
			t.Errorf("response vcs-repo = %v, want an empty branch", attrs["vcs-repo"])
		}
		if got := attrs["vcs-branch"]; got != "" {
			t.Errorf("response vcs-branch = %#v, want empty", got)
		}
	})

	server := httptest.NewServer(f.router)
	t.Cleanup(server.Close)
	client, err := tfe.NewClient(&tfe.Config{Address: server.URL, Token: "test", HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	for _, byID := range []bool{false, true} {
		t.Run(fmt.Sprintf("by ID %t", byID), func(t *testing.T) {
			id, name, _ := f.create(t, map[string]any{
				"vcs-repo":          map[string]any{"identifier": "acme/infra", "branch": "release", "ingress-submodules": true},
				"working-directory": "infra",
			})
			path := "/api/v2/organizations/" + f.orgName + "/workspaces/" + name
			if byID {
				path = "/api/v2/workspaces/" + id
			}
			t.Run("empty flat repository on a linked workspace", func(t *testing.T) {
				if err := f.db.Model(&models.Workspace{}).Where("id = ?", id).Update("vcs_connection_id", conn.ID).Error; err != nil {
					t.Fatal(err)
				}
				before := stored(t, id)
				code, _, _ := f.do(t, http.MethodPatch, path, map[string]any{"vcs-repository": ""})
				after := stored(t, id)
				if code != http.StatusUnprocessableEntity || after.VCSRepository != before.VCSRepository ||
					after.VCSLinkGeneration != before.VCSLinkGeneration {
					t.Errorf("empty repository returned %d and stored repository %q at generation %d, want 422 and %q at generation %d",
						code, after.VCSRepository, after.VCSLinkGeneration, before.VCSRepository, before.VCSLinkGeneration)
				}
			})
			t.Run("connection alone on a disconnected workspace", func(t *testing.T) {
				unlinkedID, unlinkedName, _ := f.create(t, nil)
				unlinkedPath := "/api/v2/organizations/" + f.orgName + "/workspaces/" + unlinkedName
				if byID {
					unlinkedPath = "/api/v2/workspaces/" + unlinkedID
				}
				before := stored(t, unlinkedID)
				code, _, _ := f.do(t, http.MethodPatch, unlinkedPath, map[string]any{"vcs-connection-id": conn.ID})
				after := stored(t, unlinkedID)
				if code != http.StatusUnprocessableEntity || after.VCSConnectionID != nil ||
					after.VCSLinkGeneration != before.VCSLinkGeneration {
					t.Errorf("connection alone returned %d and stored connection %v at generation %d, want 422 and no connection at generation %d",
						code, after.VCSConnectionID, after.VCSLinkGeneration, before.VCSLinkGeneration)
				}
			})
			for _, step := range []struct {
				name  string
				attrs map[string]any
				code  int
				repo  string
				want  string
			}{
				{"nested branch absent", map[string]any{"vcs-repo": map[string]any{"identifier": "acme/infra"}}, 200, "acme/infra", "release"},
				{"nested branch empty", map[string]any{"vcs-repo": map[string]any{"identifier": "acme/infra", "branch": ""}}, 200, "acme/infra", ""},
				{"flat branch empty", map[string]any{"vcs-branch": ""}, 200, "acme/infra", ""},
				{"nested explicit branch", map[string]any{"vcs-repo": map[string]any{"identifier": "acme/infra", "branch": "trunk"}}, 200, "acme/infra", "trunk"},
				{"flat repository with branch absent", map[string]any{"vcs-repository": "acme/other"}, 200, "acme/other", "release"},
				{"changed repository with branch absent", map[string]any{"vcs-repo": map[string]any{"identifier": "acme/other"}}, 200, "acme/other", ""},
				{"disconnect and repository", map[string]any{"vcs-repo": nil, "vcs-repository": ""}, 422, "acme/infra", "release"},
				{"disconnect and branch", map[string]any{"vcs-connection-id": nil, "vcs-branch": ""}, 422, "acme/infra", "release"},
				{"disconnect and connection", map[string]any{"vcs-repo": nil, "vcs-connection-id": conn.ID}, 422, "acme/infra", "release"},
				{"flat disconnect and nested repo", map[string]any{"vcs-connection-id": nil, "vcs-repo": map[string]any{"identifier": "acme/infra"}}, 422, "acme/infra", "release"},
				{"conflicting repositories", map[string]any{"vcs-repo": map[string]any{"identifier": "acme/infra"}, "vcs-repository": ""}, 422, "acme/infra", "release"},
				{"conflicting branches", map[string]any{"vcs-repo": map[string]any{"identifier": "acme/infra", "branch": ""}, "vcs-branch": "release"}, 422, "acme/infra", "release"},
				{"conflicting connections", map[string]any{"vcs-repo": map[string]any{"identifier": "acme/infra", "oauth-token-id": conn.ID}, "vcs-connection-id": uuid.New()}, 422, "acme/infra", "release"},
				{"missing identifier", map[string]any{"vcs-repo": map[string]any{"branch": ""}}, 422, "acme/infra", "release"},
				{"tags regex refused", map[string]any{"vcs-repo": map[string]any{"identifier": "acme/infra", "tags-regex": "v.*"}}, 422, "acme/infra", "release"},
				{"clear tags regex", map[string]any{"vcs-repo": map[string]any{"identifier": "acme/infra", "tags-regex": ""}}, 200, "acme/infra", "release"},
			} {
				t.Run(step.name, func(t *testing.T) {
					if err := f.db.Model(&models.Workspace{}).Where("id = ?", id).Updates(map[string]any{
						"vcs_branch": "release", "vcs_repository": "acme/infra", "vcs_tags_regex": "legacy",
					}).Error; err != nil {
						t.Fatal(err)
					}
					code, _, attrs := f.do(t, http.MethodPatch, path, step.attrs)
					ws := stored(t, id)
					if code != step.code || ws.VCSBranch != step.want || ws.VCSRepository != step.repo {
						t.Errorf("status, stored repository and branch = %d, %q, %q; want %d, %q, %q",
							code, ws.VCSRepository, ws.VCSBranch, step.code, step.repo, step.want)
					}
					wantTags := "legacy"
					if step.name == "clear tags regex" {
						wantTags = ""
					}
					if ws.VCSTagsRegex != wantTags {
						t.Errorf("tags regex = %q, want %q", ws.VCSTagsRegex, wantTags)
					}
					if code == 200 {
						if repo, ok := attrs["vcs-repo"].(map[string]any); !ok || repo["branch"] != step.want {
							t.Errorf("response vcs-repo = %v, want branch %q", attrs["vcs-repo"], step.want)
						}
						if got := attrs["vcs-branch"]; got != step.want {
							t.Errorf("response vcs-branch = %#v, want %q", got, step.want)
						}
					}
				})
			}

			t.Run("generic git", func(t *testing.T) {
				gitConn := models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgID, Provider: models.VCSProviderGit, AccountName: "git"}
				if err := f.db.Create(&gitConn).Error; err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { f.db.Delete(&gitConn) })
				// A Generic Git connection needs a valid path and an explicit branch, whichever setting changes.
				for _, step := range []struct {
					name   string
					from   uuid.UUID
					branch string
					attrs  map[string]any
					code   int
				}{
					{"git flat branch cleared", gitConn.ID, "release", map[string]any{"vcs-branch": ""}, 422},
					{"git nested branch cleared", gitConn.ID, "release", map[string]any{"vcs-repo": map[string]any{"identifier": "acme/infra", "branch": ""}}, 422},
					{"git repository changed without a branch", gitConn.ID, "release", map[string]any{"vcs-repo": map[string]any{"identifier": "acme/other"}}, 422},
					{"git invalid path", gitConn.ID, "release", map[string]any{"vcs-repository": "../infra"}, 422},
					{"git invalid branch", gitConn.ID, "release", map[string]any{"vcs-branch": "a..b"}, 422},
					{"git branch changed", gitConn.ID, "release", map[string]any{"vcs-branch": "trunk"}, 200},
					{"connection changed to git with a branch", conn.ID, "release", map[string]any{"vcs-connection-id": gitConn.ID}, 200},
					{"connection changed to git without a branch", conn.ID, "", map[string]any{"vcs-connection-id": gitConn.ID}, 422},
					{"connection changed from git, branch cleared", gitConn.ID, "release", map[string]any{"vcs-connection-id": conn.ID, "vcs-branch": ""}, 200},
					{"git disconnected", gitConn.ID, "release", map[string]any{"vcs-repo": nil}, 200},
				} {
					t.Run(step.name, func(t *testing.T) {
						if err := f.db.Model(&models.Workspace{}).Where("id = ?", id).Updates(map[string]any{
							"vcs_connection_id": step.from, "vcs_branch": step.branch, "vcs_repository": "acme/infra",
						}).Error; err != nil {
							t.Fatal(err)
						}
						before := stored(t, id)
						code, _, raw := f.do(t, http.MethodPatch, path, step.attrs)
						if code != step.code {
							t.Fatalf("update answered %d %v, want %d", code, raw, step.code)
						}
						if after := stored(t, id); code == http.StatusUnprocessableEntity && (*after.VCSConnectionID != *before.VCSConnectionID ||
							after.VCSRepository != before.VCSRepository || after.VCSBranch != before.VCSBranch || after.VCSLinkGeneration != before.VCSLinkGeneration) {
							t.Errorf("a refused update stored %q at %q on %s", after.VCSRepository, after.VCSBranch, after.VCSConnectionID)
						}
					})
				}
			})

			checkDisconnected := func(t *testing.T) {
				t.Helper()
				ws := stored(t, id)
				if ws.VCSConnectionID != nil || ws.VCSRepository != "" || ws.VCSBranch != "" ||
					ws.VCSProvider != "" || ws.VCSWebhookSecret != "" || ws.VCSIngressSubmodules || ws.VCSTagsRegex != "" ||
					ws.WorkingDirectory != "infra" || !ws.AutoQueueRuns {
					t.Errorf("disconnect left repository settings or changed unrelated settings for %s", id)
				}
				req := httptest.NewRequest(http.MethodGet, path, nil)
				rec := httptest.NewRecorder()
				f.router.ServeHTTP(rec, req)
				if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"vcs-repo":null`) ||
					!strings.Contains(rec.Body.String(), `"vcs-branch":""`) {
					t.Errorf("read after disconnect = %d %s", rec.Code, rec.Body.String())
				}
			}

			for _, disconnect := range []string{"stock client", "flat null"} {
				t.Run(disconnect, func(t *testing.T) {
					if err := f.db.Model(&models.Workspace{}).Where("id = ?", id).Updates(map[string]any{
						"vcs_connection_id": conn.ID, "vcs_repository": "acme/infra", "vcs_branch": "release",
						"vcs_provider": "github", "vcs_webhook_secret": "fixture", "vcs_ingress_submodules": true, "vcs_tags_regex": "legacy",
					}).Error; err != nil {
						t.Fatal(err)
					}
					if disconnect == "flat null" {
						if code, _, _ := f.do(t, http.MethodPatch, path, map[string]any{"vcs-connection-id": nil}); code != 200 {
							t.Errorf("flat null returned %d, want 200", code)
						}
					} else {
						var err error
						if byID {
							_, err = client.Workspaces.RemoveVCSConnectionByID(t.Context(), id)
						} else {
							_, err = client.Workspaces.RemoveVCSConnection(t.Context(), f.orgName, name)
						}
						if err != nil {
							t.Errorf("stock client disconnect: %v", err)
						}
					}
					checkDisconnected(t)
				})
			}
		})
	}
}

func TestWorkspaceVCSUnrelatedUpdateKeepsDisconnect(t *testing.T) {
	f := setupWorkspaceBooleans(t)
	for _, byID := range []bool{false, true} {
		t.Run(fmt.Sprintf("by ID %t", byID), func(t *testing.T) {
			id, name, _ := f.create(t, map[string]any{"vcs-repo": map[string]any{"identifier": "acme/infra", "branch": "release"}})
			path := "/api/v2/organizations/" + f.orgName + "/workspaces/" + name
			if byID {
				path = "/api/v2/workspaces/" + id
			}
			tx := f.db.Begin()
			t.Cleanup(func() { _ = tx.Rollback().Error })
			ws, _, err := repository.NewWorkspaceRepository(tx).UpdateVCSLink(t.Context(), id, repository.WorkspaceVCSUpdate{Disconnect: true})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPatch, path, strings.NewReader(`{"data":{"type":"workspaces","attributes":{"description":"edited"}}}`))
			rec := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				defer close(done)
				f.router.ServeHTTP(rec, req)
			}()
			awaitWorkspaceLockWait(t, f.db)
			if err := tx.Commit().Error; err != nil {
				t.Fatal(err)
			}
			<-done
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"vcs-repo":null`) {
				t.Errorf("ordinary edit answered %d without a disconnected repository", rec.Code)
			}
			var stored models.Workspace
			if err := f.db.Take(&stored, "id = ?", id).Error; err != nil {
				t.Fatal(err)
			}
			if stored.VCSRepository != "" || stored.VCSBranch != "" || stored.VCSLinkGeneration != ws.VCSLinkGeneration || stored.Description != "edited" {
				t.Errorf("ordinary edit stored repository %q branch %q generation %d description %q",
					stored.VCSRepository, stored.VCSBranch, stored.VCSLinkGeneration, stored.Description)
			}
		})
	}
}
