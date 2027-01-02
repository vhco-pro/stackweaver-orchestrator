// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

type ansibleRepositoryLookup struct {
	*defaultBranchProvider
}

func (ansibleRepositoryLookup) ListAllRepositories(context.Context, *models.VCSConnection) ([]vcs.Repository, error) {
	return []vcs.Repository{{ID: "43", FullName: "acme/old"}, {ID: "42", FullName: "acme/new"}}, nil
}

func (p ansibleRepositoryLookup) LookupRepository(_ context.Context, _ *models.VCSConnection, owner, repo string) (vcs.Repository, error) {
	if strings.HasSuffix(repo, "-default") {
		return vcs.Repository{ID: "42", FullName: owner + "/" + repo}, nil
	}
	name := owner + "/" + repo
	id, ok := map[string]string{"acme/old": "43", "acme/new": "42", "acme/switch": "44", "other/shared": "45"}[name]
	if !ok {
		return vcs.Repository{}, &vcs.CallError{Status: http.StatusNotFound}
	}
	return vcs.Repository{ID: id, FullName: name}, nil
}

func TestDefaultBranchFollowsRepositoryIdentity(t *testing.T) {
	f := setupDefaultBranch(t)
	f.provider.branches["acme/old"] = "replacement-default"
	f.provider.branches["acme/new"] = "tracked-default"
	providers := contractProviders{provider: ansibleRepositoryLookup{f.provider}}
	require.NoError(t, f.db.Model(&models.VCSConnection{}).Where("id = ?", f.connection).Update("account_name", "acme").Error)
	f.playbooks.providers, f.inventory.providers = providers, providers

	for _, kind := range defaultBranchKinds() {
		t.Run(kind.name, func(t *testing.T) {
			id := f.created(t, kind, "repository-branch", map[string]any{kind.repository: "acme/old", kind.branch: "production"})
			require.NoError(t, f.db.Table("ansible_"+kind.collection).Where("id = ?", id).Update("vcs_repository_id", "42").Error)
			status, body := f.call(t, http.MethodPatch, kind.item+id,
				neighbourDocument(t, kind.resourceType, map[string]any{kind.branch: ""}, nil, nil))
			require.Equal(t, http.StatusOK, status, "%s", body)
			require.Equal(t, "tracked-default", kind.stored(t, f, id))
		})
	}
}

func TestAnsibleRepositoryIdentityAPI(t *testing.T) {
	f := setupDefaultBranch(t)
	providers := contractProviders{provider: ansibleRepositoryLookup{f.provider}}
	require.NoError(t, f.db.Model(&models.VCSConnection{}).Where("id = ?", f.connection).Update("account_name", "acme").Error)
	f.playbooks.providers = providers
	f.inventory.providers = providers
	f.router.GET("/defbr/ansible/playbooks/:id", f.playbooks.GetPlaybook)
	f.router.GET("/defbr/ansible/inventories/:id", f.inventory.Get)

	for _, kind := range defaultBranchKinds() {
		t.Run(kind.name, func(t *testing.T) {
			id := f.created(t, kind, "repository-identity", map[string]any{kind.repository: "acme/old", kind.branch: "main"})
			table := "ansible_" + kind.collection
			path := kind.item + id
			seed := func(t *testing.T) {
				t.Helper()
				require.NoError(t, f.db.Table(table).Where("id = ?", id).Updates(map[string]any{
					"vcs_repository": "acme/old", "vcs_repository_id": "42", "vcs_repository_current": "acme/new",
				}).Error)
			}
			seed(t)
			t.Run("read renamed binding", func(t *testing.T) {
				status, raw := f.call(t, http.MethodGet, path, "")
				require.Equal(t, http.StatusOK, status, "%s", raw)
				var doc struct {
					Data struct {
						Attributes map[string]any
					}
				}
				require.NoError(t, json.Unmarshal(raw, &doc))
				require.Equal(t, "acme/old", doc.Data.Attributes[kind.repository])
				require.Equal(t, "acme/new", doc.Data.Attributes["vcs-repository-current"])
				require.Equal(t, "42", doc.Data.Attributes["vcs-repository-id"])
				require.Equal(t, "connected", doc.Data.Attributes["vcs-status"])
			})

			for _, step := range []struct {
				label, sentName, sentID, name, id, current string
				status                                     int
			}{
				{"repeat the configured name", "acme/old", "", "acme/old", "42", "acme/new", 200},
				{"pick the replacement explicitly", "acme/old", "43", "acme/old", "43", "", 200},
				{"switch by name", "acme/switch", "", "acme/switch", "44", "", 200},
				{"reject another owner on a GitHub App connection", "other/shared", "", "acme/old", "42", "acme/new", 422},
				{"reject the wrong ID", "acme/old", "42", "acme/old", "42", "acme/new", 422},
				{"reject a missing repository", "acme/missing", "", "acme/old", "42", "acme/new", 422},
			} {
				t.Run(step.label, func(t *testing.T) {
					seed(t)
					attrs := map[string]any{kind.repository: step.sentName, kind.branch: "main"}
					if step.sentID != "" {
						attrs["vcs-repository-id"] = step.sentID
					}
					status, raw := f.call(t, http.MethodPatch, path, neighbourDocument(t, kind.resourceType, attrs, nil, nil))
					var stored struct {
						VCSRepository                         string
						VCSRepositoryID, VCSRepositoryCurrent *string
					}
					require.NoError(t, f.db.Table(table).Where("id = ?", id).Take(&stored).Error)
					require.Equal(t, step.status, status, "%s", raw)
					require.Equal(t, step.name, stored.VCSRepository)
					require.NotNil(t, stored.VCSRepositoryID)
					require.Equal(t, step.id, *stored.VCSRepositoryID)
					if step.current == "" {
						require.Nil(t, stored.VCSRepositoryCurrent)
					} else {
						require.NotNil(t, stored.VCSRepositoryCurrent)
						require.Equal(t, step.current, *stored.VCSRepositoryCurrent)
					}
				})
			}

			t.Run("switch to another owner the token can read", func(t *testing.T) {
				seed(t)
				connection := f.db.Model(&models.VCSConnection{}).Where("id = ?", f.connection).Session(&gorm.Session{})
				require.NoError(t, connection.Update("installation_id", "").Error)
				t.Cleanup(func() { require.NoError(t, connection.Update("installation_id", "1").Error) })
				status, raw := f.call(t, http.MethodPatch, path,
					neighbourDocument(t, kind.resourceType, map[string]any{kind.repository: "other/shared", kind.branch: "main"}, nil, nil))
				require.Equal(t, http.StatusOK, status, "%s", raw)
				var stored struct{ VCSRepository, VCSRepositoryID string }
				require.NoError(t, f.db.Table(table).Where("id = ?", id).Take(&stored).Error)
				require.Equal(t, "other/shared", stored.VCSRepository)
				require.Equal(t, "45", stored.VCSRepositoryID)
			})
		})
	}
}

// A repository that was made again under its old name has another ID. What was synced from the one before is no
// snapshot of it, in cached mode and within a cache timeout (#549).
func TestPlaybookSnapshotEndsWithItsRepository(t *testing.T) {
	f := setupDefaultBranch(t)
	require.NoError(t, f.db.Model(&models.VCSConnection{}).Where("id = ?", f.connection).Update("account_name", "acme").Error)
	f.playbooks.providers = contractProviders{provider: ansibleRepositoryLookup{f.provider}}
	kind := defaultBranchKinds()[0]
	require.Equal(t, "playbooks", kind.collection)
	id := f.created(t, kind, "repository-made-again", map[string]any{kind.repository: "acme/old", kind.branch: "main"})
	var playbook models.AnsiblePlaybook
	require.NoError(t, f.db.Take(&playbook, "id = ?", id).Error)

	for _, tc := range []struct {
		name  string
		attrs map[string]any
		keeps bool
	}{
		{"the repository of today", map[string]any{kind.repository: "acme/old", "vcs-repository-id": "43"}, false},
		{"another description", map[string]any{"description": "edited"}, true},
		{"the same name again", map[string]any{kind.repository: "acme/old"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, f.db.Model(&playbook).Updates(map[string]any{
				"vcs_repository_id": "42", "published_snapshot_source": playbook.SnapshotSource(),
			}).Error)
			status, raw := f.call(t, http.MethodPatch, kind.item+id, neighbourDocument(t, kind.resourceType, tc.attrs, nil, nil))
			require.Equal(t, http.StatusOK, status, "%s", raw)
			var stored models.AnsiblePlaybook
			require.NoError(t, f.db.Take(&stored, "id = ?", id).Error)
			require.Equal(t, tc.keeps, stored.PublishedSnapshotSource == stored.SnapshotSource())
		})
	}

	t.Run("the repository it already has", func(t *testing.T) {
		require.NoError(t, f.db.Model(&playbook).Updates(map[string]any{
			"vcs_repository_id": "43", "published_snapshot_source": playbook.SnapshotSource(),
		}).Error)
		status, raw := f.call(t, http.MethodPatch, kind.item+id, neighbourDocument(t, kind.resourceType,
			map[string]any{kind.repository: "acme/old", "vcs-repository-id": "43"}, nil, nil))
		require.Equal(t, http.StatusOK, status, "%s", raw)
		var stored models.AnsiblePlaybook
		require.NoError(t, f.db.Take(&stored, "id = ?", id).Error)
		require.Equal(t, stored.SnapshotSource(), stored.PublishedSnapshotSource)
	})
}

func TestPlaybookImportChecksSelectedRepository(t *testing.T) {
	f := setupDefaultBranch(t)
	require.NoError(t, f.db.Model(&models.VCSConnection{}).Where("id = ?", f.connection).Update("account_name", "acme").Error)
	f.playbooks.providers = contractProviders{provider: ansibleRepositoryLookup{f.provider}}
	const route = "/defbr/organizations/:name/ansible/playbooks/actions"
	f.router.POST(route+"/find-or-create", f.playbooks.FindOrCreatePlaybook)
	f.router.POST(route+"/bulk-import", f.playbooks.BulkImportPlaybooks)

	for _, action := range []string{"find-or-create", "bulk-import"} {
		t.Run(action, func(t *testing.T) {
			name := "defbr-" + action + "-" + f.sfx
			attrs := map[string]any{
				"repository": "acme/old", "branch": "main", "vcs-connection-id": f.connection,
				"vcs-repository-id": "42", "project-id": f.projectID,
			}
			if action == "bulk-import" {
				attrs["playbooks"] = []map[string]string{{"name": name, "path": name + ".yml"}}
			} else {
				attrs["name"], attrs["path"] = name, name+".yml"
			}
			path := strings.Replace(route, ":name", f.orgName, 1) + "/" + action
			send := func() (int, []byte) {
				return f.call(t, http.MethodPost, path, neighbourDocument(t, playbooksType, attrs, nil, nil))
			}
			status, body := send()
			require.Equal(t, http.StatusUnprocessableEntity, status, "%s", body)
			var count int64
			require.NoError(t, f.db.Model(&models.AnsiblePlaybook{}).Where("project_id = ? AND name = ?", f.projectID, name).Count(&count).Error)
			require.Zero(t, count)

			attrs["vcs-repository-id"] = "43"
			status, body = send()
			if action == "bulk-import" {
				require.Equal(t, http.StatusOK, status, "%s", body)
			} else {
				require.Equal(t, http.StatusCreated, status, "%s", body)
			}
			var row models.AnsiblePlaybook
			require.NoError(t, f.db.Where("project_id = ? AND name = ?", f.projectID, name).Take(&row).Error)
			require.NotNil(t, row.VCSRepositoryID)
			require.Equal(t, "43", *row.VCSRepositoryID)
			// A picked ID can find a playbook registered before repository IDs were stored.
			require.NoError(t, f.db.Model(&row).UpdateColumns(map[string]any{
				"vcs_repository_id": nil, "vcs_repository_status": "confirm-repository",
			}).Error)
			duplicate := name + "-duplicate"
			if action == "bulk-import" {
				attrs["playbooks"] = []map[string]string{{"name": duplicate, "path": name + ".yml"}}
			} else {
				attrs["name"] = duplicate
			}
			status, body = send()
			require.Equal(t, http.StatusOK, status, "%s", body)
			require.Contains(t, string(body), row.ID.String())
			require.NoError(t, f.db.Model(&models.AnsiblePlaybook{}).Where("project_id = ? AND name = ?", f.projectID, duplicate).Count(&count).Error)
			require.Zero(t, count)
		})
	}
}
