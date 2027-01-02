// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A playbook or VCS inventory written without a branch stores its repository's default branch,
// asked of the VCS provider through the connection, and never a guessed main (#1608).
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is strictly
// row-scoped (the database may be live). Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestDefaultBranch

//go:build integration
// +build integration

package ansible

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

// defaultBranchProvider is a VCS provider whose repository lookup answers per repository: a
// default branch, or the error of a host that cannot be asked. Every other method is the embedded
// nil interface and is never called by the handlers under test.
type defaultBranchProvider struct {
	vcs.ProviderService
	branches map[string]string
	asked    []string
}

func (p *defaultBranchProvider) DefaultBranch(_ context.Context, _ *models.VCSConnection, owner, repo string) (string, error) {
	p.asked = append(p.asked, owner+"/"+repo)
	branch, ok := p.branches[owner+"/"+repo]
	if !ok {
		return "", errors.New("dial tcp: connection refused")
	}
	return branch, nil
}

// noLookupProvider is a provider without a repository lookup, as GitLab and Bitbucket are.
type noLookupProvider struct{ vcs.ProviderService }

type defaultBranchFixture struct {
	*neighbourScopeFixture
	provider   *defaultBranchProvider
	connection string
	playbooks  *PlaybookHandler
	inventory  *InventoryHandler
	sfx        string
}

func setupDefaultBranch(t *testing.T) *defaultBranchFixture {
	t.Helper()
	f := setupNeighbourScope(t)
	db := f.db
	var project models.Project
	if err := db.First(&project, "id = ?", f.projectID).Error; err != nil {
		t.Fatal(err)
	}
	sfx := uuid.NewString()[:8]
	connection := &models.VCSConnection{ID: uuid.New(), OrganizationID: project.OrganizationID, Provider: models.VCSProviderGitHub, AccountName: "defbr-" + sfx, AccountType: "organization", InstallationID: "1"}
	if err := db.Create(connection).Error; err != nil {
		t.Fatal(err)
	}
	// Registered after the fixture's own cleanup, so it runs first.
	t.Cleanup(func() {
		db.Where("project_id = ? AND name LIKE ?", project.ID, "defbr-%").Delete(&models.AnsiblePlaybook{})
		db.Where("organization_id = ? AND name LIKE ?", project.OrganizationID, "defbr-%").Delete(&models.AnsibleInventory{})
		db.Where("id = ?", connection.ID).Delete(&models.VCSConnection{})
	})

	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	playbookRepo := repository.NewAnsiblePlaybookRepository(db)
	inventoryRepo := repository.NewAnsibleInventoryRepository(db)
	templateRepo := repository.NewAnsibleJobTemplateRepository(db)
	jobRepo := repository.NewAnsibleJobRepository(db)
	connectionRepo := repository.NewVCSConnectionRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), projectRepo)
	jobService := ansiblesvc.NewJobService(jobRepo, playbookRepo, inventoryRepo, templateRepo, projectRepo, nil)

	provider := &defaultBranchProvider{branches: map[string]string{
		"acme/develop-default": "develop", "acme/trunk-default": "trunk", "acme/long-default": strings.Repeat("b", 256),
	}}
	playbooks := NewPlaybookHandler(
		playbookRepo, templateRepo, jobRepo, repository.NewAnsibleScheduleRepository(db), projectRepo, orgRepo,
		authService, rbacService, nil, nil, connectionRepo, jobService,
	)
	playbooks.providers = contractProviders{provider: provider}
	inventories := NewInventoryHandler(ansiblesvc.NewInventoryService(inventoryRepo, orgRepo), inventoryRepo, orgRepo, projectRepo, authService, rbacService, nil, nil, connectionRepo)
	inventories.providers = contractProviders{provider: provider}

	f.router.POST("/defbr/organizations/:name/ansible/playbooks", playbooks.CreatePlaybookByOrganization)
	f.router.PATCH("/defbr/ansible/playbooks/:id", playbooks.UpdatePlaybook)
	f.router.POST("/defbr/organizations/:name/ansible/inventories", inventories.Create)
	f.router.PATCH("/defbr/ansible/inventories/:id", inventories.Update)
	return &defaultBranchFixture{neighbourScopeFixture: f, provider: provider, connection: connection.ID.String(), playbooks: playbooks, inventory: inventories, sfx: sfx}
}

// defaultBranchKind is one of the two resources that store a branch: how its documents name the
// attributes, and how to read back what was stored.
type defaultBranchKind struct {
	name, resourceType, collection, item string
	repository, branch, connection       string
	extra                                map[string]any
	stored                               func(t *testing.T, f *defaultBranchFixture, id string) string
}

func defaultBranchKinds() []defaultBranchKind {
	return []defaultBranchKind{
		{
			name: "playbook", resourceType: "ansible-playbooks", collection: "playbooks", item: "/defbr/ansible/playbooks/",
			repository: "vcs-repository", branch: "vcs-branch", connection: "vcs-connection", extra: map[string]any{"playbook-path": "site.yml"},
			stored: func(t *testing.T, f *defaultBranchFixture, id string) string {
				t.Helper()
				var row models.AnsiblePlaybook
				if err := f.db.First(&row, "id = ?", id).Error; err != nil {
					t.Fatal(err)
				}
				return row.VCSBranch
			},
		},
		{
			name: "VCS inventory", resourceType: "ansible-inventories", collection: "inventories", item: "/defbr/ansible/inventories/",
			repository: "vcs-repository", branch: "vcs-branch", connection: "vcs-connection", extra: map[string]any{"inventory-type": "vcs", "inventory-path": "hosts.ini"},
			stored: func(t *testing.T, f *defaultBranchFixture, id string) string {
				t.Helper()
				var row models.AnsibleInventory
				if err := f.db.First(&row, "id = ?", id).Error; err != nil {
					t.Fatal(err)
				}
				return row.VCSBranch
			},
		},
	}
}

func (f *defaultBranchFixture) create(t *testing.T, kind defaultBranchKind, name string, attrs map[string]any) (int, []byte) {
	t.Helper()
	body := map[string]any{"name": "defbr-" + name + "-" + f.sfx}
	for k, v := range kind.extra {
		body[k] = v
	}
	for k, v := range attrs {
		body[k] = v
	}
	return f.call(t, http.MethodPost, "/defbr/organizations/"+f.orgName+"/ansible/"+kind.collection,
		neighbourDocument(t, kind.resourceType, body, map[string]string{kind.connection: f.connection, "project": f.projectID.String()}, nil))
}

func (f *defaultBranchFixture) created(t *testing.T, kind defaultBranchKind, name string, attrs map[string]any) string {
	t.Helper()
	code, raw := f.create(t, kind, name, attrs)
	if code != http.StatusCreated {
		t.Fatalf("creating the %s: got %d %s, want 201", kind.name, code, raw)
	}
	return inventoryAttrID(t, raw)
}

func inventoryAttrID(t *testing.T, raw []byte) string {
	t.Helper()
	var doc struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Data.ID == "" {
		t.Fatalf("the answer carries no resource id: %s", raw)
	}
	return doc.Data.ID
}

// refusedForBranch asserts a 422 whose detail names the branch attribute, and that it names no
// guessed branch.
func refusedForBranch(t *testing.T, what string, kind defaultBranchKind, code int, raw []byte) {
	t.Helper()
	if code != http.StatusUnprocessableEntity || !strings.Contains(string(raw), kind.branch) {
		t.Errorf("%s: got %d %s, want 422 naming %s", what, code, raw, kind.branch)
	}
}

// A default branch longer than the column is refused like one the caller sends, before anything is
// stored, and never reaches the database as a failed write.
func TestDefaultBranch_LongerThanItsColumn(t *testing.T) {
	f := setupDefaultBranch(t)

	for _, kind := range defaultBranchKinds() {
		t.Run(kind.name, func(t *testing.T) {
			code, raw := f.create(t, kind, "long", map[string]any{kind.repository: "acme/long-default"})
			refusedForBranch(t, "created without a branch on a 256-character default", kind, code, raw)

			named := f.created(t, kind, "long-named", map[string]any{kind.repository: "acme/long-default", kind.branch: "main"})
			code, raw = f.call(t, http.MethodPatch, kind.item+named,
				neighbourDocument(t, kind.resourceType, map[string]any{kind.branch: ""}, nil, nil))
			refusedForBranch(t, "the branch cleared on a 256-character default", kind, code, raw)
			if got := kind.stored(t, f, named); got != "main" {
				t.Errorf("after the refused clear: stored %q, want main kept", got)
			}
		})
	}
}

func TestDefaultBranch_WrittenWithoutABranch(t *testing.T) {
	f := setupDefaultBranch(t)

	for _, kind := range defaultBranchKinds() {
		t.Run(kind.name, func(t *testing.T) {
			// Created without a branch: the repository's default, not main.
			id := f.created(t, kind, "omitted", map[string]any{kind.repository: "acme/develop-default"})
			if got := kind.stored(t, f, id); got != "develop" {
				t.Errorf("created without a branch: stored %q, want the repository's default develop", got)
			}

			// A branch the caller names is stored as named, and the provider is not asked.
			asked := len(f.provider.asked)
			named := f.created(t, kind, "named", map[string]any{kind.repository: "acme/develop-default", kind.branch: "main"})
			if got := kind.stored(t, f, named); got != "main" {
				t.Errorf("created naming main: stored %q, want main", got)
			}
			if len(f.provider.asked) != asked {
				t.Errorf("created naming a branch: the provider was asked for %v", f.provider.asked[asked:])
			}

			// A host that cannot be asked: a 422 asking for the branch, and no row.
			code, raw := f.create(t, kind, "unreachable", map[string]any{kind.repository: "acme/unreachable"})
			refusedForBranch(t, "created on a host that cannot be asked", kind, code, raw)

			// The repository changed without a branch: the new repository's default.
			code, raw = f.call(t, http.MethodPatch, kind.item+named,
				neighbourDocument(t, kind.resourceType, map[string]any{kind.repository: "acme/trunk-default"}, nil, nil))
			if code != http.StatusOK {
				t.Fatalf("changing the repository: got %d %s, want 200", code, raw)
			}
			if got := kind.stored(t, f, named); got != "trunk" {
				t.Errorf("repository changed without a branch: stored %q, want the new default trunk", got)
			}

			// The repository changed with a branch: that branch.
			code, raw = f.call(t, http.MethodPatch, kind.item+named,
				neighbourDocument(t, kind.resourceType, map[string]any{kind.repository: "acme/develop-default", kind.branch: "release"}, nil, nil))
			if code != http.StatusOK || kind.stored(t, f, named) != "release" {
				t.Errorf("repository changed naming release: got %d %s, stored %q", code, raw, kind.stored(t, f, named))
			}

			// An edit that leaves the repository alone keeps the stored branch and asks nothing.
			asked = len(f.provider.asked)
			code, raw = f.call(t, http.MethodPatch, kind.item+named,
				neighbourDocument(t, kind.resourceType, map[string]any{"description": "edited", kind.repository: "acme/develop-default"}, nil, nil))
			if code != http.StatusOK || kind.stored(t, f, named) != "release" || len(f.provider.asked) != asked {
				t.Errorf("an edit of the description: got %d %s, stored %q, asked %v", code, raw, kind.stored(t, f, named), f.provider.asked[asked:])
			}

			// The branch cleared: the repository's default again.
			code, raw = f.call(t, http.MethodPatch, kind.item+named,
				neighbourDocument(t, kind.resourceType, map[string]any{kind.branch: ""}, nil, nil))
			if code != http.StatusOK || kind.stored(t, f, named) != "develop" {
				t.Errorf("the branch cleared: got %d %s, stored %q, want develop", code, raw, kind.stored(t, f, named))
			}

			// A change to a repository whose host cannot be asked is refused and writes nothing.
			code, raw = f.call(t, http.MethodPatch, kind.item+named,
				neighbourDocument(t, kind.resourceType, map[string]any{kind.repository: "acme/unreachable"}, nil, nil))
			refusedForBranch(t, "repository changed on a host that cannot be asked", kind, code, raw)
			if got := kind.stored(t, f, named); got != "develop" {
				t.Errorf("after the refused change: stored %q, want develop kept", got)
			}
		})
	}

	// A provider without a repository lookup cannot be asked either.
	f.playbooks.providers = contractProviders{provider: noLookupProvider{}}
	f.inventory.providers = contractProviders{provider: noLookupProvider{}}
	for _, kind := range defaultBranchKinds() {
		code, raw := f.create(t, kind, "nolookup", map[string]any{kind.repository: "acme/develop-default"})
		refusedForBranch(t, "created on a provider without a repository lookup: "+kind.name, kind, code, raw)
	}
}
