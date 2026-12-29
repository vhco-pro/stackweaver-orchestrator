// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsidentity

import (
	"cmp"
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/progress"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
)

type repositoryEvidenceProvider interface {
	ListAllRepositories(context.Context, *models.VCSConnection) ([]vcs.Repository, error)
	LookupRepository(context.Context, *models.VCSConnection, string, string) (vcs.Repository, error)
	HasRepositoryCommit(context.Context, *models.VCSConnection, vcs.Repository, string) (bool, error)
}

// Each expression is evaluated again when saving, so a newer capture cannot race the fill.
type repositoryIdentityTable struct {
	name, organization, capture string
}

var repositoryIdentityTables = []repositoryIdentityTable{
	{"workspaces", "project_id IN (SELECT id FROM projects WHERE organization_id = ? AND deleted_at IS NULL)", `
		(SELECT COALESCE(cv.commit_hash, '') FROM configuration_versions cv
		 WHERE cv.workspace_id = workspaces.id AND cv.status = 'uploaded'
		   AND (cv.source = 'tfe-vcs' OR cv.vcs_connection_id IS NOT NULL OR cv.commit_hash <> '')
		 ORDER BY cv.created_at DESC, cv.id DESC LIMIT 1)`},
	{"ansible_playbooks", "project_id IN (SELECT id FROM projects WHERE organization_id = ? AND deleted_at IS NULL)", `
		COALESCE(NULLIF(last_sync_commit, ''), NULLIF(cached_commit, ''),
		         CASE WHEN published_snapshot_id IS NOT NULL OR last_sync_status IN ('success', 'successful') THEN '' END)`},
	{"ansible_inventories", "organization_id = ?", `
		COALESCE((SELECT COALESCE(wi.commit, '') FROM work_items wi
		          WHERE wi.inventory_id = ansible_inventories.id AND wi.kind = 'inventory_file_sync'
		            AND wi.status = 'completed' AND wi.sync_sequence = ansible_inventories.applied_sync_sequence
		            AND ` + repository.LiveScopeSQL("work_items", "wi") + `
		          ORDER BY wi.created_at DESC, wi.id DESC LIMIT 1),
		         CASE WHEN applied_sync_sequence > 0 OR last_sync_status = 'successful' THEN '' END)`},
	{"modules", "organization_id = ?", `
		(SELECT CASE WHEN mv.source LIKE 'git-tag:%@%' THEN regexp_replace(mv.source, '^.*@', '')
		             ELSE COALESCE(mv.source, '') END
		 FROM module_versions mv WHERE mv.module_id = modules.id
		 ORDER BY mv.published_at DESC, mv.id DESC LIMIT 1)`},
}

type repositoryIdentityRow struct {
	ID, VCSRepository                             string
	VCSRepositoryID, VCSRepositoryStatus, Capture *string
	VCSRepositoryCurrent                          *string
}

type repositoryIdentityDecision struct {
	table      repositoryIdentityTable
	before     repositoryIdentityRow
	id, status *string
}

// Decisions holds the identity and status observations made before a write.
type Decisions []repositoryIdentityDecision

// Save applies the decisions in the caller's transaction, only to rows that still match.
func (decisions Decisions) Save(tx *gorm.DB, conn models.VCSConnection) error {
	for _, decision := range decisions {
		progress.Report(tx.Statement.Context)
		if err := decision.save(tx, conn.ID, conn.OrganizationID); err != nil {
			return err
		}
	}
	return nil
}

func (table repositoryIdentityTable) live(db *gorm.DB, organizationID uuid.UUID) *gorm.DB {
	return db.Table(table.name).Scopes(repository.LiveScope(table.name)).Where(table.organization, organizationID)
}

// available applies the project of the row in the same statement that reads or updates it.
func (table repositoryIdentityTable) available(query *gorm.DB, connectionID uuid.UUID) *gorm.DB {
	return query.Scopes(repository.LiveVCSRepositoryScope(table.name, connectionID))
}

func (table repositoryIdentityTable) read(db *gorm.DB, conn models.VCSConnection) ([]repositoryIdentityRow, error) {
	var rows []repositoryIdentityRow
	if err := table.available(table.live(db, conn.OrganizationID), conn.ID).
		Where("vcs_connection_id = ? AND vcs_repository <> ''", conn.ID).
		Select("id, vcs_repository, vcs_repository_id, vcs_repository_current, vcs_repository_status, " + table.capture + " AS capture").Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("reading repository evidence for %s: %w", table.name, err)
	}
	return rows, nil
}

func (d repositoryIdentityDecision) save(tx *gorm.DB, connectionID, organizationID uuid.UUID) error {
	r := d.before
	result := d.table.available(d.table.live(tx, organizationID), connectionID).
		Where("id = ? AND vcs_connection_id = ? AND vcs_repository = ? AND vcs_repository_id IS NOT DISTINCT FROM ? AND vcs_repository_status IS NOT DISTINCT FROM ? AND vcs_repository_current IS NOT DISTINCT FROM ?",
			r.ID, connectionID, r.VCSRepository, r.VCSRepositoryID, r.VCSRepositoryStatus, r.VCSRepositoryCurrent).
		Where(d.table.capture+" IS NOT DISTINCT FROM ?", r.Capture).
		UpdateColumns(map[string]any{"vcs_repository_id": d.id, "vcs_repository_status": d.status})
	if result.Error != nil {
		return fmt.Errorf("saving repository identity for %s %s: %w", d.table.name, r.ID, result.Error)
	}
	return nil
}

// Check gathers a connection's background decisions before any are written.
func Check(ctx context.Context, tx *gorm.DB, providers *vcs.ProviderRegistry, conn models.VCSConnection) (Decisions, string, error) {
	service, err := providers.GetProvider(&conn)
	if err != nil {
		return nil, "", fmt.Errorf("selecting a VCS provider: %w", err)
	}
	provider, ok := service.(repositoryEvidenceProvider)
	if !ok {
		return nil, "", vcs.ErrNoRepositoryLookup
	}
	list, err := provider.ListAllRepositories(ctx, &conn)
	if err != nil {
		return nil, "", fmt.Errorf("reading the complete repository listing: %w", err)
	}
	progress.Report(ctx)
	accountName, err := vcs.RepositoryAccountName(ctx, service, &conn)
	if err != nil {
		return nil, "", err
	}
	byID, byName := make(map[string]vcs.Repository, len(list)), make(map[string]vcs.Repository, len(list))
	for _, repo := range list {
		progress.Report(ctx)
		owner, name, ok := vcs.RepositoryParts(conn.Provider, repo.FullName)
		if !ok || owner == "" || name == "" || repo.ID == "" {
			return nil, "", fmt.Errorf("reading the complete repository listing: a repository has incomplete identity")
		}
		if !vcs.RepositoryInAccount(&conn, accountName, repo.FullName) {
			continue
		}
		byID[repo.ID], byName[strings.ToLower(repo.FullName)] = repo, repo
	}
	var accountID string
	if github, ok := service.(*vcs.GitHubProvider); ok && conn.Narrowable() && conn.AccountID == nil {
		progress.Report(ctx)
		accountID, err = github.InstallationAccountID(ctx, &conn)
		if err != nil {
			return nil, "", err
		}
	}
	unlisted := unlistedRepositories(ctx, provider, &conn)
	var decisions Decisions
	for _, table := range repositoryIdentityTables {
		progress.Report(ctx)
		rows, err := table.read(tx, conn)
		if err != nil {
			return nil, "", err
		}
		for _, row := range rows {
			progress.Report(ctx)
			next := repositoryIdentityDecision{table: table, before: row, id: row.VCSRepositoryID}
			if row.VCSRepositoryID != nil && *row.VCSRepositoryID != "" {
				if _, exists := byID[*row.VCSRepositoryID]; !exists {
					name := row.VCSRepository
					if row.VCSRepositoryCurrent != nil {
						name = cmp.Or(*row.VCSRepositoryCurrent, name)
					}
					repo, err := unlisted(name)
					if err != nil {
						return nil, "", err
					}
					if repo.ID != *row.VCSRepositoryID {
						next.status = new("repository-not-found")
					}
				}
			} else {
				repo, exists := byName[strings.ToLower(row.VCSRepository)]
				if !exists {
					if repo, err = unlisted(row.VCSRepository); err != nil {
						return nil, "", err
					}
					if !strings.EqualFold(repo.FullName, row.VCSRepository) {
						repo = vcs.Repository{}
					}
				}
				if err := next.fill(ctx, provider, &conn, repo); err != nil {
					return nil, "", err
				}
			}
			if !sameIdentityValue(row.VCSRepositoryID, next.id) || !sameIdentityValue(row.VCSRepositoryStatus, next.status) {
				decisions = append(decisions, next)
			}
		}
	}
	return decisions, accountID, nil
}

// unlistedRepositories returns a lookup by name for repositories missing from the complete listing. GitHub
// does not list the public repositories of others to a token that can read them. It asks for each name
// once, and answers an empty repository for a name the token cannot read and for every other connection.
func unlistedRepositories(ctx context.Context, provider repositoryEvidenceProvider, conn *models.VCSConnection) func(string) (vcs.Repository, error) {
	found := make(map[string]vcs.Repository)
	return func(path string) (vcs.Repository, error) {
		key := strings.ToLower(path)
		repo, asked := found[key]
		owner, name, ok := vcs.RepositoryParts(conn.Provider, path)
		if asked || !ok || owner == "" || name == "" || !vcs.HoldsGitHubToken(conn) {
			return repo, nil
		}
		repo, err := provider.LookupRepository(ctx, conn, owner, name)
		if err != nil && !vcs.RepositoryLookupRefused(conn, err) {
			return vcs.Repository{}, fmt.Errorf("looking up the unlisted repository %q: %w", path, err)
		}
		found[key] = repo
		progress.Report(ctx)
		return repo, nil
	}
}

// fill gives a resource without a repository ID the ID of repo, or asks a person to confirm the repository.
func (d *repositoryIdentityDecision) fill(ctx context.Context, provider repositoryEvidenceProvider, conn *models.VCSConnection, repo vcs.Repository) error {
	id, err := confirmedRepositoryID(ctx, provider, conn, repo, d.before.Capture)
	if err != nil {
		return err
	}
	if id == "" {
		d.id, d.status = nil, new("confirm-repository")
	} else {
		d.id = &id
	}
	return nil
}

// confirmedRepositoryID returns the ID of repo when the evidence shows that the resource tracks it, and
// an empty ID when a person has to confirm the repository.
func confirmedRepositoryID(ctx context.Context, provider repositoryEvidenceProvider, conn *models.VCSConnection, repo vcs.Repository, capture *string) (string, error) {
	if repo.ID == "" {
		return "", nil
	}
	if capture != nil {
		// A captured revision with no recorded full hash requires a fresh user decision.
		if len(*capture) != 40 {
			return "", nil
		}
		if _, err := hex.DecodeString(*capture); err != nil {
			return "", nil
		}
		present, err := provider.HasRepositoryCommit(ctx, conn, repo, *capture)
		if err != nil || !present {
			return "", err
		}
		progress.Report(ctx)
	}
	// The listing can be stale by the time the commit was checked. Confirm that the name
	// still identifies the listed repository before using the evidence.
	owner, name, _ := vcs.RepositoryParts(conn.Provider, repo.FullName)
	found, err := provider.LookupRepository(ctx, conn, owner, name)
	if err != nil {
		return "", fmt.Errorf("confirming the listed repository %q: %w", repo.FullName, err)
	}
	if found.ID != repo.ID || !strings.EqualFold(found.FullName, repo.FullName) {
		return "", fmt.Errorf("confirming the listed repository %q: %w", repo.FullName, vcs.ErrRepositoryIdentityUnconfirmed)
	}
	return repo.ID, nil
}

func sameIdentityValue(left, right *string) bool {
	return left == right || left != nil && right != nil && *left == *right
}
