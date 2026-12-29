// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsidentity

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
)

// CheckDelivery follows confirmed renames and fills IDs for resources that still match by name.
func CheckDelivery(ctx context.Context, db *gorm.DB, providers *vcs.ProviderRegistry, conn models.VCSConnection, name, id string) error {
	owner, repoName, ok := vcs.RepositoryParts(conn.Provider, name)
	if !ok {
		return nil
	}
	db = db.WithContext(ctx)
	var decisions, renames Decisions
	for _, table := range repositoryIdentityTables {
		rows, err := table.read(db.Where(`((vcs_repository_id = ? AND COALESCE(NULLIF(vcs_repository_current, ''), vcs_repository) <> ?)
			OR (COALESCE(vcs_repository_id, '') = '' AND LOWER(vcs_repository) = LOWER(?)))`, id, name, name), conn)
		if err != nil {
			return err
		}
		for _, row := range rows {
			decision := repositoryIdentityDecision{table: table, before: row}
			if row.VCSRepositoryID != nil && *row.VCSRepositoryID == id {
				renames = append(renames, decision)
			} else {
				decisions = append(decisions, decision)
			}
		}
	}
	if len(decisions) == 0 && len(renames) == 0 {
		return nil
	}

	service, err := providers.GetProvider(&conn)
	if err != nil {
		return err
	}
	accountName, err := vcs.RepositoryAccountName(ctx, service, &conn)
	if err != nil {
		return err
	}
	if conn.Provider == models.VCSProviderGitHub && !strings.EqualFold(owner, accountName) {
		return nil
	}
	provider, ok := service.(repositoryEvidenceProvider)
	if !ok {
		return vcs.ErrNoRepositoryLookup
	}
	repo, err := provider.LookupRepository(ctx, &conn, owner, repoName)
	if err != nil {
		return fmt.Errorf("confirming the delivered repository %q: %w", name, err)
	}
	if repo.ID != id || !strings.EqualFold(repo.FullName, name) {
		return nil
	}
	for i := range decisions {
		if err := decisions[i].fill(ctx, provider, &conn, repo); err != nil {
			return err
		}
	}

	return db.Transaction(func(tx *gorm.DB) error {
		for _, rename := range renames {
			row := rename.before
			current := row.VCSRepository
			if row.VCSRepositoryCurrent != nil && *row.VCSRepositoryCurrent != "" {
				current = *row.VCSRepositoryCurrent
			}
			if current == repo.FullName {
				continue
			}
			binding := vcs.RepositoryBinding{ID: row.VCSRepositoryID, ConfiguredName: row.VCSRepository, CurrentName: row.VCSRepositoryCurrent}
			resource := rename.table.available(rename.table.live(tx, conn.OrganizationID), conn.ID)
			err := vcs.RecordRepositoryRename(ctx, resource, &conn, row.ID, binding, repo.FullName)
			if err != nil && !errors.Is(err, vcs.ErrRepositoryIdentityUnconfirmed) {
				return err
			}
		}
		if err := decisions.Save(tx, conn); err != nil {
			return err
		}
		// Follow the same resource-before-connection lock order as removal.
		if err := repository.LockVCSConnectionForReference(tx, conn.ID); err != nil {
			return fmt.Errorf("locking the VCS connection before saving repository identity: %w", err)
		}
		var current struct{ ID uuid.UUID }
		err := tx.Model(&models.VCSConnection{}).Scopes(repository.LiveScope("vcs_connections")).
			Select("id").Take(&current, "id = ? AND organization_id = ? AND updated_at = ?", conn.ID, conn.OrganizationID, conn.UpdatedAt).Error
		if err != nil {
			return fmt.Errorf("checking the VCS connection before saving repository identity: %w", err)
		}
		return nil
	})
}
