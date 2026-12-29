// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsidentity

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	svcaudit "github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/progress"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var errReattachChanged = errors.New("the VCS connection changed during reattachment")

type detachedRepository struct {
	ID                     string
	VCSRepository          string
	VCSRepositoryID        string
	VCSRepositoryCurrent   *string
	VCSDetachedAccountName *string
}

type repositoryReattach struct {
	table repositoryIdentityTable
	row   detachedRepository
	name  string
}

// FinishReattach commits the resource updates and their outcome together. Provider or database
// errors leave the connection pending. A competing completion returns the stored outcome.
func FinishReattach(ctx context.Context, db *gorm.DB, providers *vcs.ProviderRegistry, conn models.VCSConnection) (*models.VCSReattachOutcome, error) {
	if conn.ReattachPendingAt == nil || !conn.Narrowable() || conn.AccountID == nil || *conn.AccountID == "" {
		return conn.LastReattach, nil
	}
	db = db.WithContext(ctx)
	updates, err := reattachRepositories(ctx, db, providers, conn)
	if err != nil {
		return nil, err
	}
	progress.Report(ctx)
	outcome := &models.VCSReattachOutcome{At: time.Now().UTC(), Counts: make(map[string]models.VCSReattachCount)}
	err = db.Transaction(func(tx *gorm.DB) error {
		if err := attachRepositories(tx, conn, updates, outcome); err != nil {
			return err
		}
		progress.Report(ctx)
		if err := attachCredentials(tx, conn, outcome); err != nil {
			return err
		}
		progress.Report(ctx)
		return recordReattach(ctx, tx, conn, outcome)
	})
	if errors.Is(err, errReattachChanged) {
		stored, err := repository.NewVCSConnectionRepository(db).GetInOrganization(ctx, conn.ID, conn.OrganizationID)
		if err == nil && stored.ReattachPendingAt == nil {
			return stored.LastReattach, nil
		}
	}
	if err != nil {
		return nil, err
	}
	return outcome, nil
}

func detachedResources(query *gorm.DB, conn models.VCSConnection) *gorm.DB {
	return query.
		Where("vcs_connection_id IS NULL AND vcs_detached_provider = ? AND vcs_detached_account_id = ?", conn.Provider, conn.AccountID)
}

func reattachRepositories(ctx context.Context, db *gorm.DB, providers *vcs.ProviderRegistry, conn models.VCSConnection) ([]repositoryReattach, error) {
	service, err := providers.GetProvider(&conn)
	if err != nil {
		return nil, err
	}
	provider, ok := service.(repositoryEvidenceProvider)
	if !ok {
		return nil, vcs.ErrNoRepositoryLookup
	}
	list, err := provider.ListAllRepositories(ctx, &conn)
	if err != nil {
		return nil, fmt.Errorf("listing repositories for reattachment: %w", err)
	}
	progress.Report(ctx)
	accountName, err := vcs.RepositoryAccountName(ctx, service, &conn)
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(list))
	for _, repo := range list {
		progress.Report(ctx)
		owner, _, ok := vcs.RepositoryParts(conn.Provider, repo.FullName)
		if !ok || repo.ID == "" {
			return nil, fmt.Errorf("listing repositories for reattachment: a repository has incomplete identity")
		}
		if strings.EqualFold(owner, accountName) {
			names[repo.ID] = repo.FullName
		}
	}
	checked := make(map[string]string)
	var updates []repositoryReattach
	for _, table := range repositoryIdentityTables {
		progress.Report(ctx)
		var rows []detachedRepository
		err := detachedResources(table.available(table.live(db, conn.OrganizationID), conn.ID), conn).
			Select("id, vcs_repository, vcs_repository_id, vcs_repository_current, vcs_detached_account_name").
			Where("COALESCE(vcs_repository_id, '') <> ''").Order("id").Scan(&rows).Error
		if err != nil {
			return nil, fmt.Errorf("reading detached %s: %w", table.name, err)
		}
		for _, row := range rows {
			progress.Report(ctx)
			name, visible := names[row.VCSRepositoryID]
			if !visible {
				continue
			}
			confirmed, ok := checked[row.VCSRepositoryID]
			if !ok {
				owner, repoName, _ := vcs.RepositoryParts(conn.Provider, name)
				repo, err := provider.LookupRepository(ctx, &conn, owner, repoName)
				if err != nil {
					return nil, fmt.Errorf("checking the name of repository %q before reattachment: %w", name, err)
				}
				if repo.ID != row.VCSRepositoryID || !strings.EqualFold(repo.FullName, name) {
					return nil, vcs.ErrRepositoryIdentityUnconfirmed
				}
				confirmed = repo.FullName
				checked[row.VCSRepositoryID] = confirmed
			}
			updates = append(updates, repositoryReattach{table: table, row: row, name: confirmed})
		}
	}
	return updates, nil
}

func attachRepositories(tx *gorm.DB, conn models.VCSConnection, updates []repositoryReattach, outcome *models.VCSReattachOutcome) error {
	ctx := tx.Statement.Context
	workspaces := repository.NewWorkspaceRepository(tx)
	for _, update := range updates {
		progress.Report(ctx)
		if update.table.name != "workspaces" {
			continue
		}
		if err := workspaces.LockMutation(update.row.ID); err != nil {
			return err
		}
	}
	for _, update := range updates {
		progress.Report(ctx)
		if update.table.name != "workspaces" {
			continue
		}
		err := workspaces.LockForProjectMove(update.row.ID)
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
	}
	for _, update := range updates {
		progress.Report(ctx)
		row := update.row
		columns := attachmentColumns(conn.ID)
		columns["vcs_repository_status"] = nil
		columns["vcs_repository_current"] = nil
		if update.name != row.VCSRepository {
			columns["vcs_repository_current"] = update.name
		}
		result := detachedResources(update.table.available(update.table.live(tx, conn.OrganizationID), conn.ID), conn).
			Where("id = ? AND vcs_repository_id = ? AND vcs_repository = ? AND vcs_repository_current IS NOT DISTINCT FROM ? AND vcs_detached_account_name IS NOT DISTINCT FROM ?",
				row.ID, row.VCSRepositoryID, row.VCSRepository, row.VCSRepositoryCurrent, row.VCSDetachedAccountName).
			UpdateColumns(columns)
		if result.Error != nil {
			return fmt.Errorf("reattaching %s %s: %w", update.table.name, row.ID, result.Error)
		}
		count := outcome.Counts[update.table.name]
		count.Attached += result.RowsAffected
		outcome.Counts[update.table.name] = count
		previous := row.VCSRepository
		if row.VCSRepositoryCurrent != nil {
			previous = cmp.Or(*row.VCSRepositoryCurrent, previous)
		}
		if result.RowsAffected > 0 && previous != update.name {
			progress.Report(ctx)
			event := &models.WebhookEvent{
				OrganizationID: &conn.OrganizationID, EventType: "renamed", Provider: string(conn.Provider),
				Repository: update.name, Status: "success",
				Message:     fmt.Sprintf("Repository renamed from %s to %s.", previous, update.name),
				DeliveredAt: outcome.At, ProcessedAt: &outcome.At,
			}
			if err := tx.Create(event).Error; err != nil {
				return fmt.Errorf("recording the rename of repository %q: %w", update.name, err)
			}
		}
	}
	for _, table := range repositoryIdentityTables {
		progress.Report(ctx)
		count := outcome.Counts[table.name]
		if err := detachedResources(table.live(tx, conn.OrganizationID), conn).Count(&count.NotAttached).Error; err != nil {
			return fmt.Errorf("counting detached %s: %w", table.name, err)
		}
		outcome.Counts[table.name] = count
	}
	return nil
}

func attachmentColumns(connectionID uuid.UUID) map[string]any {
	return map[string]any{
		"vcs_connection_id": connectionID, "vcs_detached_provider": nil,
		"vcs_detached_account_id": nil, "vcs_detached_account_name": nil,
		"updated_at": time.Now(),
	}
}

func attachCredentials(tx *gorm.DB, conn models.VCSConnection, outcome *models.VCSReattachOutcome) error {
	const table = "git_credentials"
	query := func() *gorm.DB {
		return detachedResources(tx.Model(&models.GitCredential{}).Scopes(repository.LiveScope(table)).
			Where("organization_id = ? AND kind = ?", conn.OrganizationID, models.GitCredentialKindGitHubApp), conn)
	}
	var credentials []models.GitCredential
	if err := query().Order("id").Clauses(clause.Locking{Strength: "UPDATE"}).Find(&credentials).Error; err != nil {
		return fmt.Errorf("reading detached GitHub App Git credentials: %w", err)
	}
	var count models.VCSReattachCount
	for _, credential := range credentials {
		progress.Report(tx.Statement.Context)
		credential.VCSConnectionID = &conn.ID
		err := repository.NewGitCredentialRepository(tx).CheckVCSConnection(&credential)
		if errors.Is(err, repository.ErrGitCredentialConnectionNotFound) ||
			errors.Is(err, repository.ErrGitCredentialRetainedGrantOutsideScope) {
			count.NotAttached++
			continue
		}
		if err != nil {
			return err
		}
		progress.Report(tx.Statement.Context)
		result := query().Where("id = ?", credential.ID).UpdateColumns(attachmentColumns(conn.ID))
		if result.Error != nil {
			return fmt.Errorf("reattaching GitHub App Git credential %s: %w", credential.ID, result.Error)
		}
		count.Attached += result.RowsAffected
	}

	outcome.Counts[table] = count
	return nil
}

func recordReattach(ctx context.Context, tx *gorm.DB, conn models.VCSConnection, outcome *models.VCSReattachOutcome) error {
	// Resource rows are updated before touching the connection row, as in connection removal.
	result := tx.Model(&models.VCSConnection{}).
		Where("id = ? AND organization_id = ? AND updated_at = ? AND reattach_pending_at = ?", conn.ID, conn.OrganizationID, conn.UpdatedAt, conn.ReattachPendingAt).
		Select("reattach_pending_at", "last_reattach").UpdateColumns(models.VCSConnection{LastReattach: outcome})
	if result.Error != nil {
		return fmt.Errorf("saving the reattachment outcome: %w", result.Error)
	}
	if result.RowsAffected == 0 {
		return errReattachChanged
	}
	payload, err := json.Marshal(outcome)
	if err != nil {
		return fmt.Errorf("encoding the reattachment outcome: %w", err)
	}
	event := &models.WebhookEvent{
		OrganizationID: &conn.OrganizationID, EventType: "reattached", Provider: string(conn.Provider), Repository: conn.AccountName,
		Status: "success", Message: "Repository reattachment completed.", Payload: string(payload),
		DeliveredAt: outcome.At, ProcessedAt: &outcome.At,
	}
	if err := tx.Create(event).Error; err != nil {
		return fmt.Errorf("recording the reattachment event: %w", err)
	}
	meta, ok := audit.MetaFrom(ctx)
	if !ok {
		meta.ActorType = new("system")
	}
	ref := conn.ID.String()
	if err := svcaudit.New(tx).WithTx(tx).Record(ctx, audit.Event{
		Action: "vcs_connection.reattach", ResourceType: "vcs_connection", Category: audit.CategoryResource,
		ResourceRef: &ref, OrganizationID: &conn.OrganizationID, Details: map[string]any{"counts": outcome.Counts}, Meta: meta,
	}); err != nil {
		return fmt.Errorf("recording the reattachment audit entry: %w", err)
	}
	return nil
}
