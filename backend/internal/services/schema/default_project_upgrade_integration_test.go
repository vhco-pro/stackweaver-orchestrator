// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestDefaultProjectUpgrade(t *testing.T) {
	db := throwaway(t)
	require.NoError(t, Migrate(t.Context(), db, Options{}))
	seed := func(name string, projects ...string) (uuid.UUID, []uuid.UUID) {
		t.Helper()
		org := models.Organization{Name: name, Email: name + "@test.local"}
		require.NoError(t, db.Create(&org).Error)
		ids := make([]uuid.UUID, 0, len(projects))
		for i, name := range projects {
			p := models.Project{OrganizationID: org.ID, Name: name, CreatedAt: time.Unix(int64(i+1), 0)}
			require.NoError(t, db.Create(&p).Error)
			ids = append(ids, p.ID)
		}
		return org.ID, ids
	}
	renamed, candidates := seed("renamed", "original", "later")
	named, namedCandidates := seed("named", "first", "default")
	empty, _ := seed("empty")
	retired, retiredCandidates := seed("retired", "original", "default")
	restoring, restoringCandidates := seed("restoring", "restore-me")
	concurrent, _ := seed("concurrent")
	actor := uuid.New()
	projects := repository.NewProjectRepository(db)
	orgs := repository.NewOrganizationRepository(db)
	// Retire the project named default separately. Only the original project returns with the org.
	removed, err := projects.Tombstone(retiredCandidates[1], actor)
	require.NoError(t, err)
	require.True(t, removed)
	removed, err = orgs.Tombstone(retired, actor)
	require.NoError(t, err)
	require.True(t, removed)
	removed, err = projects.Tombstone(restoringCandidates[0], actor)
	require.NoError(t, err)
	require.True(t, removed)

	mustExec(t, db, "ALTER TABLE organizations DROP COLUMN IF EXISTS default_project_id")
	mustExec(t, db, "DELETE FROM schema_migration_steps WHERE name = 'default_project'")
	mustExec(t, db, "UPDATE schema_version SET version = 78, in_progress_version = 78")
	require.NoError(t, Migrate(t.Context(), db, Options{}))
	require.True(t, db.Migrator().HasColumn("organizations", "default_project_id"))
	read := func(t *testing.T, org uuid.UUID) *uuid.UUID {
		t.Helper()
		var id *uuid.UUID
		require.NoError(t, db.Raw("SELECT default_project_id FROM organizations WHERE id = ?", org).Row().Scan(&id))
		return id
	}
	require.Equal(t, &candidates[0], read(t, renamed))
	require.Equal(t, &namedCandidates[1], read(t, named))
	require.Nil(t, read(t, empty))

	first := models.Project{OrganizationID: empty, Name: "first"}
	require.NoError(t, projects.Create(&first))
	require.NoError(t, projects.Create(&models.Project{OrganizationID: empty, Name: "default"}))
	require.NoError(t, Migrate(t.Context(), db, Options{}))
	require.Equal(t, &first.ID, read(t, empty))

	t.Run("retired organization", func(t *testing.T) {
		require.Equal(t, &retiredCandidates[0], read(t, retired))
		require.NoError(t, orgs.Restore(retired, actor))
		project, err := projects.GetDefaultProject(retired)
		require.NoError(t, err)
		require.Equal(t, retiredCandidates[0], project.ID)
	})
	t.Run("restore first project", func(t *testing.T) {
		require.Nil(t, read(t, restoring))
		require.NoError(t, projects.Restore(restoringCandidates[0], actor, repository.RestoreOptions{}))
		require.Equal(t, &restoringCandidates[0], read(t, restoring))
	})
	t.Run("concurrent first projects", func(t *testing.T) {
		require.Nil(t, read(t, concurrent))
		first := models.Project{OrganizationID: concurrent, Name: "first"}
		second := models.Project{OrganizationID: concurrent, Name: "second"}
		started := make(chan struct{})
		result := make(chan error, 1)
		// Keep the first default assignment uncommitted until the second transaction starts.
		err := db.Transaction(func(tx *gorm.DB) error {
			if err := repository.NewProjectRepository(tx).Create(&first); err != nil {
				return err
			}
			go func() {
				result <- db.Transaction(func(tx *gorm.DB) error {
					close(started)
					return repository.NewProjectRepository(tx).Create(&second)
				})
			}()
			select {
			case <-started:
				return nil
			case err := <-result:
				return err
			}
		})
		require.NoError(t, err)
		require.NoError(t, <-result)
		require.Equal(t, &first.ID, read(t, concurrent))
	})
	t.Run("rejects a missing project", func(t *testing.T) {
		err := db.Exec("UPDATE organizations SET default_project_id = ? WHERE id = ?", uuid.New(), empty).Error
		var constraint *pgconn.PgError
		require.ErrorAs(t, err, &constraint)
		require.Equal(t, "23503", constraint.Code)
	})
}
