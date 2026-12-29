// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
	gormlog "gorm.io/gorm/logger"
)

func TestComparisonConnectionDeleteLocksResourcesBeforeConnection(t *testing.T) {
	db := testDB(t)
	for _, table := range []string{"ansible_playbooks", "ansible_inventories"} {
		t.Run(table, func(t *testing.T) {
			f := newTenant(t, db, repoName())
			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()
			holder := db.WithContext(ctx).Begin()
			defer holder.Rollback()
			var err error
			if table == "ansible_playbooks" {
				err = holder.Exec("SELECT id FROM ansible_playbooks WHERE id = ? FOR NO KEY UPDATE", f.playbook.ID).Error
			} else {
				err = repository.LockInventorySync(holder, f.inventory.ID)
			}
			if err != nil {
				t.Fatal(err)
			}

			pid := make(chan int, 1)
			deleted := make(chan error, 1)
			go func() {
				deleted <- db.WithContext(ctx).Connection(func(conn *gorm.DB) error {
					var current int
					if err := conn.Raw("SELECT pg_backend_pid()").Scan(&current).Error; err != nil {
						return err
					}
					pid <- current
					return repository.NewVCSConnectionRepository(conn).Delete(f.conn.ID)
				})
			}()
			var waiting int
			select {
			case waiting = <-pid:
			case err := <-deleted:
				t.Fatalf("delete ended before acquiring its locks: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			for {
				var blocked bool
				err := db.WithContext(ctx).Raw("SELECT cardinality(pg_blocking_pids(?)) > 0", waiting).Scan(&blocked).Error
				if err != nil {
					t.Fatal(err)
				}
				if blocked {
					break
				}
				select {
				case err := <-deleted:
					t.Fatalf("delete did not wait for %s: %v", table, err)
				case <-time.After(5 * time.Millisecond):
				}
			}
			err = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
				return tx.Exec("SELECT id FROM vcs_connections WHERE id = ? FOR SHARE NOWAIT", f.conn.ID).Error
			})
			if err != nil {
				var state interface{ SQLState() string }
				if errors.As(err, &state) && state.SQLState() == "55P03" {
					t.Errorf("connection was locked while deletion waited for %s", table)
				} else {
					t.Error(err)
				}
			}
			if err := holder.Rollback().Error; err != nil {
				t.Fatal(err)
			}
			if err := <-deleted; err != nil {
				t.Fatalf("deleting the connection: %v", err)
			}
		})
	}
}

type comparisonLockTrace struct {
	gormlog.Interface
	statements []string
}

func (l *comparisonLockTrace) Trace(_ context.Context, _ time.Time, sql func() (string, int64), _ error) {
	statement, _ := sql()
	l.statements = append(l.statements, strings.ToLower(statement))
}

func TestWorkspaceComparisonTakesMutationGuardBeforeItsRow(t *testing.T) {
	db := testDB(t)
	f := newTenant(t, db, repoName())
	g := newRig(t, db, newRemote(), f)
	trace := &comparisonLockTrace{Interface: gormlog.Default}
	source := repository.ComparisonEffectSource{
		VCSComparisonEffect: models.VCSComparisonEffect{ResourceType: "workspace", ResourceID: f.workspace.ID},
		OrganizationID:      f.org.ID, ConnectionID: f.conn.ID, Repository: f.repo, Branch: "main",
	}
	if err := db.WithContext(t.Context()).Session(&gorm.Session{Logger: trace}).Transaction(func(tx *gorm.DB) error {
		return g.dispatcher.DispatchComparisonEffect(t.Context(), tx, &source, time.Now())
	}); err != nil {
		t.Fatal(err)
	}
	guard, row := -1, -1
	for i, stmt := range trace.statements {
		if strings.Contains(stmt, "pg_advisory_xact_lock(") && strings.Contains(stmt, "'"+strings.ToLower(f.workspace.ID)+"'") {
			guard = i
		}
		if strings.Contains(stmt, `from "workspaces"`) && strings.Contains(stmt, "for no key update") {
			row = i
		}
	}
	if guard < 0 || row < 0 || guard >= row {
		t.Fatalf("comparison effect took the mutation guard at %d and the workspace row at %d", guard, row)
	}
}

func TestComparisonConnectionDeleteLockTrace(t *testing.T) {
	db := testDB(t)
	for _, scenario := range []string{"delete", "uninstall", "generic-git"} {
		uninstall := scenario == "uninstall"
		f := newTenant(t, db, repoName())
		if scenario == "generic-git" {
			if err := db.Model(&f.conn).Update("provider", models.VCSProviderGit).Error; err != nil {
				t.Fatal(err)
			}
		}
		now := time.Now()
		target := models.VCSPollTarget{OrganizationID: f.org.ID, VCSConnectionID: f.conn.ID, Repository: f.repo, NextPollAt: now}
		create(t, db, &target)
		cp := models.VCSRefCheckpoint{TargetID: target.ID, Branch: "main", Commit: sha("base"), Dispatched: true}
		create(t, db, &cp)
		comparison := models.VCSComparison{
			OrganizationID: f.org.ID, CheckpointID: cp.ID, BaseCommit: cp.Commit, HeadCommit: sha("head"),
			Status: models.VCSComparisonPending, RequestedAt: now,
		}
		create(t, db, &comparison)
		work := models.WorkItem{OrganizationID: f.org.ID, Kind: models.WorkItemRepositoryComparison, ComparisonID: &comparison.ID}
		create(t, db, &work)
		if err := db.Model(&comparison).Update("work_item_id", work.ID).Error; err != nil {
			t.Fatal(err)
		}

		trace := &comparisonLockTrace{Interface: gormlog.Default}
		connections := repository.NewVCSConnectionRepository(db.Session(&gorm.Session{Logger: trace}))
		if uninstall {
			if _, err := connections.DeleteByInstallationID(f.conn.InstallationID); err != nil {
				t.Fatal(err)
			}
		} else if err := connections.Delete(f.conn.ID); err != nil {
			t.Fatal(err)
		}

		// In the deletion transaction, the organization and inventory sync locks precede
		// resource rows and the workspaces' capture locks, then the connection, poll target, checkpoint and work item.
		steps := [][]string{
			{"from organizations", "for key share"},
			{"pg_advisory_xact_lock("},
			{`from "workspaces"`, "for no key update"},
			{`from "modules"`, "for no key update"},
			{`from "ansible_playbooks"`, "for no key update"},
			{`from "ansible_inventories"`, "for no key update"},
			{"pg_advisory_xact_lock(", "'capture:" + strings.ToLower(f.workspace.ID)},
			{"from vcs_connections", "for update"},
			{"from vcs_poll_targets", "for update"},
			{"from vcs_ref_checkpoints", "for update"},
			{"update work_items", "from vcs_comparisons"},
			{`delete from "vcs_connections"`},
		}
		next := 0
		for _, stmt := range trace.statements {
			if next == len(steps) {
				break
			}
			matches := true
			for _, fragment := range steps[next] {
				matches = matches && strings.Contains(stmt, fragment)
			}
			if matches {
				next++
			}
		}
		if next != len(steps) {
			t.Fatalf("uninstall=%t: did not find lock step %v in order", uninstall, steps[next])
		}
		if err := db.Take(&work, "id = ?", work.ID).Error; err != nil || work.Status != models.WorkItemStatusCanceled {
			t.Fatalf("disconnected capture is %s, %v", work.Status, err)
		}
		var ws models.Workspace
		if err := db.Take(&ws, "id = ?", f.workspace.ID).Error; err != nil || ws.VCSConnectionID != nil {
			t.Fatalf("reading disconnected workspace: connection %v, %v", ws.VCSConnectionID, err)
		}
		if scenario == "generic-git" {
			if ws.VCSRepository != "" {
				t.Fatalf("removing Generic Git kept repository %q", ws.VCSRepository)
			}
		} else if ws.VCSRepository != f.repo || ws.VCSDetachedAccountName == nil || *ws.VCSDetachedAccountName != f.conn.AccountName {
			t.Fatalf("removing GitHub lost the detached binding: repository %q, account %v", ws.VCSRepository, ws.VCSDetachedAccountName)
		}
	}
}
