// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// A canceled run is over, so its workspace or its organization can be deleted while the executor still
// stops. The state that executor then delivers does not become current there. It is refused with a code
// that sends the executor to the kept-state route, which takes it for the organization the apply ran in
// and no other, and a restore shows it again.
func TestStateDelivery_AfterADelete(t *testing.T) {
	// The delete waits for an apply that is still stopping, so the cancel is older than that wait and the
	// launcher is gone. The job token stays valid.
	canceled := func(t *testing.T, a *lateApply) {
		err := a.db.Model(&models.Run{}).Where("id = ?", a.runID).
			Updates(map[string]any{"status": models.RunStatusCancelled, "completed_at": time.Now().Add(-repository.StoppingApplyTime - time.Minute)}).Error
		if err != nil {
			t.Fatal(err)
		}
		offline := a.db.Model(&models.Runner{}).Where("id = (SELECT runner_id FROM runs WHERE id = ?)", a.runID).Update("status", models.RunnerStatusOffline)
		if offline.Error != nil || offline.RowsAffected != 1 {
			t.Fatalf("taking the launcher offline: %d rows, %v", offline.RowsAffected, offline.Error)
		}
	}
	deleteWorkspace := func(a *lateApply, workspace string) (bool, error) {
		return repository.NewWorkspaceRepository(a.db).Tombstone(workspace, uuid.New())
	}
	restoreWorkspace := func(a *lateApply, workspace string) error {
		return repository.NewWorkspaceRepository(a.db).Restore(workspace, uuid.New(), repository.RestoreOptions{})
	}
	for _, tc := range []struct {
		name    string
		stop    func(t *testing.T, a *lateApply)
		remove  func(a *lateApply, workspace string) (bool, error)
		restore func(a *lateApply, workspace string) error
	}{
		{"a workspace, with a job token that is still valid", canceled, deleteWorkspace, restoreWorkspace},
		{"a workspace, with a job token that has expired", func(t *testing.T, a *lateApply) { a.end(t, models.RunStatusErrored) }, deleteWorkspace, restoreWorkspace},
		// Deleting an organization expires its job tokens. While the apply holds the state lock the delete
		// is refused; the lock can go first, as it does when somebody force-unlocks the workspace.
		{
			"an organization",
			func(t *testing.T, a *lateApply) {
				canceled(t, a)
				organizations := repository.NewOrganizationRepository(a.db)
				var locked *repository.TombstoneLockError
				if removed, err := organizations.Tombstone(a.orgA, uuid.New()); removed || !errors.As(err, &locked) {
					t.Fatalf("deleting the organization while its apply holds the state lock = %t, %v, want it refused for the lock", removed, err)
				}
				if err := repository.NewRunRepository(a.db).ReleaseStateLock(a.workspace(t), a.runID); err != nil {
					t.Fatal(err)
				}
			},
			func(a *lateApply, _ string) (bool, error) {
				return repository.NewOrganizationRepository(a.db).Tombstone(a.orgA, uuid.New())
			},
			func(a *lateApply, _ string) error {
				return repository.NewOrganizationRepository(a.db).Restore(a.orgA, uuid.New())
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupClaimRouteFixture(t)
			a := startLateApply(t, f)
			t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
			workspace := a.workspace(t)
			tc.stop(t, a)
			if removed, err := tc.remove(a, workspace); err != nil || !removed {
				t.Fatalf("the delete = %t, %v", removed, err)
			}

			if code, refusal := a.upload(t, 1, true, "late"); code != http.StatusConflict || refusal != runnercontract.ErrorCodeStateHeld {
				t.Errorf("the state upload after the delete: %d %q, want 409 %s", code, refusal, runnercontract.ErrorCodeStateHeld)
			}
			if a.currentStateHas(t, "late") {
				t.Error("the late state became current after the delete")
			}
			body := fenceState(2, "late")
			code, id := a.keep(t, body, body, runnercontract.ErrorCodeStateHeld)
			if code != http.StatusOK {
				t.Fatalf("keeping the state after the delete: %d, want 200", code)
			}
			var row models.KeptState
			if err := a.db.Take(&row, "id = ?", id).Error; err != nil || row.OrganizationID != a.orgA || row.WorkspaceID != workspace {
				t.Errorf("the kept state is %+v (%v), want it in the workspace and the organization of the apply", row, err)
			}

			// The same token, bound to another organization, keeps nothing.
			orgB := *a.runnerB1.OrganizationID
			bind := func(from, to uuid.UUID) {
				t.Helper()
				moved := a.db.Model(&models.APIKey{}).Where("kind = ? AND organization_id = ?", models.APIKeyKindJob, from).Update("organization_id", to)
				if moved.Error != nil || moved.RowsAffected == 0 {
					t.Fatalf("moving the job tokens: %d rows, %v", moved.RowsAffected, moved.Error)
				}
			}
			bind(a.orgA, orgB)
			t.Cleanup(func() {
				a.db.Where("kind = ? AND organization_id = ?", models.APIKeyKindJob, orgB).Delete(&models.APIKey{})
			})
			other := fenceState(3, "elsewhere")
			if code, _ := a.keep(t, other, other, runnercontract.ErrorCodeStateHeld); code != http.StatusForbidden {
				t.Errorf("a job token of another organization after the delete: %d, want 403", code)
			}
			bind(orgB, a.orgA)

			if err := tc.restore(a, workspace); err != nil {
				t.Fatalf("the restore: %v", err)
			}
			kept, err := repository.NewKeptStateRepository(a.db).ListKept(t.Context(), workspace)
			if err != nil || len(kept) != 1 || kept[0].ID.String() != id {
				t.Fatalf("kept states after the restore = %+v, %v, want the late one", kept, err)
			}
			if got := a.keptBytes(t, &kept[0]); !bytes.Equal(got, body) {
				t.Error("the kept bytes are not the ones the apply left")
			}
		})
	}
}
