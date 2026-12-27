// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcsdispatch

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
)

const commitBase = "dddddddddddddddddddddddddddddddddddddddd"

// A dispatch that a newer commit of its branch overtakes stops where it is. The newer one covers what
// both changed, and its run is never cancelled (AC-05, AC-06).
func TestAnOvertakenDeliveryStops(t *testing.T) {
	both := map[string]string{
		commitBase + "..." + commitB: `{"status":"ahead","files":[{"filename":"infra/main.tf"},{"filename":"ansible/site.yml"},{"filename":"README.md"}]}`,
	}
	for _, tc := range []struct {
		name string
		// at is the query the older dispatch is held at while the newer commit is delivered.
		at          string
		comparisons map[string]string
		repeat      bool // the older delivery is a repeat of one that finished
		newerFiles  string
		want        did
		olderRuns   int64
		olderEvent  string
	}{
		{"before its run", "workspaces", both, false, "README.md", did{1, 1, 1, 1}, 0, "ignored"},
		{"before its run, without a comparison", "workspaces", nil, false, "README.md", did{1, 1, 1, 1}, 0, "ignored"},
		{"after its run", "ansible_inventories", both, false, "README.md", did{2, 1, 1, 1}, 1, "success"},
		// The first delivery's run was cancelled by the newer commit, so the repeat would plan it again.
		{"as a repeat", "workspaces", both, true, "infra/main.tf", did{2, 1, 1, 2}, 1, "ignored"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := testDB(t)
			repo := "acme/dispatch-" + uuid.NewString()[:8]
			f := newTenant(t, db, repo)
			d := deliveries(t, db, tc.comparisons)
			if _, err := d.Polls.RecordBaseline(t.Context(), f.checkpoint(t, d, repo).ID, commitBase, ""); err != nil {
				t.Fatal(err)
			}
			older := push(repo, commitA, Target{Connection: f.conn})
			older.Source, older.PreviousCommit = models.VCSChangeSourceWebhook, commitBase
			older.Files = Files{Paths: []string{"infra/main.tf", "ansible/site.yml"}, Complete: true}
			if tc.repeat {
				first := older
				first.Targets = []Target{{Connection: f.conn}}
				if _, err := d.DeliverPush(t.Context(), first); err != nil {
					t.Fatal(err)
				}
			}

			slowDB := testDB(t)
			held, release := dbtest.HoldFirstQuery(t, slowDB, tc.at)
			slow := deliveries(t, slowDB, tc.comparisons)
			var wg sync.WaitGroup
			wg.Go(func() {
				if _, err := slow.DeliverPush(context.WithoutCancel(t.Context()), older); err != nil {
					t.Errorf("the older delivery: %v", err)
				}
			})
			<-held
			newer := push(repo, commitB, Target{Connection: f.conn})
			newer.Source, newer.PreviousCommit = models.VCSChangeSourceWebhook, commitA
			newer.Files = Files{Paths: []string{tc.newerFiles}, Complete: true}
			if _, err := d.DeliverPush(t.Context(), newer); err != nil {
				t.Fatal(err)
			}
			release()
			wg.Wait()

			if got := f.did(t, db); got != tc.want {
				t.Errorf("did %+v, want %+v", got, tc.want)
			}
			f.at(t, d, repo, commitB, true)
			runs := func(commit string, statuses ...models.RunStatus) (n int64) {
				q := db.Model(&models.Run{}).Joins("JOIN configuration_versions cv ON cv.id = runs.configuration_version_id").
					Where("runs.workspace_id = ? AND cv.commit_hash = ?", f.workspace.ID, commit)
				if len(statuses) > 0 {
					q = q.Where("runs.status IN ?", statuses)
				}
				if err := q.Count(&n).Error; err != nil {
					t.Fatal(err)
				}
				return n
			}
			olderRuns, pending := runs(commitA), runs(commitB, models.RunStatusPending)
			if wantPending := tc.want.runs - tc.olderRuns; olderRuns != tc.olderRuns || pending != wantPending {
				t.Errorf("%d runs of the older commit and %d pending ones of the newer, want %d and %d", olderRuns, pending, tc.olderRuns, wantPending)
			}
			events := f.events(t, db)
			last := events[len(events)-1]
			if last.Commit != commitA || last.Status != tc.olderEvent || (tc.olderEvent == "ignored" && !strings.Contains(last.Message, commitB)) {
				t.Errorf("recorded %s of %s: %q, want the older delivery %s", last.Status, last.Commit, last.Message, tc.olderEvent)
			}
		})
	}
}
