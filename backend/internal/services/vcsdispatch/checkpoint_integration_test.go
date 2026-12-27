// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcsdispatch

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
)

const (
	commitC    = "cccccccccccccccccccccccccccccccccccccccc"
	zeroCommit = "0000000000000000000000000000000000000000"
)

// deliveries is a dispatcher whose GitHub answers one comparison per "base...head", and an outage
// for any other.
func deliveries(t *testing.T, db *gorm.DB, comparisons map[string]string) *Dispatcher {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /repos/{owner}/{repo}/compare/{range}", func(w http.ResponseWriter, r *http.Request) {
		body, ok := comparisons[r.PathValue("range")]
		if !ok {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = fmt.Fprint(w, body)
	})
	d := newDispatcher(db)
	d.Polls = repository.NewVCSPollRepository(db)
	d.Providers = vcs.NewProviderRegistry(githubApp(t, mux), nil, nil, nil)
	return d
}

func deliver(t *testing.T, d *Dispatcher, f *tenant, repo, before, after string) Reached {
	t.Helper()
	c := push(repo, after, Target{Connection: f.conn})
	c.Source, c.PreviousCommit = models.VCSChangeSourceWebhook, before
	c.Files = Files{Paths: []string{"README.md"}, Complete: true}
	reached, err := d.DeliverPush(t.Context(), c)
	if err != nil {
		t.Fatalf("delivering %s: %v", after, err)
	}
	return reached
}

func (f *tenant) checkpoint(t *testing.T, d *Dispatcher, repo string) *models.VCSRefCheckpoint {
	t.Helper()
	cp, err := d.Polls.EnsureCheckpoint(t.Context(), f.conn.ID, repo, "main")
	if err != nil {
		t.Fatal(err)
	}
	return cp
}

func (f *tenant) at(t *testing.T, d *Dispatcher, repo, commit string, dispatched bool) {
	t.Helper()
	if cp := f.checkpoint(t, d, repo); cp.Commit != commit || cp.Dispatched != dispatched {
		t.Errorf("checkpoint at %q, dispatched %t; want %q, %t", cp.Commit, cp.Dispatched, commit, dispatched)
	}
}

// A delivery moves its connection's checkpoint, and a repeat leaves the Ansible work alone (AC-05).
func TestDeliverPushAdvancesTheCheckpoint(t *testing.T) {
	db := testDB(t)
	repo := "acme/dispatch-" + uuid.NewString()[:8]
	f := newTenant(t, db, repo)
	d := deliveries(t, db, nil)
	c := push(repo, commitA, Target{Connection: f.conn})
	c.PreviousCommit = zeroCommit
	for i, want := range []did{{1, 1, 1, 1}, {1, 1, 1, 1}} {
		c.Targets = []Target{{Connection: f.conn}}
		if _, err := d.DeliverPush(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		if got := f.did(t, db); got != want {
			t.Errorf("delivery %d: did %+v, want %+v", i+1, got, want)
		}
		f.at(t, d, repo, commitA, true)
	}
	// The next push names the checkpoint as its previous commit, so nothing is compared.
	deliver(t, d, f, repo, commitA, commitB)
	f.at(t, d, repo, commitB, true)
	// Deleting the branch leaves the checkpoint where it was.
	deliver(t, d, f, repo, commitB, zeroCommit)
	f.at(t, d, repo, commitB, true)
}

// A delivery for a commit the branch has moved past queues nothing, cancels nothing and is recorded
// as ignored (AC-06).
func TestDeliverPushIgnoresAnOlderCommit(t *testing.T) {
	db := testDB(t)
	repo := "acme/dispatch-" + uuid.NewString()[:8]
	f := newTenant(t, db, repo)
	d := deliveries(t, db, map[string]string{commitB + "..." + commitA: `{"status":"behind"}`})
	c := push(repo, commitB, Target{Connection: f.conn})
	if _, err := d.DeliverPush(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	before := f.did(t, db)
	deliver(t, d, f, repo, commitC, commitA)
	if got := f.did(t, db); got != before {
		t.Errorf("did %+v after the older delivery, want %+v as before", got, before)
	}
	var run models.Run
	if err := db.First(&run, "workspace_id = ?", f.workspace.ID).Error; err != nil {
		t.Fatal(err)
	}
	if run.Status != models.RunStatusPending {
		t.Errorf("the newer commit's run is %s, want it still pending", run.Status)
	}
	events := f.events(t, db)
	if e := events[len(events)-1]; len(events) != 2 || e.Status != "ignored" || !strings.Contains(e.Message, commitB) || e.Commit != commitA {
		t.Errorf("recorded %d events, the last %s %q; want the older one ignored naming %s", len(events), e.Status, e.Message, commitB)
	}
	f.at(t, d, repo, commitB, true)
}

// A delivery that cannot be compared is dispatched all the same and leaves the checkpoint to a poll.
func TestDeliverPushWithoutAComparison(t *testing.T) {
	db := testDB(t)
	repo := "acme/dispatch-" + uuid.NewString()[:8]
	f := newTenant(t, db, repo)
	d := deliveries(t, db, nil)
	if _, err := d.DeliverPush(t.Context(), push(repo, commitA, Target{Connection: f.conn})); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeliverPush(t.Context(), push(repo, commitC, Target{Connection: f.conn})); err != nil {
		t.Fatal(err)
	}
	if got := f.did(t, db); got.runs != 2 || got.jobs != 2 {
		t.Errorf("did %+v, want a run and a job for each commit", got)
	}
	f.at(t, d, repo, commitA, true)
}

// A delivery that follows a lost one covers what the lost one changed, and a force push everything.
func TestDeliverPushCoversLostDeliveries(t *testing.T) {
	for _, tc := range []struct {
		name, comparison string
		want             did
	}{
		{"ahead", `{"status":"ahead","files":[{"filename":"infra/main.tf"}]}`, did{1, 1, 1, 1}},
		{"ahead, outside the workspace", `{"status":"ahead","files":[{"filename":"docs/a.md"}]}`, did{snapshots: 1, syncs: 1, jobs: 1}},
		{"diverged", `{"status":"diverged","files":[{"filename":"README.md"}]}`, did{1, 1, 1, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := testDB(t)
			repo := "acme/dispatch-" + uuid.NewString()[:8]
			f := newTenant(t, db, repo)
			d := deliveries(t, db, map[string]string{commitA + "..." + commitC: tc.comparison})
			cp := f.checkpoint(t, d, repo)
			if _, err := d.Polls.RecordBaseline(t.Context(), cp.ID, commitA, ""); err != nil {
				t.Fatal(err)
			}
			deliver(t, d, f, repo, commitB, commitC) // lists README.md only
			if got := f.did(t, db); got != tc.want {
				t.Errorf("did %+v, want %+v", got, tc.want)
			}
			f.at(t, d, repo, commitC, true)
		})
	}
}

// A redelivery completes a dispatch that its caller never finished, but not one still in progress.
func TestDeliverPushTakesOverAnUnfinishedDispatch(t *testing.T) {
	db := testDB(t)
	repo := "acme/dispatch-" + uuid.NewString()[:8]
	f := newTenant(t, db, repo)
	d := deliveries(t, db, nil)
	cp := f.checkpoint(t, d, repo)
	if won, err := d.Polls.MoveCheckpoint(t.Context(), cp.ID, repository.CheckpointMove{To: commitA, Source: models.VCSChangeSourceWebhook}); err != nil || !won {
		t.Fatal(won, err)
	}
	redeliver := func() did {
		t.Helper()
		if _, err := d.DeliverPush(t.Context(), push(repo, commitA, Target{Connection: f.conn})); err != nil {
			t.Fatal(err)
		}
		return f.did(t, db)
	}
	if got := redeliver(); got != (did{runs: 1}) {
		t.Errorf("while its caller may still be at work: did %+v, want the run only", got)
	}
	f.at(t, d, repo, commitA, false)
	if err := db.Model(cp).Update("observed_at", time.Now().Add(-repository.CheckpointLease)).Error; err != nil {
		t.Fatal(err)
	}
	if got := redeliver(); got != (did{1, 1, 1, 1}) {
		t.Errorf("after its caller died: did %+v, want one of each", got)
	}
	f.at(t, d, repo, commitA, true)
}

// One organization's checkpoint says nothing about another's on the same repository.
func TestDeliverPushKeepsCheckpointsPerConnection(t *testing.T) {
	db := testDB(t)
	repo := "acme/dispatch-" + uuid.NewString()[:8]
	ahead, behind := newTenant(t, db, repo), newTenant(t, db, repo)
	d := deliveries(t, db, nil)
	if _, err := d.DeliverPush(t.Context(), push(repo, commitA, Target{Connection: ahead.conn})); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeliverPush(t.Context(), push(repo, commitA, Target{Connection: ahead.conn}, Target{Connection: behind.conn})); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]*tenant{"first": ahead, "second": behind} {
		if got := f.did(t, db); got != (did{1, 1, 1, 1}) {
			t.Errorf("the %s organization did %+v, want one of each", name, got)
		}
		f.at(t, d, repo, commitA, true)
	}
}
