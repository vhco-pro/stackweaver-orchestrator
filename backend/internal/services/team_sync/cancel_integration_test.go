// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package team_sync

import (
	"context"
	"testing"
	"time"

	svcaudit "github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// AC-12: a context that ends during the fence or the apply transaction, while a statement waits on
// the database socket or between two statements, leaves memberships as they were, with no event.
// The user's lock is released once the driver's cleanup ends, and the pool serves the next answer.
// The service runs on the production driver and pool, through a proxy that can stop delivering.
func TestApply_InterruptedTransactionLeavesNothingBehind(t *testing.T) {
	for _, stage := range []string{stageFence, stageApply} {
		for _, how := range []string{"during socket I/O", "between two statements"} {
			t.Run(stage+" "+how, func(t *testing.T) {
				af := audittest.New(t)
				name := af.CloneTemplate()
				direct, err := af.Open(name, audittest.App)
				if err != nil {
					t.Fatal(err)
				}
				dsn, err := af.DSN(name, audittest.App)
				if err != nil {
					t.Fatal(err)
				}
				stall, through := dbtest.NewStallProxy(t, dsn)
				pool, err := dbtest.Open(t, through, &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
				if err != nil {
					t.Fatal(err)
				}
				r := &rig{t: t, db: direct, check: direct, providers: &fakeProviders{ids: []string{p1}}}
				org, u := r.org(), r.user()
				gone := r.team(org, "gone", "grp-gone", p1)
				added := r.team(org, "added", "grp-added", p1)
				r.member(org, u, "")
				r.join(u, gone)
				s := NewService(syncAndRemove, pool, svcaudit.New(pool), r.providers)

				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				interrupt := func(*gorm.DB) {
					if how == "during socket I/O" {
						stall.Stall() // the next statement waits until the deadline
						return
					}
					cancel() // the next statement finds the context ended
				}
				if stage == stageFence {
					s.hooks.inFence = interrupt
				} else {
					s.hooks.afterLocks = interrupt
				}

				_, err = s.Apply(ctx, r.signIn(u, p1, "grp-added"))
				stall.Resume()
				if err == nil {
					t.Fatal("the interrupted apply returned no error")
				}

				r.wantTeams(u, []models.Team{gone}, []models.Team{added})
				if n := len(r.events(org)); n != 0 {
					t.Errorf("got %d events, want none", n)
				}
				_, fenced := r.fence(u, p1)
				if want := stage == stageApply; fenced != want {
					t.Errorf("the fence is written = %v, want %v", fenced, want)
				}
				released := false
				for deadline := time.Now().Add(20 * time.Second); !released && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
					if err := direct.Transaction(func(tx *gorm.DB) error {
						return tx.Raw(`SELECT pg_try_advisory_xact_lock(hashtextextended('sso-membership:' || ?::text, 0))`, u.ID.String()).Scan(&released).Error
					}); err != nil {
						t.Fatal(err)
					}
				}
				if !released {
					t.Error("the user's lock is still held after the interrupted transaction")
				}

				s.hooks = hooks{}
				r.wantOutcome(s, r.signIn(u, p1, "grp-added"), OutcomeApplied)
				r.wantTeams(u, []models.Team{added}, []models.Team{gone})
			})
		}
	}
}
