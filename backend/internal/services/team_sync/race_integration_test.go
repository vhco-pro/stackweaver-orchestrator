// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package team_sync

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// These tests order direct membership changes against the apply. The routes package
// exercises the membership POST, which creates an invitation.

// behind starts fn in the background and returns once it waits on a lock that tx holds. The
// returned function waits for fn to finish and gives its error.
func (r *rig) behind(tx *gorm.DB, fn func() error) (join func() error) {
	r.t.Helper()
	done, result := make(chan struct{}), make(chan error, 1)
	go func() {
		defer close(done)
		result <- fn()
	}()
	dbtest.WaitUntilBlocked(r.t, r.check, dbtest.BackendPID(r.t, tx), done)
	return func() error {
		r.t.Helper()
		select {
		case <-done:
			return <-result
		case <-time.After(30 * time.Second):
			r.t.Fatal("the waiting writer did not finish after the lock was released")
			return nil
		}
	}
}

// ahead holds the locks hold takes in a transaction of its own, starts the apply of in behind them,
// commits once the apply waits, and returns the apply's result.
func (r *rig) ahead(s *Service, in SignIn, hold func(tx *gorm.DB)) Result {
	r.t.Helper()
	tx := r.db.Begin()
	if tx.Error != nil {
		r.t.Fatal(tx.Error)
	}
	defer tx.Rollback()
	hold(tx)
	var res Result
	join := r.behind(tx, func() error {
		var err error
		res, err = s.Apply(r.t.Context(), in)
		return err
	})
	if err := tx.Commit().Error; err != nil {
		r.t.Fatalf("committing the holder: %v", err)
	}
	if err := join(); err != nil {
		r.t.Fatalf("the apply behind the holder: %v", err)
	}
	return res
}

func (r *rig) exec(tx *gorm.DB, stmt string, args ...any) {
	r.t.Helper()
	if err := tx.Exec(stmt, args...).Error; err != nil {
		r.t.Fatalf("%s: %v", stmt, err)
	}
}

// mustApply applies in and joins every writer the test left waiting behind it.
func (r *rig) mustApply(s *Service, in SignIn, joins ...*func() error) Result {
	r.t.Helper()
	res, err := s.Apply(r.t.Context(), in)
	if err != nil {
		r.t.Fatalf("apply %s: %v", in.IntentID, err)
	}
	for _, join := range joins {
		if *join == nil {
			r.t.Fatal("the hook that starts the racing writer did not run")
		}
		if err := (*join)(); err != nil {
			r.t.Fatalf("the writer behind the apply: %v", err)
		}
	}
	return res
}

// AC-05, D3's race table, apply first on an unmapped team: an addition waits for the apply. When the
// apply removed the organization membership the addition is refused and writes nothing; otherwise it
// goes in after the apply commits.
func TestRace_AdditionWaitsForTheApply(t *testing.T) {
	t.Run("refused once the organization membership is gone", func(t *testing.T) {
		r := newRig(t)
		org, u := r.org(), r.user()
		mapped := r.team(org, "mapped", "grp-mapped", p1)
		byHand := r.team(org, "by-hand", "", "")
		r.member(org, u, p1)
		r.join(u, mapped)
		s, teams := r.svc(syncAndRemove), repository.NewTeamRepository(r.db)
		var join func() error
		s.hooks.afterLocks = func(tx *gorm.DB) {
			join = r.behind(tx, func() error { return teams.AddMember(byHand.ID, u.ID) })
		}

		if _, err := s.Apply(t.Context(), r.signIn(u, p1)); err != nil {
			t.Fatal(err)
		}
		if err := join(); !errors.Is(err, repository.ErrNotOrganizationMember) {
			t.Errorf("the addition behind the apply = %v, want ErrNotOrganizationMember", err)
		}

		r.wantTeams(u, nil, []models.Team{mapped, byHand})
		r.wantOrg(u, org, "")
		if n := len(r.events(org)); n != 2 {
			t.Errorf("got %d events, want the team and the organization removal and nothing for the refused addition", n)
		}
	})

	t.Run("added after the apply to a mapped team, until the next answer without the group", func(t *testing.T) {
		r := newRig(t)
		org, u := r.org(), r.user()
		mapped := r.team(org, "mapped", "grp-mapped", p1)
		r.member(org, u, "")
		s, teams := r.svc(syncAndRemove), repository.NewTeamRepository(r.db)
		var join func() error
		s.hooks.afterLocks = func(tx *gorm.DB) {
			join = r.behind(tx, func() error { return teams.AddMember(mapped.ID, u.ID) })
		}

		r.mustApply(s, r.signIn(u, p1), &join)
		r.wantTeams(u, []models.Team{mapped}, nil)
		if n := len(r.events(org)); n != 0 {
			t.Errorf("the addition after the apply wrote %d events, want none", n)
		}

		r.wantOutcome(r.svc(syncAndRemove), r.signIn(u, p1), OutcomeApplied)
		r.wantTeams(u, nil, []models.Team{mapped})
		if n := len(r.events(org)); n != 1 {
			t.Errorf("the next answer without the group wrote %d events, want 1", n)
		}
	})
}

// AC-05, D3's race table, addition first: the apply waits for an addition that holds the user's
// lock, then sees it. A hand addition to an unmapped team keeps the synced organization membership;
// one to a mapped team whose group is not in the answer is removed and audited.
func TestRace_ApplyWaitsForAnAddition(t *testing.T) {
	r := newRig(t)
	org, u := r.org(), r.user()
	mapped := r.team(org, "mapped", "grp-mapped", p1)
	late := r.team(org, "late", "grp-late", p1)
	byHand := r.team(org, "by-hand", "", "")
	r.member(org, u, p1)
	r.join(u, mapped)
	s := r.svc(syncAndRemove)

	res := r.ahead(s, r.signIn(u, p1), func(tx *gorm.DB) {
		if err := repository.LockUserMemberships(tx, u.ID); err != nil {
			t.Fatal(err)
		}
		r.exec(tx, `INSERT INTO team_members (id, team_id, user_id, created_at) VALUES (?, ?, ?, now()), (?, ?, ?, now())`,
			uuid.New(), byHand.ID, u.ID, uuid.New(), late.ID, u.ID)
	})

	if res.Removed != 2 {
		t.Errorf("the apply removed %d memberships, want the mapped team and the late hand addition", res.Removed)
	}
	r.wantTeams(u, []models.Team{byHand}, []models.Team{mapped, late})
	r.wantOrg(u, org, "sso")
}

// AC-05: the membership POST against the apply. When sync creates the membership first the POST is a
// duplicate and the membership stays synced; when the POST comes first sync adopts its membership
// and never removes it.
func TestRace_ManualMembershipAgainstTheApply(t *testing.T) {
	t.Run("sync first", func(t *testing.T) {
		r := newRig(t)
		org, u := r.org(), r.user()
		mapped := r.team(org, "mapped", "grp-mapped", p1)
		s, orgs := r.svc(syncAndRemove), repository.NewOrganizationRepository(r.db)
		var join func() error
		s.hooks.afterLocks = func(tx *gorm.DB) {
			join = r.behind(tx, func() error { return orgs.AddMember(org.ID, u.ID) })
		}

		if _, err := s.Apply(t.Context(), r.signIn(u, p1, "grp-mapped")); err != nil {
			t.Fatal(err)
		}
		if err := join(); !repository.IsUniqueViolation(err) {
			t.Errorf("the manual addition behind the apply = %v, want a unique violation", err)
		}
		r.wantTeams(u, []models.Team{mapped}, nil)
		r.wantOrg(u, org, "sso")
	})

	t.Run("manual membership first", func(t *testing.T) {
		r := newRig(t)
		org, u := r.org(), r.user()
		mapped := r.team(org, "mapped", "grp-mapped", p1)
		s := r.svc(syncAndRemove)

		r.ahead(s, r.signIn(u, p1, "grp-mapped"), func(tx *gorm.DB) {
			if err := repository.LockUserMemberships(tx, u.ID); err != nil {
				t.Fatal(err)
			}
			r.exec(tx, `INSERT INTO organization_members (id, organization_id, user_id, created_at) VALUES (?, ?, ?, now())`, uuid.New(), org.ID, u.ID)
		})
		r.wantTeams(u, []models.Team{mapped}, nil)
		r.wantOrg(u, org, "manual")

		r.wantOutcome(s, r.signIn(u, p1), OutcomeApplied)
		r.wantTeams(u, nil, []models.Team{mapped})
		r.wantOrg(u, org, "manual")
	})
}

func TestRace_UnchangedMembershipLocksDoNotBlockRemoval(t *testing.T) {
	for _, provider := range []string{p1, p2} {
		t.Run(provider, func(t *testing.T) {
			for _, lock := range []struct {
				name      string
				statement string
			}{
				{"organization", `SELECT id FROM organizations WHERE id = ? FOR NO KEY UPDATE`},
				{"team", `SELECT id FROM teams WHERE id = ? FOR UPDATE`},
			} {
				t.Run(lock.name, func(t *testing.T) {
					r := newRig(t)
					org, otherOrg, user := r.org(), r.org(), r.user()
					mapped := r.team(org, "mapped", "removed-group", p1)
					unrelated := r.team(otherOrg, "unrelated", "shared-group", provider)
					r.member(org, user, p1)
					r.member(otherOrg, user, provider)
					r.join(user, mapped, unrelated)

					rowID := otherOrg.ID
					if lock.name == "team" {
						rowID = unrelated.ID
					}
					holder := r.db.Begin()
					if holder.Error != nil {
						t.Fatal(holder.Error)
					}
					defer holder.Rollback()
					r.exec(holder, lock.statement, rowID)

					ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
					defer cancel()
					res, err := r.svc(syncAndRemove).Apply(ctx, r.signIn(user, p1, "shared-group"))
					if err != nil {
						t.Fatalf("applying while the unrelated %s is locked: %v", lock.name, err)
					}
					if res.Outcome != OutcomeApplied || res.Removed != 1 || res.OrganizationsLeft != 1 {
						t.Fatalf("apply result = %+v, want one team and one organization removal", res)
					}
					r.wantTeams(user, []models.Team{unrelated}, []models.Team{mapped})
					r.wantOrg(user, org, "")
					r.wantOrg(user, otherOrg, "sso")
				})
			}
		})
	}
}

// A settings edit in an organization the answer only removes from does not delay the removals in
// that organization or in any other.
func TestRace_SettingsEditDoesNotBlockRemovals(t *testing.T) {
	r := newRig(t)
	org, edited, user := r.org(), r.org(), r.user()
	first := r.team(org, "first", "grp-first", p1)
	second := r.team(edited, "second", "grp-second", p1)
	r.member(org, user, p1)
	r.member(edited, user, p1)
	r.join(user, first, second)

	holder := r.db.Begin()
	if holder.Error != nil {
		t.Fatal(holder.Error)
	}
	defer holder.Rollback()
	// The lock OrganizationRepository.UpdateSettings takes.
	r.exec(holder, `SELECT id FROM organizations WHERE id = ? FOR NO KEY UPDATE`, edited.ID)

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	res, err := r.svc(syncAndRemove).Apply(ctx, r.signIn(user, p1))
	if err != nil {
		t.Fatalf("applying while the organization settings are edited: %v", err)
	}
	if res.Removed != 2 || res.OrganizationsLeft != 2 {
		t.Fatalf("apply result = %+v, want two team and two organization removals", res)
	}
	r.wantTeams(user, nil, []models.Team{first, second})
}

// AC-13: which mapping an answer uses. A change committed before the apply locks a team it selected
// counts for this answer; a change that makes an unselected team eligible after the candidate read,
// or that waits for the apply's lock, counts from the next answer.
func TestRace_MappingEdits(t *testing.T) {
	// patch does what a team PATCH does: it locks the team row, then writes.
	patch := func(r *rig, tx *gorm.DB, team models.Team, stmt string, args ...any) {
		r.exec(tx, `SELECT id FROM teams WHERE id = ? FOR UPDATE`, team.ID)
		r.exec(tx, stmt, args...)
	}

	t.Run("a group set on an unselected team after the candidate read waits for the next answer", func(t *testing.T) {
		r := newRig(t)
		org, u := r.org(), r.user()
		plain := r.team(org, "plain", "", p1)
		r.member(org, u, "")
		s := r.svc(syncAndRemove)
		s.hooks.afterCandidates = func(*gorm.DB) {
			r.exec(r.db, `UPDATE teams SET sso_team_id = 'grp-new' WHERE id = ?`, plain.ID)
		}

		r.wantOutcome(s, r.signIn(u, p1, "grp-new"), OutcomeApplied)
		r.wantTeams(u, nil, []models.Team{plain})

		s.hooks.afterCandidates = nil
		r.wantOutcome(s, r.signIn(u, p1, "grp-new"), OutcomeApplied)
		r.wantTeams(u, []models.Team{plain}, nil)
	})

	t.Run("a provider changed between the candidate read and the lock is the one used", func(t *testing.T) {
		r := newRig(t)
		org, u := r.org(), r.user()
		team := r.team(org, "team", "grp-team", p1)
		r.member(org, u, "")
		r.join(u, team)
		s := r.svc(syncAndRemove)
		s.hooks.afterCandidates = func(*gorm.DB) {
			r.exec(r.db, `UPDATE team_sso_providers SET provider_id = ? WHERE team_id = ?`, p2, team.ID)
		}

		r.wantOutcome(s, r.signIn(u, p1), OutcomeApplied)
		r.wantTeams(u, []models.Team{team}, nil)
	})

	t.Run("a group cleared while the apply waits for the team drops the team", func(t *testing.T) {
		r := newRig(t)
		org, u := r.org(), r.user()
		team := r.team(org, "team", "grp-team", p1)
		r.member(org, u, "")
		r.join(u, team)

		r.ahead(r.svc(syncAndRemove), r.signIn(u, p1), func(tx *gorm.DB) {
			patch(r, tx, team, `UPDATE teams SET sso_team_id = NULL WHERE id = ?`, team.ID)
		})
		r.wantTeams(u, []models.Team{team}, nil)
	})

	t.Run("a rename to owners while the apply waits for the team skips the team", func(t *testing.T) {
		r := newRig(t)
		org, u := r.org(), r.user()
		team := r.team(org, "team", "grp-team", p1)
		r.member(org, u, "")
		r.join(u, team)

		res := r.ahead(r.svc(syncAndRemove), r.signIn(u, p1), func(tx *gorm.DB) {
			patch(r, tx, team, `UPDATE teams SET name = 'owners' WHERE id = ?`, team.ID)
		})
		r.wantTeams(u, []models.Team{team}, nil)
		if res.SkippedOwners != 1 {
			t.Errorf("the apply reported %d skipped owners teams, want 1", res.SkippedOwners)
		}
	})

	t.Run("a provider cleared behind the apply's team lock counts from the next answer", func(t *testing.T) {
		r := newRig(t)
		org, u, next := r.org(), r.user(), r.user()
		team := r.team(org, "team", "grp-team", p1)
		r.member(org, u, "")
		r.member(org, next, "")
		r.join(u, team)
		r.join(next, team)
		s := r.svc(syncAndRemove)
		var join func() error
		s.hooks.afterLocks = func(tx *gorm.DB) {
			// The function both team PATCH routes run: it waits for the apply's lock on the team.
			join = r.behind(tx, func() error {
				return repository.NewTeamRepository(r.db).EditLocked(team.ID, func(_ *gorm.DB, _ *models.Team, provider *string) error {
					*provider = ""
					return nil
				})
			})
		}

		r.mustApply(s, r.signIn(u, p1), &join)
		r.wantTeams(u, nil, []models.Team{team})

		s.hooks.afterLocks = nil
		r.wantOutcome(s, r.signIn(next, p1), OutcomeApplied)
		r.wantTeams(next, []models.Team{team}, nil)
	})
}

// AC-13: a team deleted on either side of the apply's team lock, and an organization deleted on
// either side of its organization lock, each complete, and PostgreSQL reports no deadlock.
func TestRace_TeamAndOrganizationDeletes(t *testing.T) {
	seed := func(t *testing.T) (*rig, models.Organization, models.User, models.Team, models.Team) {
		r := newRig(t)
		org, u := r.org(), r.user()
		gone := r.team(org, "gone", "grp-gone", p1)
		added := r.team(org, "added", "grp-added", p1)
		r.member(org, u, "")
		r.join(u, gone)
		return r, org, u, gone, added
	}
	gone := func(r *rig, table string, id uuid.UUID) bool {
		var n int64
		if err := r.check.Table(table).Where("id = ?", id).Count(&n).Error; err != nil {
			r.t.Fatal(err)
		}
		return n == 0
	}

	t.Run("a team deleted while the apply waits is skipped", func(t *testing.T) {
		r, org, u, doomed, added := seed(t)
		res := r.ahead(r.svc(syncAndRemove), r.signIn(u, p1, "grp-added"), func(tx *gorm.DB) {
			r.exec(tx, `SELECT id FROM teams WHERE id = ? FOR UPDATE`, doomed.ID)
			r.exec(tx, `DELETE FROM team_members WHERE team_id = ?`, doomed.ID)
			r.exec(tx, `DELETE FROM team_sso_providers WHERE team_id = ?`, doomed.ID)
			r.exec(tx, `DELETE FROM teams WHERE id = ?`, doomed.ID)
		})
		if res.Removed != 0 || res.Added != 1 {
			t.Errorf("the apply removed %d and added %d, want 0 and 1", res.Removed, res.Added)
		}
		r.wantTeams(u, []models.Team{added}, nil)
		if n := len(r.events(org)); n != 0 {
			t.Errorf("got %d events for a team another transaction deleted, want none", n)
		}
	})

	t.Run("a team delete waits for the apply", func(t *testing.T) {
		r, org, u, doomed, added := seed(t)
		s, teams := r.svc(syncAndRemove), repository.NewTeamRepository(r.db)
		var join func() error
		s.hooks.afterLocks = func(tx *gorm.DB) {
			join = r.behind(tx, func() error { return teams.Delete(doomed.ID) })
		}
		r.mustApply(s, r.signIn(u, p1, "grp-added"), &join)
		r.wantTeams(u, []models.Team{added}, nil)
		if !gone(r, "teams", doomed.ID) {
			t.Error("the team delete behind the apply did not delete the team")
		}
		if n := len(r.events(org)); n != 1 {
			t.Errorf("got %d events, want the removal the apply made before the delete", n)
		}
	})

	t.Run("an organization deleted before the apply locks it", func(t *testing.T) {
		r, org, u, _, _ := seed(t)
		s, orgs := r.svc(syncAndRemove), repository.NewOrganizationRepository(r.db)
		s.hooks.afterCandidates = func(*gorm.DB) {
			if err := orgs.Delete(org.ID); err != nil {
				t.Errorf("deleting the organization: %v", err)
			}
		}
		res := r.mustApply(s, r.signIn(u, p1, "grp-added"))
		if res.Added != 0 || res.Removed != 0 {
			t.Errorf("the apply added %d and removed %d in a deleted organization, want nothing", res.Added, res.Removed)
		}
		if !gone(r, "organizations", org.ID) {
			t.Error("the organization is still there")
		}
	})

	t.Run("an organization tombstoned before the apply locks it", func(t *testing.T) {
		r, org, u, assigned, added := seed(t)
		s, orgs := r.svc(syncAndRemove), repository.NewOrganizationRepository(r.db)
		s.hooks.afterCandidates = func(*gorm.DB) {
			if removed, err := orgs.Tombstone(org.ID, u.ID); err != nil || !removed {
				t.Fatalf("tombstoning the organization: removed=%t, error=%v", removed, err)
			}
		}
		res := r.mustApply(s, r.signIn(u, p1, "grp-added"))
		if res.Added != 0 || res.Removed != 0 {
			t.Errorf("sync changed a tombstoned organization: added %d, removed %d", res.Added, res.Removed)
		}
		r.wantTeams(u, []models.Team{assigned}, []models.Team{added})
	})

	t.Run("an organization delete waits for the apply", func(t *testing.T) {
		r, org, u, _, _ := seed(t)
		s, orgs := r.svc(syncAndRemove), repository.NewOrganizationRepository(r.db)
		var join func() error
		s.hooks.afterLocks = func(tx *gorm.DB) {
			join = r.behind(tx, func() error { return orgs.Delete(org.ID) })
		}
		res := r.mustApply(s, r.signIn(u, p1, "grp-added"), &join)
		if res.Added != 1 || res.Removed != 1 {
			t.Errorf("the apply added %d and removed %d, want 1 and 1", res.Added, res.Removed)
		}
		if !gone(r, "organizations", org.ID) {
			t.Error("the organization delete behind the apply did not delete it")
		}
	})
}

// AC-05: a membership DELETE overlapping an apply. Before the apply's writes, the apply creates the
// membership its addition needs again, as a synced one. Behind them, the DELETE removes the
// membership with the team memberships the apply just made. Neither order deadlocks.
func TestRace_MembershipDeleteAgainstTheApply(t *testing.T) {
	seed := func(t *testing.T) (*rig, models.Organization, models.User, models.Team, uuid.UUID) {
		r := newRig(t)
		org, u := r.org(), r.user()
		added := r.team(org, "added", "grp-added", p1)
		r.member(org, u, "")
		var m models.OrganizationMember
		if err := r.db.Take(&m, "organization_id = ? AND user_id = ?", org.ID, u.ID).Error; err != nil {
			t.Fatal(err)
		}
		return r, org, u, added, m.ID
	}

	t.Run("before the apply takes the membership lock", func(t *testing.T) {
		r, org, u, added, member := seed(t)
		s, orgs := r.svc(syncAndRemove), repository.NewOrganizationRepository(r.db)
		s.hooks.betweenTransactions = func() {
			if err := orgs.DeleteMemberByID(member, true); err != nil {
				t.Errorf("deleting the membership: %v", err)
			}
		}
		r.mustApply(s, r.signIn(u, p1, "grp-added"))
		r.wantTeams(u, []models.Team{added}, nil)
		r.wantOrg(u, org, "sso")
	})

	t.Run("behind the apply's writes", func(t *testing.T) {
		r, org, u, added, member := seed(t)
		s, orgs := r.svc(syncAndRemove), repository.NewOrganizationRepository(r.db)
		var join func() error
		s.hooks.beforeCommit = func(tx *gorm.DB) {
			join = r.behind(tx, func() error { return orgs.DeleteMemberByID(member, true) })
		}
		r.mustApply(s, r.signIn(u, p1, "grp-added"), &join)
		r.wantTeams(u, nil, []models.Team{added})
		r.wantOrg(u, org, "")
	})
}
