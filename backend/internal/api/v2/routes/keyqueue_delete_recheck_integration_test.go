// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/keyqueue"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/core/models"
)

// unlimitedDeletes are delete queues that give a test the time to change something while a delete waits.
func unlimitedDeletes() v2routes.KeyQueues {
	return v2routes.KeyQueues{InventoryDeletes: keyqueue.New("inventory delete", keyqueue.Options{}), ConnectionRemovals: keyqueue.New("VCS connection removal", keyqueue.Options{})}
}

// TestKeyQueue_DeletePermission proves that a delete whose caller loses the permission for it while it
// waits, for its turn or for the lock in PostgreSQL, is refused and deletes nothing.
func TestKeyQueue_DeletePermission(t *testing.T) {
	queues := unlimitedDeletes()
	f := newDeleteFixture(t, queues)
	var member models.TeamMember
	if err := f.db.Take(&member, "team_id IN (SELECT id FROM teams WHERE organization_id = ?)", f.org.ID).Error; err != nil {
		t.Fatal(err)
	}
	for _, kind := range deleteKinds {
		for _, query := range slices.Compact([]string{"", kind.other}) {
			for _, where := range []string{"its turn", "the lock"} {
				t.Run(kind.name+query+" waiting for "+where, func(t *testing.T) {
					d := kind.seed(f, t)
					var release func()
					waits := func() bool { return kind.queue(queues).WaitingFor(d.id.String()) == 1 }
					if where == "its turn" {
						release = holdKey(t, kind.queue(queues), d.id.String())
					} else {
						release = f.holdSyncs(t, d)
						waits = func() bool { return f.advisoryWaits(t) == 1 }
					}
					answers := f.serveAll(t, map[string]*http.Request{"delete": f.remove(d.path + query)})
					eventually(t, "the delete waits", waits)
					if err := f.db.Delete(&models.TeamMember{}, "id = ?", member.ID).Error; err != nil {
						t.Fatal(err)
					}
					release()
					if a := answers()[0]; a.Code != http.StatusForbidden && a.Code != http.StatusNotFound {
						t.Errorf("the delete answered %d %s, want a refusal", a.Code, a.Body)
					}
					if !f.exists(t, d) {
						t.Error("the delete removed the record without the permission")
					}
					f.create(t, &member)
					if w := f.serve(f.remove(d.path + query)); w.Code != http.StatusNoContent {
						t.Errorf("with the permission the delete answered %d: %s", w.Code, w.Body)
					}
				})
			}
		}
	}

	t.Run("an inventory that moved to another project", func(t *testing.T) {
		// The caller may write in the first project only.
		elsewhere := &models.Project{ID: uuid.New(), OrganizationID: f.org.ID, Name: "elsewhere-" + uuid.NewString()[:8]}
		user := &models.User{ID: uuid.New(), ZitadelSubject: "writer-" + uuid.NewString(), Email: uuid.NewString()[:8] + "@test.local"}
		team := &models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "writers"}
		f.create(t, elsewhere, user, team, &models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: user.ID},
			&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID},
			&models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: f.project, Access: new("admin")})
		_, token, err := f.keys.CreateUserToken(user.ID, "writer", nil)
		if err != nil {
			t.Fatal(err)
		}
		d := f.inventory(t)
		release := f.holdSyncs(t, d)
		answers := f.serveAll(t, map[string]*http.Request{"delete": f.request(http.MethodDelete, d.path, token, "")})
		eventually(t, "the delete waits", func() bool { return f.advisoryWaits(t) == 1 })
		if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", d.id).UpdateColumn("project_id", elsewhere.ID).Error; err != nil {
			t.Fatal(err)
		}
		release()
		if a := answers()[0]; a.Code != http.StatusForbidden || !f.exists(t, d) {
			t.Errorf("the delete answered %d %s and the inventory exists: %t, want 403 and true", a.Code, a.Body, f.exists(t, d))
		}
	})
}

// credential is the creation of a Git credential that mints from a connection.
func (f *deleteFixture) credential(name string, connection uuid.UUID) *http.Request {
	return f.request(http.MethodPost, "/api/v2/organizations/"+f.org.Name+"/git-credentials", f.owner, fmt.Sprintf(
		`{"data":{"type":"git-credentials","attributes":{"name":%q,"kind":"github-app"},"relationships":{"vcs-connection":{"data":{"type":"vcs-connections","id":%q}}}}}`, name, connection))
}

// TestKeyQueue_ConnectionInUse proves that a removal and a Git credential that takes the connection
// meanwhile end with one of them refused, never with a credential of a connection that is gone.
func TestKeyQueue_ConnectionInUse(t *testing.T) {
	queues := unlimitedDeletes()
	f := newDeleteFixture(t, queues)

	t.Run("a credential created while the removal waits", func(t *testing.T) {
		d := f.connection(t)
		release := holdKey(t, queues.ConnectionRemovals, d.id.String())
		answers := f.serveAll(t, map[string]*http.Request{"removal": f.remove(d.path)})
		eventually(t, "the removal waits", func() bool { return queues.ConnectionRemovals.WaitingFor(d.id.String()) == 1 })
		if w := f.serve(f.credential("meanwhile", d.id)); w.Code != http.StatusCreated {
			t.Fatalf("creating the credential answered %d: %s", w.Code, w.Body)
		}
		release()
		if a := answers()[0]; a.Code != http.StatusConflict || !strings.Contains(a.Body.String(), "meanwhile") || !f.exists(t, d) {
			t.Errorf("the removal answered %d %s and the connection exists: %t, want 409 naming the credential and true", a.Code, a.Body, f.exists(t, d))
		}
	})

	for name, req := range map[string]func(t *testing.T, connection uuid.UUID) *http.Request{
		"created": func(_ *testing.T, connection uuid.UUID) *http.Request { return f.credential("late", connection) },
		"pointed at it": func(t *testing.T, connection uuid.UUID) *http.Request {
			if w := f.serve(f.credential("moves", f.connection(t).id)); w.Code != http.StatusCreated {
				t.Fatalf("creating the credential answered %d: %s", w.Code, w.Body)
			}
			var id string
			if err := f.db.Raw("SELECT id FROM git_credentials WHERE name = 'moves'").Scan(&id).Error; err != nil {
				t.Fatal(err)
			}
			return f.request(http.MethodPatch, "/api/v2/git-credentials/"+id, f.owner, fmt.Sprintf(
				`{"data":{"type":"git-credentials","id":%q,"relationships":{"vcs-connection":{"data":{"type":"vcs-connections","id":%q}}}}}`, id, connection))
		},
	} {
		t.Run("a credential "+name+" while the connection is being removed", func(t *testing.T) {
			d := f.connection(t)
			late := req(t, d.id)
			tx := f.db.Begin()
			defer tx.Rollback()
			for _, statement := range []string{"UPDATE ansible_inventories SET vcs_connection_id = NULL WHERE vcs_connection_id = ?", "DELETE FROM vcs_connections WHERE id = ?"} {
				if err := tx.Exec(statement, d.id).Error; err != nil {
					t.Fatal(err)
				}
			}
			answers := f.serveAll(t, map[string]*http.Request{"credential": late})
			eventually(t, "the credential waits for the removal", func() bool { return f.sessions(t, "wait_event_type = 'Lock'") == 1 })
			if err := tx.Commit().Error; err != nil {
				t.Fatal(err)
			}
			if a := answers()[0]; a.Code != http.StatusNotFound {
				t.Errorf("the credential answered %d: %s, want 404", a.Code, a.Body)
			}
			var dangling int64
			if err := f.db.Model(&models.GitCredential{}).Where("vcs_connection_id = ?", d.id).Count(&dangling).Error; err != nil {
				t.Fatal(err)
			}
			if dangling != 0 {
				t.Errorf("%d credentials name the removed connection", dangling)
			}
		})
	}
}

// TestKeyQueue_DeletesOnTwoReplicas proves that one of two deletes on replicas that do not share a queue
// deletes the record, and the other is told that it is missing.
func TestKeyQueue_DeletesOnTwoReplicas(t *testing.T) {
	f := newDeleteFixture(t, v2routes.NewKeyQueues())
	other := *f
	other.keyQueueFixture = f.anotherReplica(v2routes.NewKeyQueues())
	for _, kind := range deleteKinds {
		for _, queries := range [][2]string{{"", ""}, {"", kind.other}, {kind.other, kind.other}} {
			t.Run(fmt.Sprintf("%s %q", kind.name, queries), func(t *testing.T) {
				d := kind.seed(f, t)
				release := f.holdSyncs(t, d)
				other.held = f.held
				first := f.serveAll(t, map[string]*http.Request{"first": f.remove(d.path + queries[0])})
				second := other.serveAll(t, map[string]*http.Request{"second": f.remove(d.path + queries[1])})
				// The second waits for the inventory's lock too, or for the connection's row, which the first holds.
				eventually(t, "both replicas wait for a lock", func() bool { return f.sessions(t, "wait_event_type = 'Lock'") == 2 })
				release()
				codes := []int{first()[0].Code, second()[0].Code}
				slices.Sort(codes)
				if want := []int{http.StatusNoContent, http.StatusNotFound}; !slices.Equal(codes, want) {
					t.Errorf("the deletes answered %v, want %v", codes, want)
				}
			})
		}
	}
}
