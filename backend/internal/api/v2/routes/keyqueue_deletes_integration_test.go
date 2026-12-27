// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/keyqueue"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// deleteFixture is an organization with an owner who deletes its records.
type deleteFixture struct {
	*keyQueueFixture
	project uuid.UUID
	owner   string // the owner's token
}

func newDeleteFixture(t *testing.T, queues v2routes.KeyQueues) *deleteFixture {
	t.Helper()
	f := &deleteFixture{keyQueueFixture: newKeyQueueFixture(t, queues, nil), project: uuid.New()}
	sfx := uuid.NewString()[:8]
	user := &models.User{ID: uuid.New(), ZitadelSubject: "deletes-" + sfx, Email: "deletes-" + sfx + "@test.local"}
	owners := &models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "owners"}
	f.create(t, user, owners, &models.Project{ID: f.project, OrganizationID: f.org.ID, Name: "deletes-" + sfx},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: user.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: user.ID})
	var err error
	if _, f.owner, err = f.keys.CreateUserToken(user.ID, "deletes", nil); err != nil {
		t.Fatal(err)
	}
	return f
}

// deletable is a record that a kind of delete removes, and the inventory whose sync lock that takes.
type deletable struct {
	path      string
	record    any
	id        uuid.UUID
	inventory uuid.UUID
}

func (f *deleteFixture) inventory(t *testing.T) deletable {
	t.Helper()
	inv := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: &f.project, Name: "deletes-" + uuid.NewString()[:8], Type: models.InventoryTypeStatic}
	f.create(t, inv)
	return deletable{path: "/api/v2/ansible/inventories/" + inv.ID.String(), record: &models.AnsibleInventory{}, id: inv.ID, inventory: inv.ID}
}

// connection seeds a VCS connection with one inventory attached.
func (f *deleteFixture) connection(t *testing.T) deletable {
	t.Helper()
	sfx := uuid.NewString()[:8]
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub, InstallationID: sfx, AccountName: "deletes-" + sfx}
	inv := &models.AnsibleInventory{
		ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: &f.project, Name: "deletes-" + sfx, Type: models.InventoryTypeVCS,
		VCSConnectionID: &conn.ID, VCSRepository: "infra/deletes", VCSBranch: "main",
	}
	f.create(t, conn, inv)
	return deletable{path: "/api/v2/vcs-connections/" + conn.ID.String(), record: &models.VCSConnection{}, id: conn.ID, inventory: inv.ID}
}

func (f *deleteFixture) remove(path string) *http.Request {
	return f.request(http.MethodDelete, path, f.owner, "")
}

func (f *deleteFixture) holdSyncs(t *testing.T, d deletable) (release func()) {
	t.Helper()
	return f.hold(t, "?", repository.InventorySyncLockKey(d.inventory))
}

func (f *deleteFixture) exists(t *testing.T, d deletable) bool {
	t.Helper()
	switch err := f.db.Take(d.record, "id = ?", d.id).Error; err {
	case nil:
		return true
	case gorm.ErrRecordNotFound:
		return false
	default:
		t.Fatal(err)
		return false
	}
}

// deleteKinds are the two families of deletes with their queue, and the query of every other request.
var deleteKinds = []struct {
	name  string
	seed  func(*deleteFixture, *testing.T) deletable
	queue func(v2routes.KeyQueues) *keyqueue.Queue
	other string
}{
	{"inventory", (*deleteFixture).inventory, func(q v2routes.KeyQueues) *keyqueue.Queue { return q.InventoryDeletes }, "?force=true"},
	{"VCS connection", (*deleteFixture).connection, func(q v2routes.KeyQueues) *keyqueue.Queue { return q.ConnectionRemovals }, ""},
}

// twentyDeletes returns 20 deletes of the record, every other one with the kind's query.
func (f *deleteFixture) twentyDeletes(d deletable, other string) map[string]*http.Request {
	requests := map[string]*http.Request{}
	for i := range 10 {
		requests[fmt.Sprintf("plain-%d", i)] = f.remove(d.path)
		requests[fmt.Sprintf("other-%d", i)] = f.remove(d.path + other)
	}
	return requests
}

// TestKeyQueue_Deletes proves AC-03: while the lock that a delete needs is held, the deletes of one
// record hold one connection of the API, and once it is free one of them deletes the record.
func TestKeyQueue_Deletes(t *testing.T) {
	for _, kind := range deleteKinds {
		t.Run(kind.name, func(t *testing.T) {
			queues := v2routes.NewKeyQueues()
			f := newDeleteFixture(t, queues)
			d := kind.seed(f, t)
			missing := f.serve(f.remove(d.path[:len(d.path)-36] + uuid.NewString()))
			if missing.Code != http.StatusNotFound {
				t.Fatalf("a delete of a random ID answered %d: %s", missing.Code, missing.Body)
			}

			release := f.holdSyncs(t, d)
			wait := f.serveAll(t, f.twentyDeletes(d, kind.other))
			eventually(t, "19 deletes wait in the queue", func() bool { return kind.queue(queues).WaitingFor(d.id.String()) == 19 })
			f.oneConnection(t)
			release()

			deleted := 0
			for _, a := range wait() {
				switch {
				case a.Code == http.StatusNoContent:
					deleted++
				// A token's request for a random ID is refused by the organization wall, before the handler
				// that words the same answer.
				case a.Code != missing.Code || !strings.Contains(a.Body.String(), "not found"):
					t.Errorf("%s answered %d %s, want the answer for a missing record: %s", a.marker, a.Code, a.Body, missing.Body)
				}
			}
			if deleted != 1 || f.exists(t, d) {
				t.Errorf("%d requests deleted the record and it exists: %t, want one and false", deleted, f.exists(t, d))
			}
		})

		t.Run(kind.name+" without the queue", func(t *testing.T) {
			f := newDeleteFixture(t, v2routes.KeyQueues{})
			d := kind.seed(f, t)
			release := f.holdSyncs(t, d)
			wait := f.serveAll(t, f.twentyDeletes(d, kind.other))
			f.fillsThePool(t)
			release()
			wait()
		})

		t.Run(kind.name+" canceled in PostgreSQL", func(t *testing.T) {
			var (
				mu     sync.Mutex
				events []string // what the hooks see, in order
			)
			see := func(event string) func(string) {
				return func(string) {
					mu.Lock()
					defer mu.Unlock()
					events = append(events, event)
				}
			}
			var f *deleteFixture
			ended := see("its end")
			q := keyqueue.New("delete", keyqueue.Options{Hooks: keyqueue.Hooks{Acquired: see("a turn"), Released: func(key string) {
				ended(key)
				// The turn ends only once nothing of the delete is left, also when its client went.
				if inUse, waits := f.pool.Stats().InUse, f.advisoryWaits(t); inUse != 0 || waits != 0 {
					t.Errorf("at the end of a turn the API has %d connections in use and %d sessions waiting for a lock, want none", inUse, waits)
				}
			}}})
			f = newDeleteFixture(t, v2routes.KeyQueues{InventoryDeletes: q, ConnectionRemovals: q})
			d := kind.seed(f, t)
			release := f.holdSyncs(t, d)
			ctx, leave := context.WithCancel(t.Context())
			first := f.serveAll(t, map[string]*http.Request{"first": f.remove(d.path).WithContext(ctx)})
			eventually(t, "the first delete waits for the lock", func() bool { return f.advisoryWaits(t) == 1 })
			second := f.serveAll(t, map[string]*http.Request{"second": f.remove(d.path)})
			eventually(t, "the second delete waits in the queue", func() bool { return q.WaitingFor(d.id.String()) == 1 })
			leave()
			if a := first()[0]; a.Body.Len() != 0 {
				t.Errorf("a client that left was answered %d %s", a.Code, a.Body)
			}
			if !f.exists(t, d) {
				t.Error("the canceled delete removed the record")
			}
			f.oneConnection(t)
			release()
			if a := second()[0]; a.Code != http.StatusNoContent {
				t.Errorf("the second delete answered %d: %s", a.Code, a.Body)
			}
			want := []string{"a turn", "its end", "a turn", "its end"}
			if !slices.Equal(events, want) {
				t.Errorf("the queue saw %q, want %q", events, want)
			}
		})
	}
}
