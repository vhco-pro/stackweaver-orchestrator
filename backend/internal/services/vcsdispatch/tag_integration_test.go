// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcsdispatch

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// publishes adds a module of the tenant that publishes repo's tags through conn.
func (f *tenant) publishes(t *testing.T, db *gorm.DB, conn uuid.UUID, repo string, auto bool) *models.Module {
	t.Helper()
	m := &models.Module{
		ID: uuid.New(), OrganizationID: f.org.ID, Name: "net-" + uuid.NewString()[:8], Provider: "aws",
		VCSConnectionID: &conn, VCSRepository: repo, AutoPublishTags: auto,
	}
	create(t, db, m)
	t.Cleanup(func() {
		db.Delete(&models.WorkItem{}, "module_id = ?", m.ID)
		db.Delete(&models.ModuleVersion{}, "module_id = ?", m.ID)
		db.Delete(&models.Module{}, "id = ?", m.ID)
	})
	return m
}

func captures(t *testing.T, db *gorm.DB, m *models.Module) int64 {
	t.Helper()
	var n int64
	if err := db.Model(&models.WorkItem{}).Where("module_id = ? AND kind = ?", m.ID, models.WorkItemModuleTagSnapshot).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

// A tag is captured once for each module that publishes it through the targeted connection, and for
// no module of another organization, one that only names the connection included (AC-10, AC-19).
func TestTagQueuesOneCapturePerPublishingModule(t *testing.T) {
	db := testDB(t)
	repo := "acme/dispatch-" + uuid.NewString()[:8]
	f, other := newTenant(t, db, repo), newTenant(t, db, repo)
	module, manual := f.publishes(t, db, f.conn.ID, repo, true), f.publishes(t, db, f.conn.ID, repo, false)
	ownConnection, foreignConnection := other.publishes(t, db, other.conn.ID, repo, true), other.publishes(t, db, f.conn.ID, repo, true)
	published := f.publishes(t, db, f.conn.ID, repo, true)
	create(t, db, &models.ModuleVersion{ID: uuid.New(), ModuleID: published.ID, Version: "1.2.0", PublishedAt: time.Now()})

	d := newDispatcher(db)
	d.Modules, d.ModuleVersions = repository.NewModuleRepository(db), repository.NewModuleVersionRepository(db)
	for range 2 {
		queued, err := d.Tag(t.Context(), TagChange{Targets: []Target{{Connection: f.conn}}, Repository: repo, Tag: "v1.2.0"})
		if err != nil || queued.Queued != 1 {
			t.Fatalf("queued %d (%v), want the one module without the version", queued.Queued, err)
		}
	}
	if queued, err := d.Tag(t.Context(), TagChange{Targets: []Target{{Connection: f.conn}}, Repository: repo, Tag: "nightly"}); err != nil || queued.Queued != 0 {
		t.Errorf("a tag that is no version queued %d (%v)", queued.Queued, err)
	}
	for _, tt := range []struct {
		name   string
		module *models.Module
		want   int64
	}{
		{"publishing module", module, 1},
		{"auto-publish off", manual, 0},
		{"version exists", published, 0},
		{"another organization", ownConnection, 0},
		{"another organization naming this connection", foreignConnection, 0},
	} {
		if n := captures(t, db, tt.module); n != tt.want {
			t.Errorf("%s: %d captures, want %d", tt.name, n, tt.want)
		}
	}
}
