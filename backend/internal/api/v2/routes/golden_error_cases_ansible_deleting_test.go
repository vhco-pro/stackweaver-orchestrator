// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"net/http"
	"testing"
)

// The 409 of a request that needs a sync or capture while its project or organization is being deleted
// (#1497). Each case sends the request that the route's write case sends.
func init() {
	for _, route := range []string{
		"POST /api/v2/ansible/playbooks/:id/actions/sync",
		"POST /api/v2/ansible/inventories/:id/actions/sync",
		"POST /api/v2/ansible/inventory-sources/:source_id/actions/sync",
		"POST /api/v2/ansible/inventories/:id/actions/run-command",
		"POST /api/v2/ansible/job-templates/:id/launch",
		"POST /api/v2/ansible/job-templates/:id/callback",
		"POST /api/v2/ansible/jobs/:id/actions/relaunch",
		"POST /api/v2/ansible/schedules/:schedule_id/actions/run-now",
		"POST /api/v2/organizations/:name/ansible/jobs",
	} {
		registerErrorCases(errorCase{
			route: route, name: "being-deleted",
			summary: "The project or organization is being deleted. That delete can still be refused, so send the request again.", status: http.StatusConflict,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				req := writeCaseOf(t, route).prepare(t, w)
				ansibleStored(t, w, "UPDATE ansible_inventory_sources SET enabled = true, update_on_launch = true, update_cache_timeout = 0")
				ansibleStored(t, w, "DELETE FROM work_items") // a launch would wait for an unfinished sync instead of requesting one
				organizationDeleting(t, w)
				return req
			},
		})
	}
	const command = "POST /api/v2/ansible/inventories/:id/actions/run-command"
	registerErrorCases(errorCase{
		route: command, name: "inventory-not-found",
		summary: "The inventory does not exist.", status: http.StatusNotFound,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			req := writeCaseOf(t, command).prepare(t, w)
			req.URL.Path = "/api/v2/ansible/inventories/00000000-0000-4000-8000-000000000000/actions/run-command"
			return req
		},
	})
}

func writeCaseOf(t *testing.T, route string) writeCase {
	t.Helper()
	for _, wc := range writeCases {
		if wc.route == route {
			return wc
		}
	}
	t.Fatalf("%s has no write case", route)
	return writeCase{}
}

// organizationDeleting holds, until the case ends, the lock that a delete of the organization holds
// (lockWorkItemParent in core/repository/work_item.go).
func organizationDeleting(t *testing.T, w *writeRun) {
	t.Helper()
	tx := w.db.Begin()
	t.Cleanup(func() { tx.Rollback() })
	if err := tx.Exec("SELECT pg_advisory_xact_lock(hashtextextended('stackweaver.work_item_parent:' || ?::text, 0))", w.organizationID(t)).Error; err != nil {
		t.Fatalf("holding the organization: %v", err)
	}
}

func (w *writeRun) organizationID(t *testing.T) string {
	t.Helper()
	var id string
	if err := w.db.Raw("SELECT organization_id::text FROM ansible_inventories WHERE id = ?", w.id("inventories")).Scan(&id).Error; err != nil || id == "" {
		t.Fatalf("reading the organization of the seeded inventory: %q, %v", id, err)
	}
	return id
}
