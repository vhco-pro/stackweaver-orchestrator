// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Creating or renaming an organization to a name another one holds in another case answers 409.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"
)

func TestOrganizationName_ConflictsIgnoreCase(t *testing.T) {
	f := setupOrgVersionFixture(t)
	held, own := f.createOrg(t, "orgcase-held-"+f.sfx), f.createOrg(t, "orgcase-own-"+f.sfx)
	variant := strings.ToUpper(held.Name)
	t.Cleanup(func() { deleteOrganizationsByName(f.db, []string{variant, strings.ToUpper(own.Name)}) })

	doc := func(name string) string {
		return `{"data":{"type":"organizations","attributes":{"name":"` + name + `","email":"a@test.local"}}}`
	}
	if code, body := storedAsSentCall(t, f.router, http.MethodPost, "/api/v2/organizations", f.creator.ID, doc(variant)); code != http.StatusConflict {
		t.Errorf("create = %d (%s), want 409", code, body)
	}
	if code, body := storedAsSentCall(t, f.router, http.MethodPatch, "/api/v2/organizations/"+own.Name, f.creator.ID, doc(variant)); code != http.StatusConflict {
		t.Errorf("rename = %d (%s), want 409", code, body)
	}
	if code, body := storedAsSentCall(t, f.router, http.MethodPatch, "/api/v2/organizations/"+own.Name, f.creator.ID, doc(strings.ToUpper(own.Name))); code != http.StatusOK {
		t.Errorf("changing the case of its own name = %d (%s), want 200", code, body)
	}
}
