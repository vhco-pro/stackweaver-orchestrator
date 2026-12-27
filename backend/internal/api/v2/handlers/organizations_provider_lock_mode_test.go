// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"

	tfe "github.com/hashicorp/go-tfe"
	tfejsonapi "github.com/hashicorp/jsonapi"
)

func TestProviderLockModeOrganization(t *testing.T) {
	f := setupOrgVersionFixture(t)
	outside := setupOrgVersionFixture(t)
	org := f.createOrg(t, "lock-"+f.sfx)
	path := "/api/v2/organizations/" + org.Name
	update := func(value any) string {
		return storedAsSentDocument(t, "organizations", map[string]any{"provider-lock-mode": value})
	}
	check := func(body, want string) {
		t.Helper()
		for _, method := range []string{http.MethodPatch, http.MethodGet} {
			code, raw := storedAsSentCall(t, f.router, method, path, f.creator.ID, body)
			if code != http.StatusOK {
				t.Fatalf("%s = %d %s", method, code, raw)
			}
			_, attrs := storedAsSentResource(t, raw)
			if attrs["provider-lock-mode"] != want {
				t.Errorf("%s mode = %v, want %s", method, attrs["provider-lock-mode"], want)
			}
			body = ""
		}
	}
	for _, value := range []any{"invalid", 42, "", nil} {
		code, raw := storedAsSentCall(t, f.router, http.MethodPatch, path, f.creator.ID, update(value))
		if code != 422 || !strings.Contains(string(raw), "/data/attributes/provider-lock-mode") {
			t.Errorf("mode %v = %d %s", value, code, raw)
		}
	}
	check(update("readonly"), "readonly")
	code, _ := storedAsSentCall(t, f.router, http.MethodPatch, path, outside.creator.ID, update("update"))
	if code != 403 {
		t.Errorf("outsider = %d", code)
	}
	// The stock provider sends name and email on every organization update.
	var body strings.Builder
	if err := tfejsonapi.MarshalPayload(&body, &tfe.OrganizationUpdateOptions{Name: &org.Name, Email: &org.Email}); err != nil {
		t.Fatal(err)
	}
	check(body.String(), "readonly")
	check(update("update"), "update")
	check(update("inherit"), "inherit")
}
