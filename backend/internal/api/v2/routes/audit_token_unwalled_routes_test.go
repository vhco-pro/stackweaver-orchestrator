// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// TestAuditTokenIsRefusedOnTheRegistryKeyRoutes drives the real router with a real audit trail
// token. The GPG key routes live on the root router, outside the org wall, so its registry test
// cannot see them.
func TestAuditTokenIsRefusedOnTheRegistryKeyRoutes(t *testing.T) {
	f := setupSettingsGuard(t)
	keys := apikey.NewService(repository.NewAPIKeyRepository(f.db), repository.NewOrganizationRepository(f.db),
		repository.NewProjectRepository(f.db), repository.NewTeamRepository(f.db))
	_, audit, err := keys.CreateAuditTrailToken(f.owner.ID, f.orgA.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	key := models.GPGKey{OrganizationID: f.orgA.ID, CreatedBy: f.owner.ID, KeyID: "ABCDEF0123456789", ASCIIArmor: "fixture public key"}
	if err := f.db.Create(&key).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(&key).Error; err != nil {
			t.Errorf("removing the GPG fixture: %v", err)
		}
	})

	const prefix = "/api/registry/:registry/v2/gpg-keys"
	body := []byte(`{"data":{"type":"gpg-keys","attributes":{"namespace":"` + f.orgA.Name + `","ascii-armor":"x"}}}`)
	routes := 0
	for _, rt := range f.router.Routes() {
		if !strings.HasPrefix(rt.Path, prefix) {
			continue
		}
		routes++
		path := strings.NewReplacer(":registry", "private", ":namespace", f.orgA.Name, ":key_id", key.KeyID).Replace(rt.Path)
		if rt.Path == prefix {
			path += "?filter[namespace]=" + f.orgA.Name
		}
		if got := f.do(rt.Method, path, audit, body); got.Code != http.StatusForbidden || !strings.Contains(got.Body.String(), "An audit trail token may only read") {
			t.Errorf("%s %s with the audit trail token answered %d %s, want 403", rt.Method, rt.Path, got.Code, got.Body.String())
		}
		if rt.Method == http.MethodGet {
			got := f.do(rt.Method, path, f.tokens["user-bound token"], nil)
			if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), key.KeyID) {
				t.Errorf("GET %s with a member's own token answered %d %s, want 200 with the fixture key", rt.Path, got.Code, got.Body.String())
			}
		}
	}
	if routes != 5 {
		t.Fatalf("found %d GPG key routes, want 5", routes)
	}
}
