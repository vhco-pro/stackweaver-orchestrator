// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The organization token, audit trail token and team token routes, through the router the server
// mounts, answer an organization key only when it holds the admin level, and never mint a token
// that outlives the key that asked. The organization token and the owners team token keep
// managing these tokens, as terraform-provider-tfe needs.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// expiringKey mints an organization key with the given scope that expires at the given time.
func (f *scopedTokensFixture) expiringKey(t *testing.T, expires time.Time, scopes ...string) string {
	t.Helper()
	_, token, err := f.keys.CreateAPIKey(f.owner.ID, "scoped-"+uuid.NewString()[:8], scopes, &expires)
	if err != nil {
		t.Fatalf("mint a key with %v: %v", scopes, err)
	}
	return token
}

func tokenBody(expiredAt *time.Time) map[string]any {
	attrs := map[string]any{}
	if expiredAt != nil {
		attrs["expired-at"] = expiredAt.UTC().Format(time.RFC3339)
	}
	return map[string]any{"data": map[string]any{"type": "authentication-token", "attributes": attrs}}
}

func TestScopedTokens_TokenRoutesNeedAnAdminKey(t *testing.T) {
	f := setupScopedTokens(t)
	org := f.org.ID.String()
	var owners models.Team
	if err := f.h.db.Where("organization_id = ? AND name = ?", f.org.ID, "owners").First(&owners).Error; err != nil {
		t.Fatalf("find the owners team: %v", err)
	}
	team := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "scoped-" + uuid.NewString()[:8]}
	if err := f.h.db.Create(&team).Error; err != nil {
		t.Fatalf("seed team: %v", err)
	}
	orgToken := "/api/v2/organizations/" + f.org.Name + "/authentication-token"
	auditToken := orgToken + "?token=audit-trails"
	teamToken := "/api/v2/teams/" + team.ID.String() + "/authentication-token"
	ownersToken := "/api/v2/teams/" + owners.ID.String() + "/authentication-token"

	// The organization's own token, minted the way its endpoint does: by an owner.
	_, existing, err := f.keys.CreateOrganizationToken(f.owner.ID, f.org.ID, nil)
	if err != nil {
		t.Fatalf("mint the organization token: %v", err)
	}
	stillWorks := func(t *testing.T) {
		t.Helper()
		if rec := f.do(t, existing, http.MethodGet, "/api/v2/organizations/"+f.org.Name, nil); rec.Code != http.StatusOK {
			t.Fatalf("the organization token no longer works: GET organization = %d", rec.Code)
		}
	}

	// A refused answer must not print the body: an unexpected success would hold a new token.
	refused := func(t *testing.T, key, method, path string) {
		t.Helper()
		if rec := f.do(t, key, method, path, nil); rec.Code != http.StatusForbidden {
			t.Errorf("%s %s = %d, want 403", method, path, rec.Code)
		}
	}
	for name, key := range map[string]string{
		"a write key":                   f.scopedKey(t, "org:"+org+":write"),
		"a read key":                    f.scopedKey(t, "org:"+org+":read"),
		"a plain team-scoped admin key": f.scopedKey(t, "team:"+owners.ID.String()+":admin"),
		"a key with team write and project admin": f.scopedKey(t, "team:"+owners.ID.String()+":write", "project:"+f.project.ID.String()+":admin"),
	} {
		for _, path := range []string{orgToken, auditToken, teamToken, ownersToken} {
			t.Run(name+" does not mint at "+path, func(t *testing.T) {
				refused(t, key, http.MethodPost, path)
				refused(t, key, http.MethodDelete, path)
				stillWorks(t)
			})
		}
	}

	t.Run("a past expiry is refused and the working token stays", func(t *testing.T) {
		key := f.scopedKey(t, "org:"+org+":admin")
		past := time.Now().Add(-time.Minute)
		for _, path := range []string{orgToken, auditToken, teamToken} {
			if rec := f.do(t, key, http.MethodPost, path, tokenBody(&past)); rec.Code != http.StatusUnprocessableEntity {
				t.Errorf("POST %s with a past expired-at = %d, want 422", path, rec.Code)
			}
		}
		stillWorks(t)
	})

	t.Run("an expiring admin key mints nothing that outlives it", func(t *testing.T) {
		expires := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
		key := f.expiringKey(t, expires, "org:"+org+":admin")
		later := expires.Add(time.Hour)
		for _, path := range []string{orgToken, auditToken, teamToken} {
			if rec := f.do(t, key, http.MethodPost, path, nil); rec.Code != http.StatusUnprocessableEntity {
				t.Errorf("POST %s without expired-at = %d, want 422.\nbody: %s", path, rec.Code, rec.Body.String())
			}
			if rec := f.do(t, key, http.MethodPost, path, tokenBody(&later)); rec.Code != http.StatusUnprocessableEntity {
				t.Errorf("POST %s expiring after the key = %d, want 422.\nbody: %s", path, rec.Code, rec.Body.String())
			}
		}
		stillWorks(t)
		sooner := expires.Add(-time.Hour)
		if rec := f.do(t, key, http.MethodPost, teamToken, tokenBody(&sooner)); rec.Code != http.StatusCreated {
			t.Fatalf("POST team token expiring before the key = %d, want 201", rec.Code)
		}
		// The stored token carries exactly the requested expiry.
		var minted models.APIKey
		if err := f.h.db.Where("team_id = ? AND is_team_token = ?", team.ID, true).First(&minted).Error; err != nil {
			t.Fatalf("read the minted team token: %v", err)
		}
		if minted.ExpiresAt == nil || !minted.ExpiresAt.UTC().Equal(sooner) {
			t.Errorf("the minted token expires at %v, want the requested %v", minted.ExpiresAt, sooner)
		}
		if rec := f.do(t, key, http.MethodPost, teamToken, tokenBody(&expires)); rec.Code != http.StatusCreated {
			t.Fatalf("POST team token expiring with the key = %d, want 201", rec.Code)
		}
	})

	t.Run("the owners team token manages the tokens", func(t *testing.T) {
		_, ownersTeamToken, err := f.keys.CreateTeamToken(f.owner.ID, owners.ID, f.org.ID, nil)
		if err != nil {
			t.Fatalf("mint the owners team token: %v", err)
		}
		for _, path := range []string{teamToken, auditToken} {
			if rec := f.do(t, ownersTeamToken, http.MethodPost, path, nil); rec.Code != http.StatusCreated {
				t.Errorf("POST %s = %d, want 201.\nbody: %s", path, rec.Code, rec.Body.String())
			}
			if rec := f.do(t, ownersTeamToken, http.MethodDelete, path, nil); rec.Code != http.StatusNoContent {
				t.Errorf("DELETE %s = %d, want 204.\nbody: %s", path, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("the organization token manages team tokens and replaces itself", func(t *testing.T) {
		if rec := f.do(t, existing, http.MethodPost, teamToken, nil); rec.Code != http.StatusCreated {
			t.Errorf("POST team token = %d, want 201.\nbody: %s", rec.Code, rec.Body.String())
		}
		if rec := f.do(t, existing, http.MethodDelete, teamToken, nil); rec.Code != http.StatusNoContent {
			t.Errorf("DELETE team token = %d, want 204.\nbody: %s", rec.Code, rec.Body.String())
		}
		if rec := f.do(t, existing, http.MethodPost, orgToken, nil); rec.Code != http.StatusCreated {
			t.Errorf("POST organization token = %d, want 201.\nbody: %s", rec.Code, rec.Body.String())
		}
	})
}
