// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func init() {
	const collection = "/api/v2/organizations/:name/oidc-configurations"
	registerErrorCases(
		errorCase{
			route: "POST " + collection, name: "requires-owner-permission",
			summary: "The caller lacks permission to create an OIDC configuration.", status: http.StatusForbidden,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				var org models.Organization
				if err := w.db.First(&org, "name = ?", w.org()).Error; err != nil {
					t.Fatalf("looking up the seeded organization: %v", err)
				}
				keys := apikey.NewService(repository.NewAPIKeyRepository(w.db), repository.NewOrganizationRepository(w.db),
					repository.NewProjectRepository(w.db), repository.NewTeamRepository(w.db))
				_, token, err := keys.CreateAPIKey(w.resolve.userID, "oidc-write-key", []string{"org:" + org.ID.String() + ":write"}, nil)
				if err != nil {
					t.Fatalf("creating the scoped write key: %v", err)
				}
				req := w.jsonRequest(t, http.MethodPost, w.path(collection), infraGCPOIDCConfig())
				req.Header.Set("Authorization", "Bearer "+token)
				return req
			},
		},
		errorCase{
			route: "POST " + collection, name: "provider-already-registered",
			summary: "The organization already has a configuration for this provider.", status: http.StatusUnprocessableEntity,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				path := w.path(collection)
				w.mustSend(t, w.jsonRequest(t, http.MethodPost, path, infraGCPOIDCConfig()))
				return w.jsonRequest(t, http.MethodPost, path, infraGCPOIDCConfig())
			},
		},
		errorCase{
			route: "PATCH /api/v2/oidc-configurations/:id", name: "invalid-vault-ca-certificate",
			summary: "The Vault CA value must contain a usable PEM certificate or be empty.", status: http.StatusUnprocessableEntity,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				const resourceType = "vault-oidc-configurations"
				created := w.mustSend(t, w.jsonRequest(t, http.MethodPost, w.path(collection), document(resourceType, map[string]any{
					"address": "https://vault.example.test", "role": "stackweaver",
				})))
				return w.jsonRequest(t, http.MethodPatch, "/api/v2/oidc-configurations/"+dataID(t, created),
					document(resourceType, map[string]any{"encoded-cacert": "not a certificate"}))
			},
		},
	)

	for _, method := range []string{http.MethodPatch, http.MethodDelete} {
		registerErrorCases(errorCase{
			route: method + " /api/v2/oidc-configurations/:id", name: "requires-owner-permission",
			summary: "Only organization owners may change an OIDC configuration.", status: http.StatusForbidden,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				created := w.mustSend(t, w.jsonRequest(t, http.MethodPost, w.path(collection), infraGCPOIDCConfig()))
				path := "/api/v2/oidc-configurations/" + dataID(t, created)
				token := oidcVCSSettingsTeamToken(t, w)
				read := w.jsonRequest(t, http.MethodGet, path, nil)
				read.Header.Set("Authorization", "Bearer "+token)
				w.mustSend(t, read)

				var body any
				if method == http.MethodPatch {
					body = document("gcp-oidc-configurations", map[string]any{"project-number": "43"})
				}
				req := w.jsonRequest(t, method, path, body)
				req.Header.Set("Authorization", "Bearer "+token)
				return req
			},
		})
	}
}

func oidcVCSSettingsTeamToken(t *testing.T, w *writeRun) string {
	t.Helper()
	var org models.Organization
	if err := w.db.First(&org, "name = ?", w.org()).Error; err != nil {
		t.Fatalf("looking up the seeded organization: %v", err)
	}
	team := models.Team{OrganizationID: org.ID, Name: "oidc-vcs-settings"}
	if err := w.db.Create(&team).Error; err != nil {
		t.Fatalf("creating the VCS settings team: %v", err)
	}
	if err := w.db.Create(&models.TeamOrganizationAccess{TeamID: team.ID, ManageVCSSettings: true}).Error; err != nil {
		t.Fatalf("granting the team VCS settings access: %v", err)
	}
	keys := apikey.NewService(repository.NewAPIKeyRepository(w.db), repository.NewOrganizationRepository(w.db),
		repository.NewProjectRepository(w.db), repository.NewTeamRepository(w.db))
	_, token, err := keys.CreateTeamToken(w.resolve.userID, team.ID, org.ID, nil)
	if err != nil {
		t.Fatalf("minting the VCS settings team token: %v", err)
	}
	return token
}
