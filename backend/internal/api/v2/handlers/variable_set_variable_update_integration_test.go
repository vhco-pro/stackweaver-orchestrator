// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestVarsetVariableUpdate_BodyID(t *testing.T) {
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Fatal("TEST_DATABASE_URL is required")
	}
	f := setupVarsetAuthz(t)
	repo := repository.NewVariableSetVariableRepository(f.db)

	const edited = "edited description"
	for _, tc := range []struct {
		name        string
		bodyIDKey   string
		wantStatus  int
		wantURLDesc string
	}{
		{"omitted", "", http.StatusOK, edited},
		{"matching", "target", http.StatusOK, edited},
		{"conflicting", "sibling", http.StatusBadRequest, "original description"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := models.VariableSetVariable{
				VariableSetID: f.orgVarset, Key: tc.name + "_target", Value: "target value",
				Description: "original description",
			}
			sibling := models.VariableSetVariable{
				VariableSetID: f.orgVarset, Key: tc.name + "_sibling", Value: "sibling value",
				Description: "sibling description",
			}
			for _, row := range []*models.VariableSetVariable{&target, &sibling} {
				if err := repo.Create(row); err != nil {
					t.Fatalf("seeding variable %q: %v", row.Key, err)
				}
			}

			data := map[string]any{"type": "vars", "attributes": map[string]string{"description": edited}}
			bodyIDs := map[string]string{"target": target.ID, "sibling": sibling.ID}
			if bodyID, ok := bodyIDs[tc.bodyIDKey]; ok {
				data["id"] = bodyID
			}
			body, err := json.Marshal(map[string]any{"data": data})
			if err != nil {
				t.Fatalf("encoding PATCH body: %v", err)
			}
			path := "/varsets/" + f.orgVarset + "/relationships/vars/" + target.ID
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, path, strings.NewReader(string(body)))
			req.Header.Set("Content-Type", "application/vnd.api+json")
			req.Header.Set("X-Test-User", f.owner.ID.String())
			rec := httptest.NewRecorder()
			f.router.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Errorf("PATCH status = %d, want %d", rec.Code, tc.wantStatus)
			} else if rec.Code == http.StatusBadRequest {
				var doc jsonapi.ErrorDocument
				if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
					t.Errorf("decoding PATCH refusal: %v", err)
				} else if len(doc.Errors) != 1 || doc.Errors[0].Detail == nil ||
					*doc.Errors[0].Detail != "data.id must match the variable ID in the URL" {
					t.Errorf("PATCH refusal = %s, want the variable ID mismatch error", rec.Body.String())
				}
			}

			target.Description = tc.wantURLDesc
			for _, want := range []models.VariableSetVariable{target, sibling} {
				got, err := repo.GetByID(want.ID)
				if err != nil {
					t.Fatalf("reading stored variable %q: %v", want.Key, err)
				}
				if got.Description != want.Description || got.Value != want.Value {
					t.Errorf("stored variable %q has description %q and value %q, want %q and %q",
						want.Key, got.Description, got.Value, want.Description, want.Value)
				}
			}
		})
	}
}
