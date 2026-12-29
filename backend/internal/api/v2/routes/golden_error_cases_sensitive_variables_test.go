// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/v2/openapi/errorcases"
	"github.com/michielvha/stackweaver/core/models"
)

var sensitiveVariableRoutes = []string{
	"/api/v2/workspaces/:id/vars/:variable_id",
	"/api/v2/varsets/:id/relationships/vars/:variable_id",
	"/api/v2/organizations/:name/varsets/:id/relationships/vars/:variable_id",
}

func sensitiveVariableRefusal(path string) errorCase {
	return errorCase{
		route: "PATCH " + path, name: "sensitive-needs-value", status: http.StatusUnprocessableEntity,
		summary: "The edit makes a sensitive variable non-sensitive without supplying a new value.",
	}
}

func init() {
	for _, path := range sensitiveVariableRoutes {
		ec := sensitiveVariableRefusal(path)
		ec.prepare = func(t *testing.T, w *writeRun) *http.Request {
			target := w.path(path)
			if path == sensitiveVariableRoutes[0] {
				target = "/api/v2/workspaces/" + w.id("workspaces") + "/vars/" + workspaceVariableID(t, w, "instance_type")
			}
			w.mustSend(t, w.jsonRequest(t, http.MethodPatch, target, document("vars", map[string]any{"sensitive": true})))
			return w.jsonRequest(t, http.MethodPatch, target, document("vars", map[string]any{"sensitive": false}))
		}
		registerErrorCases(ec)
	}
}

// Record the existing refusal with the local router and database fixture.
func TestSensitiveVariableRefusalExamples(t *testing.T) {
	f := setupScopedTokens(t)
	wsVar := models.Variable{WorkspaceID: f.wsInP.ID, Key: "example", Value: "fixture", Sensitive: true}
	set := models.VariableSet{OrganizationID: f.org.ID, Name: "sensitive-case"}
	if err := f.h.db.Create(&set).Error; err != nil {
		t.Fatal(err)
	}
	setVar := models.VariableSetVariable{VariableSetID: set.ID, Key: "example", Value: "fixture", Sensitive: true}
	for _, row := range []any{&wsVar, &setVar} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	targets := []string{
		"/api/v2/workspaces/" + f.wsInP.ID + "/vars/" + wsVar.ID,
		"/api/v2/varsets/" + set.ID + "/relationships/vars/" + setVar.ID,
		"/api/v2/organizations/" + f.org.Name + "/varsets/" + set.ID + "/relationships/vars/" + setVar.ID,
	}
	listed := goldenListed(t)
	for i, path := range sensitiveVariableRoutes {
		t.Run(path, func(t *testing.T) {
			ec := sensitiveVariableRefusal(path)
			rec := f.do(t, f.h.token, http.MethodPatch, targets[i], document("vars", map[string]any{"sensitive": false}))
			_, data, err := checkCaseResponse(ec, rec.Code, rec.Body.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			name := errorcases.CaseFileName(http.MethodPatch, path, ec.name)
			if *updateGolden {
				if err := writeGoldenCaseFile(name, data); err != nil {
					t.Fatal(err)
				}
				return
			}
			committed, err := readGoldenCaseFile(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := compareCase(ec, name, committed, data, listed); err != nil {
				t.Error(err)
			}
		})
	}
}
