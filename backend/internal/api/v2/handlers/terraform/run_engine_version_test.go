// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestRunResourceEngineVersion(t *testing.T) {
	f := setupStateVersionContract(t)
	orgs := repository.NewOrganizationRepository(f.db)
	h := &RunHandlerV2{
		runRepo: repository.NewRunRepository(f.db), workspaceRepo: repository.NewWorkspaceRepository(f.db),
		authService: auth.NewService(repository.NewUserRepository(f.db)), orgRepo: orgs,
		taskStageRepo: repository.NewTaskStageRepository(f.db),
		rbacService:   rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
	}
	f.router.GET("/runs/:id", h.Get)

	for _, tc := range []struct{ stored, want string }{{"", "null"}, {"1.9.2", `"1.9.2"`}} {
		if err := f.db.Model(&models.Run{}).Where("id = ?", f.runID).UpdateColumn("engine_version", tc.stored).Error; err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/runs/"+f.runID, nil)
		req.Header.Set("X-Test-User", f.owner.ID.String())
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		var doc struct {
			Data struct {
				Attributes map[string]json.RawMessage
			}
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("reading run: HTTP %d (%v)", rec.Code, err)
		}
		if got := string(doc.Data.Attributes["engine-version"]); got != tc.want {
			t.Errorf("engine-version = %q, want %s", got, tc.want)
		}
	}
}
