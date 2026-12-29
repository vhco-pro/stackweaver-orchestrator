// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// A run that asks for an option the executor does not carry out must not be created: with
// auto-apply it would apply every pending change of the workspace instead of the part asked for.
func TestRunCreate_RefusesOptionsTheExecutorIgnores(t *testing.T) {
	for name, attributes := range map[string]string{
		"invoke-action-addrs":     `{"auto-apply":true,"invoke-action-addrs":["action.x.y"]}`,
		"policy-paths":            `{"auto-apply":true,"policy-paths":["policy.hcl"]}`,
		"allow-config-generation": `{"auto-apply":true,"allow-config-generation":true}`,
		"terraform-version":       `{"auto-apply":true,"terraform-version":"1.13.12"}`,
		"minimal-refresh":         `{"auto-apply":true,"minimal-refresh":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := setupRunCreateScope(t)
			// A run that waits for confirmation, which creating another run cancels.
			waiting := &models.Run{ID: "run-" + uuid.NewString()[:16], WorkspaceID: f.workspace, Status: models.RunStatusPlanned, Operation: models.RunOperationPlanAndApply, CreatedAt: time.Now().Add(-time.Hour)}
			if err := f.db.Create(waiting).Error; err != nil {
				t.Fatal(err)
			}
			w := f.postRunBody(t, f.runDocument(attributes))
			if w.Code != http.StatusUnprocessableEntity {
				t.Errorf("status = %d, want 422 (body %s)", w.Code, w.Body.String())
			}
			if !strings.Contains(w.Body.String(), name) {
				t.Errorf("the answer does not name %s: %s", name, w.Body.String())
			}
			if n := f.runCount(t); n != 1 {
				t.Errorf("the workspace has %d runs, want only the one that was there", n)
			}
			if err := f.db.Take(waiting, "id = ?", waiting.ID).Error; err != nil || waiting.Status != models.RunStatusPlanned {
				t.Errorf("the waiting run is %s (%v), want it still planned", waiting.Status, err)
			}
		})
	}
}

func TestRunCreate_AcceptsWhatAPlainCLIApplySends(t *testing.T) {
	f := setupRunCreateScope(t)
	w := f.postRunBody(t, f.runDocument(`{"auto-apply":false,"refresh":true,"save-plan":false}`))
	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body %s)", w.Code, w.Body.String())
	}
}

// The refusal comes after the checks that decide whether the caller may create a run here at all, so
// it tells a caller who may not nothing new.
func TestRunCreate_UnsupportedOptionKeepsTheEarlierAnswers(t *testing.T) {
	const attributes = `{"invoke-action-addrs":["action.x.y"]}`
	t.Run("missing workspace", func(t *testing.T) {
		f := setupRunCreateScope(t)
		body := strings.Replace(f.runDocument(attributes), f.workspace, "ws-missing", 1)
		if w := f.postRunBody(t, body); w.Code != http.StatusNotFound {
			t.Errorf("status = %d, want 404 (body %s)", w.Code, w.Body.String())
		}
	})
	t.Run("caller without access", func(t *testing.T) {
		f := setupRunCreateScope(t)
		sfx := uuid.NewString()[:8]
		outsider := &models.User{ID: uuid.New(), ZitadelSubject: "runopt-" + sfx, Email: "runopt-" + sfx + "@test.local"}
		if err := f.db.Create(outsider).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Delete(&models.User{}, "id = ?", outsider.ID) })
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runs", strings.NewReader(f.runDocument(attributes)))
		req.Header.Set("X-Test-User", outsider.ID.String())
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Errorf("status = %d, want 404 (body %s)", w.Code, w.Body.String())
		}
	})
	// A lock holds a run back once it is created, so it does not answer before the option does.
	t.Run("locked workspace", func(t *testing.T) {
		f := setupRunCreateScope(t)
		if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspace).Update("locked", true).Error; err != nil {
			t.Fatal(err)
		}
		if w := f.postRunBody(t, f.runDocument(attributes)); w.Code != http.StatusUnprocessableEntity {
			t.Errorf("status = %d, want 422 (body %s)", w.Code, w.Body.String())
		}
	})
}
