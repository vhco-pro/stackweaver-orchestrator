// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/repository"
)

// TestPlaybookDetailSavedTemplateSurvivesAFailedRunsRead (review finding F-01): a create or update
// is saved before its response reads the run history, so a failed history read must not report the
// save as failed, or a client that retries a reported create would create the template twice. The
// response answers with the template and recent-runs null.
func TestPlaybookDetailSavedTemplateSurvivesAFailedRunsRead(t *testing.T) {
	f := setupPlaybookDetail(t)
	tpl := f.template(t, "saved")

	// A job repository whose connection is closed: the run-history read fails, the save does not.
	broken, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := broken.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	f.handler.jobRepo = repository.NewAnsibleJobRepository(broken)

	// Create and update answer through writeSavedTemplate once the change is saved.
	f.router.GET("/saved/:id", func(c *gin.Context) { f.handler.writeSavedTemplate(c, f.owner, http.StatusOK, tpl) })
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/saved/"+tpl.ID.String(), nil))
	if w.Code != http.StatusOK {
		t.Fatalf("a saved template's response answered %d after its run-history read failed: %s", w.Code, w.Body.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	data, _ := doc["data"].(map[string]any)
	if runs := recentRuns(t, data); runs != nil {
		t.Errorf("the response shows runs %v it could not read", runs)
	}
}
