// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
)

func (f workspaceListFixture) request(t *testing.T, method, path, body string, status int) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+f.token)
	req.Header.Set("Content-Type", "application/vnd.api+json")
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if rec.Code != status {
		t.Errorf("%s %s returned %d, want %d: %s", method, path, rec.Code, status, rec.Body)
	}
	return rec
}

func TestRunTriggerReads_HideDeletedWorkspace(t *testing.T) {
	f := newWorkspaceListFixture(t)
	project := &models.Project{OrganizationID: f.org.ID, Name: "triggers"}
	createWorkspaceSearchRow(t, f.db, project)
	for _, tc := range []struct {
		name          string
		direction     string
		deleteTrigger bool
	}{
		{name: "inbound", direction: "inbound"},
		{name: "outbound", direction: "outbound"},
		{name: "delete-trigger", direction: "inbound", deleteTrigger: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := &models.Workspace{ProjectID: project.ID, Name: "source-" + tc.name}
			target := &models.Workspace{ProjectID: project.ID, Name: "target-" + tc.name}
			createWorkspaceSearchRow(t, f.db, source)
			createWorkspaceSearchRow(t, f.db, target)
			sourcePath, targetPath := "/api/v2/workspaces/"+source.ID, "/api/v2/workspaces/"+target.ID
			body := fmt.Sprintf(`{"data":{"type":"run-triggers","relationships":{"sourceable":{"data":{"type":"workspaces","id":%q}}}}}`, source.ID)
			created := f.request(t, http.MethodPost, targetPath+"/run-triggers", body, http.StatusCreated)
			var trigger struct{ Data struct{ ID string } }
			if err := json.Unmarshal(created.Body.Bytes(), &trigger); err != nil || trigger.Data.ID == "" {
				t.Fatalf("creating trigger: %v, %s", err, created.Body)
			}
			triggerPath := "/api/v2/run-triggers/" + trigger.Data.ID
			t.Cleanup(func() {
				if err := f.db.Delete(&models.RunTrigger{}, "id = ?", trigger.Data.ID).Error; err != nil {
					t.Errorf("removing trigger: %v", err)
				}
			})
			listPath, deletedPath := targetPath, sourcePath
			if tc.direction == "outbound" {
				listPath, deletedPath = sourcePath, targetPath
			}
			listPath += "/run-triggers?filter[run-trigger][type]=" + tc.direction
			before := f.request(t, http.MethodGet, listPath, "", http.StatusOK)
			if !strings.Contains(before.Body.String(), trigger.Data.ID) {
				t.Fatalf("live trigger missing from list: %s", before.Body)
			}

			f.request(t, http.MethodDelete, deletedPath, "", http.StatusNoContent)
			f.request(t, http.MethodGet, triggerPath, "", http.StatusNotFound)
			after := f.request(t, http.MethodGet, listPath, "", http.StatusOK)
			if !strings.Contains(after.Body.String(), `"data":[]`) {
				t.Errorf("list after deleting a workspace = %s, want empty data", after.Body)
			}
			var retained int64
			if err := f.db.Model(&models.RunTrigger{}).Where("id = ?", trigger.Data.ID).Count(&retained).Error; err != nil || retained != 1 {
				t.Errorf("retained trigger count = %d, want 1 (error %v)", retained, err)
			}
			if tc.deleteTrigger {
				f.request(t, http.MethodDelete, triggerPath, "", http.StatusNoContent)
			}
			deletedID := strings.TrimPrefix(deletedPath, "/api/v2/workspaces/")
			f.request(t, http.MethodPost, "/api/v2/deleted-workspaces/"+deletedID+"/actions/restore", "", http.StatusOK)
			restored := f.request(t, http.MethodGet, listPath, "", http.StatusOK)
			if tc.deleteTrigger {
				f.request(t, http.MethodGet, triggerPath, "", http.StatusNotFound)
				if !strings.Contains(restored.Body.String(), `"data":[]`) {
					t.Errorf("list after restoring the source of a deleted trigger = %s, want empty data", restored.Body)
				}
			} else if !strings.Contains(restored.Body.String(), trigger.Data.ID) {
				t.Errorf("restored trigger missing from list: %s", restored.Body)
			}
		})
	}
}

func TestWorkspaceSearch_SavedTagKeyWithTrailingSpace(t *testing.T) {
	f := newWorkspaceListFixture(t)
	project := &models.Project{OrganizationID: f.org.ID, Name: "tags"}
	createWorkspaceSearchRow(t, f.db, project)
	ws := &models.Workspace{ProjectID: project.ID, Name: "tagged"}
	createWorkspaceSearchRow(t, f.db, ws)

	f.request(t, http.MethodPatch, "/api/v2/workspaces/"+ws.ID+"/tag-bindings",
		`{"data":[{"type":"tag-bindings","attributes":{"key":"env ","value":"prod"}}]}`, http.StatusOK)
	t.Cleanup(func() {
		if err := f.db.Where("workspace_id = ?", ws.ID).Delete(&models.TagBinding{}).Error; err != nil {
			t.Errorf("removing workspace tag: %v", err)
		}
	})
	values, total, _ := readEffectiveTagValues(t, workspaceSearchGet(t, f.router,
		"/api/v2/organizations/"+f.org.Name+"/workspace-tag-values", f.token))
	if total != 1 || len(values) != 1 || values[0].Attributes.Key != "env " ||
		values[0].Attributes.Value != "prod" || values[0].Attributes.Count != 1 {
		t.Fatalf("tag values = %+v, total %d, want one env-space=prod with count 1", values, total)
	}
	query := url.Values{
		"filter[tagged][0][key]": {values[0].Attributes.Key}, "filter[tagged][0][value]": {values[0].Attributes.Value},
	}
	workspaceSearchPages(t, func(q string) *httptest.ResponseRecorder { return f.get(t, q) }, query, 20, []string{ws.ID}, nil)
}

func TestWorkspaceReads_AgreeOnLatestChangeAt(t *testing.T) {
	f := newWorkspaceListFixture(t)
	project := &models.Project{OrganizationID: f.org.ID, Name: "changes"}
	createWorkspaceSearchRow(t, f.db, project)
	created := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	ws := &models.Workspace{ProjectID: project.ID, Name: "changed", CreatedAt: created, UpdatedAt: created}
	createWorkspaceSearchRow(t, f.db, ws)
	byID := "/api/v2/workspaces/" + ws.ID
	byName := "/api/v2/organizations/" + f.org.Name + "/workspaces/" + ws.Name
	checkTimestamp := func(rec *httptest.ResponseRecorder, action string, want time.Time) {
		t.Helper()
		var doc struct {
			Data struct {
				Attributes struct {
					LatestChangeAt time.Time `json:"latest-change-at"`
				}
			}
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if got := doc.Data.Attributes.LatestChangeAt; !got.Equal(want) {
			t.Errorf("%s latest-change-at = %s, want %s", action, got, want)
		}
	}

	check := func(want time.Time) {
		t.Helper()
		list := readWorkspaceSearch(t, f.get(t, "sort=latest-change-at"))
		if len(list.Data) != 1 || !list.Data[0].Attributes.LatestChangeAt.Equal(want) {
			t.Fatalf("list latest-change-at = %+v, want %s", list.Data, want)
		}
		for _, path := range []string{byID, byName, "/api/v2/terraform/workspaces/" + ws.ID, byID + "?include=outputs", byName + "?include=outputs"} {
			rec := f.request(t, http.MethodGet, path, "", http.StatusOK)
			checkTimestamp(rec, "GET "+path, want)
		}
	}
	edit := `{"data":{"type":"workspaces","attributes":{"description":"edited"}}}`
	edited := f.request(t, http.MethodPatch, byID, edit, http.StatusOK)
	if !strings.Contains(edited.Body.String(), `"description":"edited"`) {
		t.Fatalf("description missing after update: %s", edited.Body)
	}
	checkTimestamp(edited, "PATCH by ID before state", created)
	check(created)
	published := created.Add(time.Hour)
	createWorkspaceSearchRow(t, f.db, &models.StateVersion{WorkspaceID: ws.ID, Version: 1, CreatedAt: published})
	checkTimestamp(f.request(t, http.MethodPatch, byName, edit, http.StatusOK), "PATCH by name after state", published)
	checkTimestamp(f.request(t, http.MethodPost, byID+"/actions/lock", "", http.StatusOK), "lock after state", published)
	checkTimestamp(f.request(t, http.MethodPost, byID+"/actions/unlock", "", http.StatusOK), "unlock after state", published)
	check(published)
}

func TestVariableCreates_EmptyKeyReturnsUnprocessableEntity(t *testing.T) {
	f := newWorkspaceListFixture(t)
	project := &models.Project{OrganizationID: f.org.ID, Name: "variables"}
	createWorkspaceSearchRow(t, f.db, project)
	ws := &models.Workspace{ProjectID: project.ID, Name: "variables"}
	createWorkspaceSearchRow(t, f.db, ws)
	set := &models.VariableSet{OrganizationID: f.org.ID, Name: "variables"}
	createWorkspaceSearchRow(t, f.db, set)
	for _, tc := range []struct {
		path string
		rows any
		fk   string
		id   string
	}{
		{"/api/v2/workspaces/" + ws.ID + "/vars", &models.Variable{}, "workspace_id", ws.ID},
		{"/api/v2/varsets/" + set.ID + "/relationships/vars", &models.VariableSetVariable{}, "variable_set_id", set.ID},
	} {
		rec := f.request(t, http.MethodPost, tc.path, `{"data":{"type":"vars","attributes":{"category":"env","key":"","value":"x"}}}`, http.StatusUnprocessableEntity)
		if !strings.Contains(rec.Body.String(), `"errors"`) || !strings.Contains(rec.Body.String(), "must not be empty") {
			t.Errorf("creating a variable on %s returned %s, want a JSON:API empty-name error", tc.path, rec.Body)
		}
		var count int64
		if err := f.db.Model(tc.rows).Where(tc.fk+" = ?", tc.id).Count(&count).Error; err != nil || count != 0 {
			t.Errorf("rows after refused create on %s = %d, want 0 (error %v)", tc.path, count, err)
		}
	}
}

func TestTerraformLists_PageOffsetOverflowReturnsNoRows(t *testing.T) {
	f := newWorkspaceListFixture(t)
	project := &models.Project{OrganizationID: f.org.ID, Name: "pages"}
	createWorkspaceSearchRow(t, f.db, project)
	ws := &models.Workspace{ProjectID: project.ID, Name: "paged"}
	createWorkspaceSearchRow(t, f.db, ws)
	run := &models.Run{WorkspaceID: ws.ID, Status: models.RunStatusApplied, Operation: models.RunOperationPlanAndApply}
	createWorkspaceSearchRow(t, f.db, run)
	state := &models.StateVersion{WorkspaceID: ws.ID, Version: 1}
	createWorkspaceSearchRow(t, f.db, state)

	workspacePath := "/api/v2/workspaces/" + ws.ID
	page := 1<<(strconv.IntSize-2) + 1
	for _, tc := range []struct{ name, path, id string }{
		{"state versions", workspacePath + "/state-versions", state.ID},
		{"workspace runs", workspacePath + "/runs", run.ID},
		{"organization runs", "/api/v2/organizations/" + f.org.Name + "/runs", run.ID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := f.request(t, http.MethodGet, tc.path+"?page[size]=4", "", http.StatusOK)
			if !strings.Contains(first.Body.String(), tc.id) {
				t.Fatalf("first page missing %s: %s", tc.id, first.Body)
			}
			rec := f.request(t, http.MethodGet, tc.path+"?page[size]=4&page[number]="+strconv.Itoa(page), "", http.StatusOK)
			doc := readWorkspaceSearch(t, rec)
			if len(doc.Data) != 0 || doc.Meta.Pagination.Page != page || doc.Meta.Pagination.Total != 1 {
				t.Errorf("page %d returned %d rows, current-page %d and total-count %d, want 0 rows and total-count 1",
					page, len(doc.Data), doc.Meta.Pagination.Page, doc.Meta.Pagination.Total)
			}
		})
	}
}
