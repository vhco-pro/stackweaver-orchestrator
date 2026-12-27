// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Forks 0 means not set on job templates and launches: missing or null on create stores 0,
// missing on update keeps the stored value, and negative values are refused with a pointer
// to /data/attributes/forks (#1607).
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is strictly
// row-scoped. Run with:
//
//	go -C backend test -tags integration -count=1 ./internal/api/v2/handlers/ansible/ -run TestJobTemplateForks_

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

func assertForksError(t *testing.T, code int, body []byte, wantCode int) {
	t.Helper()
	if code != wantCode {
		t.Fatalf("status = %d, want %d (%s)", code, wantCode, body)
	}
	var doc struct {
		Errors []struct {
			Detail string `json:"detail"`
			Source struct {
				Pointer string `json:"pointer"`
			} `json:"source"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || len(doc.Errors) != 1 {
		t.Fatalf("want one JSON:API error, got %s", body)
	}
	if got, want := doc.Errors[0].Source.Pointer, "/data/attributes/forks"; got != want {
		t.Errorf("source.pointer = %q, want %q", got, want)
	}
	if !strings.Contains(strings.ToLower(doc.Errors[0].Detail), "forks") {
		t.Errorf("detail = %q, want it to mention forks", doc.Errors[0].Detail)
	}
}

func TestJobTemplateForks_CreateAndUpdate(t *testing.T) {
	f := setupNeighbourScope(t)
	orgTemplates, _, _ := f.templateWrites()

	create := func(t *testing.T, extra map[string]any) (int, []byte) {
		t.Helper()
		attrs := neighbourName()
		for k, v := range extra {
			attrs[k] = v
		}
		return f.call(t, http.MethodPost, orgTemplates,
			neighbourDocument(t, "ansible-job-templates", attrs, f.own("playbook", f.playbook), nil))
	}

	t.Run("missing forks on create reads back 0", func(t *testing.T) {
		code, body := create(t, nil)
		created := createdResource(t, code, body)
		if got := created.Attributes["forks"]; got != float64(0) {
			t.Errorf("created response forks = %v, want 0", got)
		}
		var row models.AnsibleJobTemplate
		if err := f.db.First(&row, "id = ?", created.ID).Error; err != nil {
			t.Fatal(err)
		}
		if row.Forks != 0 {
			t.Errorf("stored template forks = %d, want 0", row.Forks)
		}
		getCode, getBody := f.call(t, http.MethodGet, "/api/v2/ansible/job-templates/"+created.ID, "")
		if getCode != http.StatusOK {
			t.Fatalf("GET status = %d (%s)", getCode, getBody)
		}
		var doc struct {
			Data struct {
				Attributes map[string]any `json:"attributes"`
			} `json:"data"`
		}
		if err := json.Unmarshal(getBody, &doc); err != nil {
			t.Fatal(err)
		}
		if got := doc.Data.Attributes["forks"]; got != float64(0) {
			t.Errorf("GET response forks = %v, want 0", got)
		}
	})

	t.Run("null forks on create reads back 0", func(t *testing.T) {
		code, body := create(t, map[string]any{"forks": nil})
		created := createdResource(t, code, body)
		if got := created.Attributes["forks"]; got != float64(0) {
			t.Errorf("created response forks = %v, want 0", got)
		}
	})

	t.Run("explicit 5 on create reads back 5", func(t *testing.T) {
		code, body := create(t, map[string]any{"forks": 5})
		created := createdResource(t, code, body)
		if got := created.Attributes["forks"]; got != float64(5) {
			t.Errorf("created response forks = %v, want 5", got)
		}
	})

	t.Run("negative forks on create is refused with pointer", func(t *testing.T) {
		before := f.stored(t)
		code, body := create(t, map[string]any{"forks": -1})
		assertForksError(t, code, body, http.StatusUnprocessableEntity)
		if after := f.stored(t); after != before {
			t.Errorf("refused create stored rows: %+v, want %+v", after, before)
		}
	})

	t.Run("missing forks on update keeps stored value, 0 clears it, negative is refused", func(t *testing.T) {
		code, body := create(t, map[string]any{"forks": 5})
		created := createdResource(t, code, body)
		path := "/api/v2/ansible/job-templates/" + created.ID

		// Missing forks keeps 5.
		patchCode, patchBody := f.call(t, http.MethodPatch, path,
			neighbourDocument(t, "ansible-job-templates", map[string]any{"description": "kept"}, nil, nil))
		if patchCode != http.StatusOK {
			t.Fatalf("PATCH status = %d (%s)", patchCode, patchBody)
		}
		var row models.AnsibleJobTemplate
		if err := f.db.First(&row, "id = ?", created.ID).Error; err != nil {
			t.Fatal(err)
		}
		if row.Forks != 5 {
			t.Errorf("forks after update without forks = %d, want 5", row.Forks)
		}

		// Explicit null forks on PATCH keeps 5.
		nullCode, nullBody := f.call(t, http.MethodPatch, path,
			neighbourDocument(t, "ansible-job-templates", map[string]any{"forks": nil}, nil, nil))
		if nullCode != http.StatusOK {
			t.Fatalf("PATCH forks=null status = %d (%s)", nullCode, nullBody)
		}
		if err := f.db.First(&row, "id = ?", created.ID).Error; err != nil {
			t.Fatal(err)
		}
		if row.Forks != 5 {
			t.Errorf("forks after update with null forks = %d, want 5", row.Forks)
		}

		// Negative forks is refused with pointer and keeps 5.
		negCode, negBody := f.call(t, http.MethodPatch, path,
			neighbourDocument(t, "ansible-job-templates", map[string]any{"forks": -4}, nil, nil))
		assertForksError(t, negCode, negBody, http.StatusUnprocessableEntity)
		if err := f.db.First(&row, "id = ?", created.ID).Error; err != nil {
			t.Fatal(err)
		}
		if row.Forks != 5 {
			t.Errorf("forks after refused negative update = %d, want 5", row.Forks)
		}

		// Setting 0 updates stored forks to 0.
		zeroCode, zeroBody := f.call(t, http.MethodPatch, path,
			neighbourDocument(t, "ansible-job-templates", map[string]any{"forks": 0}, nil, nil))
		if zeroCode != http.StatusOK {
			t.Fatalf("PATCH forks=0 status = %d (%s)", zeroCode, zeroBody)
		}
		if err := f.db.First(&row, "id = ?", created.ID).Error; err != nil {
			t.Fatal(err)
		}
		if row.Forks != 0 {
			t.Errorf("forks after update to 0 = %d, want 0", row.Forks)
		}
	})
}

func TestJobTemplateForks_LaunchesAndRunCommand(t *testing.T) {
	f := setupNeighbourScope(t)
	orgTemplates, _, _ := f.templateWrites()

	t.Run("launch of template with forks 0 creates job with forks 0 and relaunch keeps 0", func(t *testing.T) {
		code, body := f.call(t, http.MethodPost, orgTemplates,
			neighbourDocument(t, "ansible-job-templates", neighbourName(), f.own("playbook", f.playbook), nil))
		tmpl := createdResource(t, code, body)

		launchCode, launchBody := f.call(t, http.MethodPost, "/api/v2/ansible/job-templates/"+tmpl.ID+"/launch", "")
		job := createdResource(t, launchCode, launchBody)
		if got := job.Attributes["forks"]; got != float64(0) {
			t.Errorf("launched job forks = %v, want 0", got)
		}

		relaunchCode, relaunchBody := f.call(t, http.MethodPost, "/api/v2/ansible/jobs/"+job.ID+"/actions/relaunch", "")
		relaunched := createdResource(t, relaunchCode, relaunchBody)
		if got := relaunched.Attributes["forks"]; got != float64(0) {
			t.Errorf("relaunched job forks = %v, want 0", got)
		}
	})

	t.Run("direct launch without or with null forks stores 0 and refuses negative", func(t *testing.T) {
		code, body := f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/jobs",
			neighbourDocument(t, "ansible-jobs", neighbourName(), f.own("playbook", f.playbook), nil))
		job := createdResource(t, code, body)
		if got := job.Attributes["forks"]; got != float64(0) {
			t.Errorf("direct job forks = %v, want 0", got)
		}

		nullAttrs := neighbourName()
		nullAttrs["forks"] = nil
		nullCode, nullBody := f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/jobs",
			neighbourDocument(t, "ansible-jobs", nullAttrs, f.own("playbook", f.playbook), nil))
		nullJob := createdResource(t, nullCode, nullBody)
		if got := nullJob.Attributes["forks"]; got != float64(0) {
			t.Errorf("direct job with null forks = %v, want 0", got)
		}

		attrs := neighbourName()
		attrs["forks"] = -1
		negCode, negBody := f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/jobs",
			neighbourDocument(t, "ansible-jobs", attrs, f.own("playbook", f.playbook), nil))
		assertForksError(t, negCode, negBody, http.StatusBadRequest)
	})

	t.Run("Run Command without or with null forks stores 0 and refuses negative", func(t *testing.T) {
		code, body := f.call(t, http.MethodPost, "/api/v2/ansible/inventories/"+f.inventoryID+"/actions/run-command",
			`{"data":{"type":"adhoc-commands","attributes":{"module":"ping","project-id":"`+f.project+`"}}}`)
		job := createdResource(t, code, body)
		if got := job.Attributes["forks"]; got != float64(0) {
			t.Errorf("ad hoc job forks = %v, want 0", got)
		}

		nullCode, nullBody := f.call(t, http.MethodPost, "/api/v2/ansible/inventories/"+f.inventoryID+"/actions/run-command",
			`{"data":{"type":"adhoc-commands","attributes":{"module":"ping","project-id":"`+f.project+`","forks":null}}}`)
		nullJob := createdResource(t, nullCode, nullBody)
		if got := nullJob.Attributes["forks"]; got != float64(0) {
			t.Errorf("ad hoc job with null forks = %v, want 0", got)
		}

		negCode, negBody := f.call(t, http.MethodPost, "/api/v2/ansible/inventories/"+f.inventoryID+"/actions/run-command",
			`{"data":{"type":"adhoc-commands","attributes":{"module":"ping","project-id":"`+f.project+`","forks":-1}}}`)
		assertForksError(t, negCode, negBody, http.StatusBadRequest)
	})
}
