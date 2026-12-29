// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

func TestPlaybookRegistrationChecksRepositoryPaths(t *testing.T) {
	f := setupRequestContract(t)
	var playbook models.AnsiblePlaybook
	if err := f.db.Take(&playbook, "project_id = ?", f.projectID).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&playbook).Update("playbook_path", "playbooks/previous.yml").Error; err != nil {
		t.Fatal(err)
	}
	base := "/organizations/" + f.orgName + "/ansible/playbooks"
	source := fmt.Sprintf(`"vcs-connection-id":%q,"project-id":%q,"repository":"acme/infra","branch":"main"`, f.connectionID, f.projectID)
	for _, tc := range []struct {
		name, method, path, attrs string
		want                      int
	}{
		{"create", http.MethodPost, base, `"name":"registered-playbook","playbook-path":"../site.yml"`, http.StatusUnprocessableEntity},
		{"update", http.MethodPatch, "/ansible/playbooks/" + playbook.ID.String(), `"playbook-path":"../site.yml"`, http.StatusUnprocessableEntity},
		{"find or create", http.MethodPost, base + "/actions/find-or-create", source + `,"path":"../site.yml"`, http.StatusUnprocessableEntity},
		{"bulk import", http.MethodPost, base + "/actions/bulk-import", source + `,"playbooks":[{"path":"../site.yml"}]`, http.StatusOK},
		{"create with repository directory", http.MethodPost, base, `"name":"repository-directory","playbook-path":"."`, http.StatusUnprocessableEntity},
		{"update with repository directory", http.MethodPatch, "/ansible/playbooks/" + playbook.ID.String(), `"playbook-path":"a/.."`, http.StatusUnprocessableEntity},
		{"find or create with repository directory", http.MethodPost, base + "/actions/find-or-create", source + `,"path":"."`, http.StatusUnprocessableEntity},
		{"bulk import with repository directory", http.MethodPost, base + "/actions/bulk-import", source + `,"playbooks":[{"path":"a/.."}]`, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"data":{"type":"ansible-playbooks","attributes":{` + tc.attrs + `}}}`
			status, _, raw := f.call(t, tc.method, tc.path, body)
			if status != tc.want || !strings.Contains(string(raw), "playbook path must name a file inside the repository") {
				t.Errorf("registration = %d %s, want status %d and a path error", status, raw, tc.want)
			}
		})
	}

	for _, tc := range []struct {
		name, method, url, attrs, path string
		status                         int
	}{
		{"create preserves path spelling", http.MethodPost, base, `"name":"registered-playbook-` + f.orgName + `","playbook-path":"/playbooks/site.yml"`, "/playbooks/site.yml", http.StatusCreated},
		{"update preserves path spelling", http.MethodPatch, "/ansible/playbooks/" + playbook.ID.String(), `"playbook-path":"//playbooks/./site.yml"`, "//playbooks/./site.yml", http.StatusOK},
		{"update leaves an omitted path unchanged", http.MethodPatch, "/ansible/playbooks/" + playbook.ID.String(), `"name":"renamed-` + f.orgName + `"`, "//playbooks/./site.yml", http.StatusOK},
		{"update stores an explicit empty path", http.MethodPatch, "/ansible/playbooks/" + playbook.ID.String(), `"playbook-path":""`, "", http.StatusOK},
		{"find or create at repository root", http.MethodPost, base + "/actions/find-or-create", source + `,"path":"//dir/../playbooks/deploy.yml"`, "playbooks/deploy.yml", http.StatusCreated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"data":{"type":"ansible-playbooks","attributes":{` + tc.attrs + `}}}`
			doc := f.accepted(t, tc.method, tc.url, body, tc.status)
			resource := one(t, doc, "ansible-playbooks")
			if got := resource.Attributes["playbook-path"]; got != tc.path {
				t.Errorf("playbook-path = %q, want %q", got, tc.path)
			}
			var stored models.AnsiblePlaybook
			if err := f.db.Take(&stored, "id = ?", resource.ID).Error; err != nil {
				t.Fatal(err)
			}
			if stored.PlaybookPath != tc.path {
				t.Errorf("stored playbook path = %q, want %q", stored.PlaybookPath, tc.path)
			}
		})
	}

	t.Run("bulk import finds a stored path with alternate spelling", func(t *testing.T) {
		body := `{"data":{"type":"ansible-playbooks","attributes":{` + source + `,"playbooks":[{"path":"//playbooks/./setup.yml"}]}}}`
		doc := f.accepted(t, http.MethodPost, base+"/actions/bulk-import", body, http.StatusOK)
		rows := many(t, doc, "ansible-playbooks")
		if len(rows) != 1 || rows[0].Attributes["playbook-path"] != "playbooks/setup.yml" || doc.Meta["created"] != float64(1) {
			t.Fatalf("bulk import = %v, meta %v, want one playbook created at playbooks/setup.yml", rows, doc.Meta)
		}
		var stored models.AnsiblePlaybook
		if err := f.db.Take(&stored, "id = ?", rows[0].ID).Error; err != nil {
			t.Fatal(err)
		}
		if stored.PlaybookPath != "playbooks/setup.yml" {
			t.Errorf("stored playbook path = %q, want playbooks/setup.yml", stored.PlaybookPath)
		}

		if err := f.db.Model(&models.AnsiblePlaybook{}).Where("id = ?", rows[0].ID).
			Update("playbook_path", "//dir/../playbooks/setup.yml").Error; err != nil {
			t.Fatal(err)
		}
		doc = f.accepted(t, http.MethodPost, base+"/actions/bulk-import", body, http.StatusOK)
		imported := many(t, doc, "ansible-playbooks")
		if len(imported) != 1 || imported[0].ID != rows[0].ID || doc.Meta["skipped"] != float64(1) {
			t.Errorf("reimport = %v, meta %v, want the same playbook", imported, doc.Meta)
		}
	})
}
