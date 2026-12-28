// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
)

func TestPlaybookDiscoveryProjectScope(t *testing.T) {
	f := setupRequestContract(t)
	if err := f.db.Exec("UPDATE vcs_connections SET organization_scoped = false WHERE id = ?", f.connectionID).Error; err != nil {
		t.Fatal(err)
	}
	base := "/organizations/" + f.orgName + "/ansible"
	for _, tc := range []struct {
		name, method, path, body string
		success                  int
	}{
		{"discovery", http.MethodGet, base + "/vcs-playbook-files?repository=acme/infra&branch=main&project_id=" + f.projectID + "&vcs_connection_id=%s", "", http.StatusOK},
		{"bulk import", http.MethodPost, base + "/playbooks/actions/bulk-import", `,"playbooks":[{"path":"site.yml"}]`, http.StatusOK},
		{"find or create", http.MethodPost, base + "/playbooks/actions/find-or-create", `,"path":"deploy.yml"`, http.StatusCreated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := func(connection string) (int, []byte) {
				t.Helper()
				if tc.method == http.MethodGet {
					status, _, raw := f.call(t, tc.method, fmt.Sprintf(tc.path, connection), "")
					return status, raw
				}
				body := fmt.Sprintf(`{"data":{"type":"ansible-playbooks","attributes":{"project-id":%q,"vcs-connection-id":%q,"repository":"acme/infra","branch":"main"%s}}}`, f.projectID, connection, tc.body)
				status, _, raw := f.call(t, tc.method, tc.path, body)
				return status, raw
			}
			link := "INSERT INTO vcs_connection_allowed_projects (vcs_connection_id, project_id) VALUES (?, ?)"
			if err := f.db.Exec("DELETE FROM vcs_connection_allowed_projects WHERE vcs_connection_id = ? AND project_id = ?", f.connectionID, f.projectID).Error; err != nil {
				t.Fatal(err)
			}
			count := func() int64 {
				t.Helper()
				var n int64
				if err := f.db.Model(&models.AnsiblePlaybook{}).Where("project_id = ?", f.projectID).Count(&n).Error; err != nil {
					t.Fatal(err)
				}
				return n
			}
			before, providerCalls := count(), *f.providers
			missingStatus, missing := check(uuid.NewString())
			status, body := check(f.connectionID)
			if missingStatus != http.StatusNotFound || status != missingStatus || !bytes.Equal(body, missing) {
				t.Errorf("unavailable connection got %d %s, want %d %s", status, body, missingStatus, missing)
			}
			if got := count(); got != before {
				t.Errorf("unavailable connection wrote %d playbook(s)", got-before)
			}
			if *f.providers != providerCalls {
				t.Errorf("unavailable connection reached the provider")
			}
			if err := f.db.Exec(link, f.connectionID, f.projectID).Error; err != nil {
				t.Fatal(err)
			}
			status, body = check(f.connectionID)
			if status != tc.success {
				t.Fatalf("available connection got %d %s, want %d", status, body, tc.success)
			}
			if tc.method == http.MethodGet {
				if *f.providers != providerCalls+1 || !strings.Contains(string(body), "site.yml") {
					t.Errorf("available discovery did not return the provider's listing: %s", body)
				}
			} else if got := count(); got != before+1 {
				t.Errorf("available connection wrote %d playbook(s), want 1", got-before)
			}
		})
	}
}

func TestPlaybookDiscoveryConcealsScopeAndRegistration(t *testing.T) {
	f := setupRequestContract(t)
	var conn models.VCSConnection
	if err := f.db.First(&conn, "id = ?", f.connectionID).Error; err != nil {
		t.Fatal(err)
	}
	projectID := uuid.MustParse(f.projectID)
	other := &models.Project{OrganizationID: conn.OrganizationID, Name: "other"}
	member := &models.User{ZitadelSubject: "discovery-" + f.projectID, Email: f.projectID + "@test.local"}
	readsProject := &models.Team{OrganizationID: conn.OrganizationID, Name: "reads-project"}
	readsNone := &models.Team{OrganizationID: conn.OrganizationID, Name: "reads-none"}
	for _, row := range []any{other, member, readsProject, readsNone} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		f.db.Delete(&models.OrganizationMember{}, "user_id = ? AND organization_id = ?", member.ID, conn.OrganizationID)
		f.db.Delete(&models.TeamMember{}, "user_id = ? AND team_id = ?", member.ID, readsProject.ID)
		f.db.Delete(member, "id = ?", member.ID)
	})
	read := "read"
	allowed := &models.AnsiblePlaybook{ProjectID: projectID, Name: "listed", VCSConnectionID: &conn.ID, VCSRepository: "acme/infra", VCSBranch: "main", PlaybookPath: "site.yml"}
	hidden := &models.AnsiblePlaybook{ProjectID: other.ID, Name: "hidden", VCSConnectionID: &conn.ID, VCSRepository: "acme/infra", VCSBranch: "main", PlaybookPath: "deploy.yml"}
	for _, row := range []any{
		&models.OrganizationMember{OrganizationID: conn.OrganizationID, UserID: member.ID},
		&models.TeamMember{TeamID: readsProject.ID, UserID: member.ID},
		&models.TeamProjectAccess{TeamID: readsProject.ID, ProjectID: projectID, Access: &read},
		&models.TeamOrganizationAccess{TeamID: readsProject.ID, ReadAnsibleSchedules: true},
		&models.TeamOrganizationAccess{TeamID: readsNone.ID, ReadAnsibleSchedules: true},
		allowed, hidden,
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := f.db.Model(&conn).Update("organization_scoped", false).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Exec("INSERT INTO vcs_connection_allowed_projects (vcs_connection_id, project_id) VALUES (?, ?)", conn.ID, projectID).Error; err != nil {
		t.Fatal(err)
	}

	teamToken := func(teamID uuid.UUID) *models.APIKey {
		return &models.APIKey{Kind: models.APIKeyKindOrg, OrganizationID: &conn.OrganizationID, TeamID: &teamID, IsTeamToken: true}
	}
	projectKey := func(id uuid.UUID) *models.APIKey {
		return &models.APIKey{
			Kind: models.APIKeyKindOrg, OrganizationID: &conn.OrganizationID,
			Scopes: models.StringArray{"project:" + id.String() + ":read"},
		}
	}
	for _, tc := range []struct {
		name   string
		user   uuid.UUID
		key    *models.APIKey
		status int
	}{
		{"user", member.ID, nil, http.StatusOK},
		{"team token", f.owner, teamToken(readsProject.ID), http.StatusOK},
		{"project key", f.owner, projectKey(projectID), http.StatusForbidden},
		{"ungranted team token", f.owner, teamToken(readsNone.ID), http.StatusNotFound},
		{"other project key", f.owner, projectKey(other.ID), http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			if tc.key != nil {
				subject, ok, err := rbac.SubjectForAPIKey(tc.key, nil)
				if err != nil || !ok {
					t.Fatalf("resolving the caller's scope: %v", err)
				}
				ctx = rbac.WithSubject(ctx, subject)
			}
			call := func(id uuid.UUID) *httptest.ResponseRecorder {
				path := "/organizations/" + f.orgName + "/ansible/vcs-playbook-files?repository=acme/infra&branch=main&vcs_connection_id=" + id.String()
				req := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
				req.Header.Set("X-Test-User", tc.user.String())
				rec := httptest.NewRecorder()
				f.router.ServeHTTP(rec, req)
				return rec
			}
			before := *f.providers
			got := call(conn.ID)
			if tc.status == http.StatusForbidden {
				if got.Code != tc.status || *f.providers != before {
					t.Errorf("caller without organization Ansible read got %d %s, provider calls %d", got.Code, got.Body, *f.providers-before)
				}
				return
			}
			if tc.status == http.StatusNotFound {
				missing := call(uuid.New())
				if got.Code != http.StatusNotFound || got.Code != missing.Code || got.Body.String() != missing.Body.String() {
					t.Errorf("hidden connection got %d %s, want %d %s", got.Code, got.Body, missing.Code, missing.Body)
				}
				if *f.providers != before {
					t.Error("hidden connection reached the provider")
				}
				return
			}
			if got.Code != http.StatusOK || *f.providers != before+1 {
				t.Fatalf("visible connection got %d %s, provider calls %d", got.Code, got.Body, *f.providers-before)
			}
			var doc contractDoc
			if err := json.Unmarshal(got.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			rows := many(t, doc, "ansible-playbook-files")
			for _, row := range rows {
				switch row.ID {
				case "site.yml":
					if !bytes.Contains(row.Relationships["playbook"], []byte(allowed.ID.String())) {
						t.Errorf("readable playbook was concealed: %s", row.Relationships["playbook"])
					}
				case "deploy.yml":
					if row.Attributes["registered"] != false || row.Relationships["playbook"] != nil {
						t.Errorf("hidden playbook was named: %s", row.Relationships["playbook"])
					}
				}
			}
			if len(rows) != 2 {
				t.Errorf("file listing had %d entries, want 2", len(rows))
			}
		})
	}
}

func TestPlaybookDiscoveryRequiresOrganizationAnsibleRead(t *testing.T) {
	f := setupRequestContract(t)
	var conn models.VCSConnection
	if err := f.db.Take(&conn, "id = ?", f.connectionID).Error; err != nil {
		t.Fatal(err)
	}
	member := models.User{ZitadelSubject: "discovery-no-ansible-" + f.projectID, Email: "no-ansible-" + f.projectID + "@test.local"}
	if err := f.db.Create(&member).Error; err != nil {
		t.Fatal(err)
	}
	membership := models.OrganizationMember{OrganizationID: conn.OrganizationID, UserID: member.ID}
	t.Cleanup(func() {
		if err := f.db.Delete(&membership, "organization_id = ? AND user_id = ?", conn.OrganizationID, member.ID).Error; err != nil {
			t.Error(err)
		}
		if err := f.db.Delete(&member).Error; err != nil {
			t.Error(err)
		}
	})
	if err := f.db.Create(&membership).Error; err != nil {
		t.Fatal(err)
	}
	path := "/organizations/" + f.orgName + "/ansible/vcs-playbook-files?repository=acme/infra&branch=main&vcs_connection_id=" + f.connectionID
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
	req.Header.Set("X-Test-User", member.ID.String())
	before := *f.providers
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || *f.providers != before {
		t.Fatalf("discovering without Ansible read permission: %d %s, provider calls %d", rec.Code, rec.Body, *f.providers-before)
	}
}
