// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Everything it writes goes to the
// golden harness's throwaway database.

//go:build integration
// +build integration

package routes_test

import (
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// otherOrganizationFamilies are the tables of the route families the golden harness has no entry for.
var otherOrganizationFamilies = map[string]string{
	"vcs-connections":          "vcs_connections",
	"configuration-versions":   "configuration_versions",
	"state-versions":           "state_versions",
	"organization-memberships": "organization_members",
	"notification-templates":   "ansible_notification_templates",
	"plans":                    "runs",
	"applies":                  "runs",
	"state-version-outputs":    "state_version_outputs",
	"workflow-nodes":           "ansible_workflow_nodes",
	"workflow-edges":           "ansible_workflow_edges",
	"workflow-node-jobs":       "ansible_workflow_node_jobs",
}

// seedAnswerObjects adds one of each kind of object the demo data has none of to the organization, the
// workspace and the project the harness resolves.
func seedAnswerObjects(t *testing.T, h *goldenHarness) {
	t.Helper()
	var ws models.Workspace
	if err := h.db.Preload("Project").First(&ws, "id = ?", h.families["workspaces"]).Error; err != nil {
		t.Fatalf("read the workspace: %v", err)
	}
	orgID := ws.Project.OrganizationID
	workflowID, err := uuid.Parse(h.families["workflows"])
	if err != nil {
		t.Fatalf("read the workflow: %v", err)
	}
	workflowJobID, err := uuid.Parse(h.families["workflow-jobs"])
	if err != nil {
		t.Fatalf("read the workflow run: %v", err)
	}
	version := &models.StateVersion{WorkspaceID: ws.ID, Version: 1}
	if err := h.db.Create(version).Error; err != nil {
		t.Fatalf("seed the state version: %v", err)
	}
	first := &models.AnsibleWorkflowNode{ID: uuid.New(), WorkflowID: workflowID, NodeType: models.WorkflowNodeTypeApproval}
	second := &models.AnsibleWorkflowNode{ID: uuid.New(), WorkflowID: workflowID, NodeType: models.WorkflowNodeTypeApproval}
	for _, row := range []any{
		first, second,
		&models.AnsibleWorkflowEdge{ID: uuid.New(), WorkflowID: workflowID, SourceNodeID: first.ID, TargetNodeID: second.ID},
		&models.AnsibleWorkflowNodeJob{ID: uuid.New(), WorkflowJobID: workflowJobID, NodeID: &first.ID},
		&models.StateVersionOutput{StateVersionID: version.ID, Name: "answers"},
		&models.AWSOIDCConfiguration{OrganizationID: orgID, RoleARN: "arn:aws:iam::123456789012:role/answers"},
		&models.AzureOIDCConfiguration{OrganizationID: orgID, ClientID: "c", SubscriptionID: "s", TenantID: "t"},
		&models.GCPOIDCConfiguration{OrganizationID: orgID, ServiceAccountEmail: "a@example.test", ProjectNumber: "1", WorkloadProviderName: "p"},
		&models.VaultOIDCConfiguration{OrganizationID: orgID, Address: "https://vault.example.test", RoleName: "r"},
		&models.VCSConnection{ID: uuid.New(), OrganizationID: orgID, Provider: models.VCSProviderGitHub},
		&models.ConfigurationVersion{WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusUploaded},
		&models.AnsibleNotificationTemplate{ID: uuid.New(), OrganizationID: orgID, Name: "answers", Type: models.NotificationTypeWebhook},
	} {
		if err := h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
}

// answerBodies are valid documents for the routes that check the document before the object; {id} stands for
// the last segment of the path.
var answerBodies = map[string]string{
	"PATCH /api/v2/agent-pools/:id":                            `{"data":{"type":"agent-pools","attributes":{"name":"answers"}}}`,
	"PATCH /api/v2/organization-memberships/:id":               `{"data":{"id":"{id}","type":"organization-memberships"}}`,
	"POST /api/v2/ansible/inventories/:id/actions/run-command": `{"data":{"type":"ansible-jobs","attributes":{"module":"ping"}}}`,
	"POST /api/v2/projects/:id/relationships/team-access":      `{"data":{"type":"team-projects","attributes":{"access":"read"},"relationships":{"team":{"data":{"type":"teams","id":"` + missingID + `"}}}}}`,
	"POST /api/v2/workspaces/:id/relationships/team-access":    `{"data":{"type":"team-workspaces","attributes":{"access":"read"},"relationships":{"team":{"data":{"type":"teams","id":"` + missingID + `"}}}}}`,
}

// answerStatuses are the routes that do not answer a browser session with a 404: one that takes a credential
// of its own refuses the request for that before it looks for the object, and the delete of a run trigger
// answers one that is gone as done.
var answerStatuses = map[string]int{
	"DELETE /api/v2/run-triggers/:id":                           http.StatusNoContent,
	"POST /api/v2/ansible/job-templates/:id/callback":           http.StatusBadRequest,
	"PUT /api/v2/configuration-versions/:id/upload":             http.StatusUnauthorized,
	"GET /api/v2/runs/:id/logs/apply/:token":                    http.StatusUnauthorized,
	"GET /api/v2/runs/:id/logs/plan/:token":                     http.StatusUnauthorized,
	"PATCH /api/v2/task-results/:id/callback":                   http.StatusUnauthorized,
	"POST /api/v2/workspaces/:id/actions/settle-state-recovery": http.StatusForbidden,
}

// answerNoObject are the reads for which the harness has no object that the route finds. Their two answers
// are compared, but both are those of a missing object.
var answerNoObject = map[string]bool{
	"/api/v2/authentication-tokens/:id":                           true,
	"/api/v2/projects/:id/relationships/team-access/:access_id":   true,
	"/api/v2/task-result-outcomes/:id":                            true,
	"/api/v2/workspaces/:id/relationships/team-access/:access_id": true,
	"/api/v2/workspaces/:id/tasks/:tid":                           true,
}

// missingLike is an ID of the same form as id that names nothing.
func missingLike(id string) string {
	if prefix, rest, ok := strings.Cut(id, "-"); ok && len(rest) == 16 {
		return prefix + "-0000000000000000"
	}
	return missingID
}

// A signed-in user who belongs to another organization gets, on every route that takes an ID, the
// answer of an ID that names nothing: the same status and the same body, a 404 unless answerStatuses or the
// launcher control plane says otherwise. On a route with several IDs that also holds for the last one alone.
// An owner of the organization gets another answer from every read but those of answerNoObject, so the 404 is
// not that of a route that finds nothing. Names, IDs in a body and API tokens are not part of this.
func TestObjectOfAnotherOrganizationIsAnsweredAsMissing(t *testing.T) {
	h := setupGoldenHarness(t)
	seedAnswerObjects(t, h)
	for family, table := range otherOrganizationFamilies {
		if id, ok := firstID(h.db, table); ok {
			h.families[family] = id
		} else {
			t.Fatalf("no seeded %s", table)
		}
	}

	sfx := uuid.NewString()[:8]
	user := &models.User{ID: uuid.New(), ZitadelSubject: "answers-" + sfx, Email: "answers-" + sfx + "@test.local"}
	org := &models.Organization{ID: uuid.New(), Name: "zz-answers-" + sfx}
	owners := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: models.TeamNameOwners}
	for _, row := range []any{
		user, org, owners,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: user.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: user.ID},
	} {
		if err := h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	session := func(user *models.User) string {
		raw, _, err := auth.NewSessions(repository.NewBrowserSessionRepository(h.db), auth.DefaultSessionLimits, time.Now).
			Start(&models.BrowserSession{UserID: user.ID, ZitadelSubject: user.ZitadelSubject, ZitadelSID: "sid-" + user.ID.String(), Email: user.Email})
		if err != nil {
			t.Fatalf("start a browser session: %v", err)
		}
		return raw
	}
	var owner models.User
	if err := h.db.Raw(`SELECT u.* FROM users u JOIN api_keys k ON k.user_id = u.id WHERE k.name = 'golden-harness' LIMIT 1`).Scan(&owner).Error; err != nil || owner.ID == uuid.Nil {
		t.Fatalf("find the harness user: %v", err)
	}
	outsider, inside := session(user), session(&owner)
	send := func(raw string, rt gin.RouteInfo, path string) (int, string) {
		body := answerBodies[rt.Method+" "+rt.Path]
		if body == "" {
			body = `{}`
		}
		body = strings.ReplaceAll(body, "{id}", path[strings.LastIndex(path, "/")+1:])
		req := httptest.NewRequestWithContext(t.Context(), rt.Method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: raw})
		browserHeaders(req)
		rec := httptest.NewRecorder()
		h.router.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	routes := h.router.Routes()
	sort.Slice(routes, func(i, j int) bool { return routes[i].Path+routes[i].Method < routes[j].Path+routes[j].Method })
	var compared int
	compare := func(rt gin.RouteInfo) {
		pattern, real := strings.Split(rt.Path, "/"), strings.Split(h.buildPath(rt.Path), "/")
		var ids []int // the segments that hold the ID of a seeded object
		for i, seg := range pattern {
			if !strings.HasPrefix(seg, ":") || real[i] == missingID {
				continue
			}
			if _, err := uuid.Parse(real[i]); err == nil || missingLike(real[i]) != missingID {
				ids = append(ids, i)
			}
		}
		if len(ids) == 0 {
			return
		}
		compared++
		gotStatus, gotBody := send(outsider, rt, strings.Join(real, "/"))
		want, special := answerStatuses[rt.Method+" "+rt.Path]
		if !special {
			want = http.StatusNotFound
		}
		// The launcher control plane takes a launcher's credential, and refuses a browser session as that.
		if gotStatus != want && !strings.HasPrefix(rt.Path, "/api/v2/runner/") {
			t.Errorf("%s %s = %d %.200s, want %d", rt.Method, rt.Path, gotStatus, gotBody, want)
		}
		// All of the IDs replaced, and the last alone under the parents that exist.
		for _, replace := range [][]int{ids, ids[len(ids)-1:]} {
			missing, replaced := append([]string(nil), real...), []string{}
			for _, i := range replace {
				missing[i] = missingLike(real[i])
				replaced = append(replaced, real[i], missing[i])
			}
			wantStatus, wantBody := send(outsider, rt, strings.Join(missing, "/"))
			if body := strings.NewReplacer(replaced...).Replace(gotBody); gotStatus != wantStatus || body != wantBody {
				t.Errorf("%s %s:\n  another organization's: %d %.200s\n  missing:                %d %.200s", rt.Method, rt.Path, gotStatus, body, wantStatus, wantBody)
			}
		}
		if rt.Method == http.MethodGet && !special && !answerNoObject[rt.Path] && !strings.HasPrefix(rt.Path, "/api/v2/runner/") {
			if status, body := send(inside, rt, strings.Join(real, "/")); status == gotStatus && body == gotBody {
				t.Errorf("%s %s answers an owner of the organization like an outsider: %d %.200s", rt.Method, rt.Path, status, body)
			}
		}
	}
	for _, rt := range routes {
		if strings.HasPrefix(rt.Path, "/api/") {
			compare(rt)
		}
	}
	// One route family serves the four kinds of OIDC configuration.
	for _, table := range []string{"awso_id_c_configurations", "azure_o_id_c_configurations", "gcpo_id_c_configurations", "vault_o_id_c_configurations"} {
		id, ok := firstID(h.db, table)
		if !ok {
			t.Fatalf("no seeded %s", table)
		}
		h.families["oidc-configurations"] = id
		for _, rt := range routes {
			if rt.Path == "/api/v2/oidc-configurations/:id" {
				compare(rt)
			}
		}
	}
	// An ad hoc job is relaunched by the rule of Run Command, and Run Command may name a project.
	var inventory models.AnsibleInventory
	if err := h.db.First(&inventory, "id = ?", h.families["inventories"]).Error; err != nil {
		t.Fatalf("read the inventory: %v", err)
	}
	var project models.Project
	if err := h.db.First(&project, "organization_id = ?", inventory.OrganizationID).Error; err != nil {
		t.Fatalf("read a project: %v", err)
	}
	adHoc := &models.AnsibleJob{ID: uuid.New(), ProjectID: project.ID, InventoryID: inventory.ID, Name: "answers", JobType: models.AnsibleJobTypeAdHoc, Module: "ping", Status: models.AnsibleJobStatusSuccessful}
	if err := h.db.Create(adHoc).Error; err != nil {
		t.Fatalf("seed an ad hoc job: %v", err)
	}
	h.families["jobs"] = adHoc.ID.String()
	answerBodies["POST /api/v2/ansible/inventories/:id/actions/run-command"] = `{"data":{"type":"ansible-jobs","attributes":{"module":"ping","project-id":"` + missingID + `"}}}`
	for _, rt := range routes {
		if rt.Path == "/api/v2/ansible/jobs/:id/actions/relaunch" || rt.Path == "/api/v2/ansible/inventories/:id/actions/run-command" {
			compare(rt)
		}
	}
	if compared < 300 {
		t.Fatalf("only %d routes compared", compared)
	}
}
