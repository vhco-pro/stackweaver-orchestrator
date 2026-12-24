// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Reading variable sets with tokens, through the router the server mounts: a listing holds the sets the
// token opens by ID, a set the token may not read answers as one that does not exist, and a set shows the
// attachments the caller may read.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

type varsetReads struct {
	*scopedTokensFixture
	orgSet, setP, setP2, setQ, varQ string
	template                        string // a job template in P
}

func setupVarsetReads(t *testing.T) *varsetReads {
	t.Helper()
	f := &varsetReads{scopedTokensFixture: setupScopedTokens(t)}
	s := uuid.NewString()[:8]
	f.orgSet, f.setP, f.setP2, f.setQ, f.varQ = "varset-ro"+s+"000000", "varset-rp"+s+"000000", "varset-rr"+s+"000000", "varset-rq"+s+"000000", "var-rq"+s+"00000"
	playbook := models.AnsiblePlaybook{ID: uuid.New(), ProjectID: f.project.ID, Name: "vr-pb-" + s, PlaybookPath: "site.yml"}
	inv := models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: &f.project.ID, Name: "vr-inv-" + s, Type: models.InventoryTypeStatic}
	tpl := models.AnsibleJobTemplate{ID: uuid.New(), ProjectID: f.project.ID, PlaybookID: playbook.ID, InventoryID: inv.ID, Name: "vr-tpl-" + s}
	f.template = tpl.ID.String()
	for _, row := range []any{
		&playbook, &inv, &tpl,
		&models.VariableSet{ID: f.orgSet, OrganizationID: f.org.ID, Name: "vr-org-" + s, Scope: "organization"},
		&models.VariableSet{ID: f.setP, OrganizationID: f.org.ID, ProjectID: &f.project.ID, Name: "vr-p-" + s, Scope: "project"},
		&models.VariableSet{ID: f.setP2, OrganizationID: f.org.ID, ProjectID: &f.project.ID, Name: "vr-p2-" + s, Scope: "project"},
		&models.VariableSet{ID: f.setQ, OrganizationID: f.org.ID, ProjectID: &f.other.ID, Name: "vr-q-" + s, Scope: "project"},
		&models.VariableSetVariable{ID: f.varQ, VariableSetID: f.setQ, Key: "region", Value: "eu", Category: "env"},
		&models.VariableSetProject{VariableSetID: f.setP, ProjectID: f.project.ID},
		&models.VariableSetProject{VariableSetID: f.orgSet, ProjectID: f.project.ID},
		&models.VariableSetProject{VariableSetID: f.orgSet, ProjectID: f.other.ID},
		&models.VariableSetWorkspace{VariableSetID: f.orgSet, WorkspaceID: f.wsInP.ID},
		&models.VariableSetWorkspace{VariableSetID: f.orgSet, WorkspaceID: f.wsInQ.ID},
	} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	return f
}

// token mints a team token for a team with the given organization access and access to P.
func (f *varsetReads) token(t *testing.T, access *models.TeamOrganizationAccess, onP string) string {
	t.Helper()
	team := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "vr-" + uuid.NewString()[:8]}
	rows := []any{&team}
	if access != nil {
		access.ID, access.TeamID = uuid.New(), team.ID
		rows = append(rows, access)
	}
	if onP != "" {
		rows = append(rows, &models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: f.project.ID, Access: &onP})
	}
	for _, row := range rows {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	_, token, err := f.keys.CreateTeamToken(f.owner.ID, team.ID, f.org.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestVarsetReads_ListHoldsWhatOpens(t *testing.T) {
	f := setupVarsetReads(t)
	all := []string{f.orgSet, f.setP, f.setP2, f.setQ}
	for _, tc := range []struct {
		name, token string
		want        []string
	}{
		{"organization owner", f.h.token, all},
		{"project-scoped key", f.scopedKey(t, "project:"+f.project.ID.String()+":read"), []string{f.setP, f.setP2}},
		{"team reading P", f.token(t, nil, "read"), []string{f.orgSet, f.setP, f.setP2}},
		{"team without access", f.token(t, nil, ""), []string{f.orgSet}},
		{"team viewing all projects", f.token(t, &models.TeamOrganizationAccess{ReadProjects: true}, ""), all},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.do(t, tc.token, http.MethodGet, "/api/v2/organizations/"+f.org.Name+"/varsets", nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET = %d %s", rec.Code, rec.Body.String())
			}
			var doc struct {
				Data []struct{ ID string }
				Meta struct {
					Pagination struct {
						Total int `json:"total-count"`
					}
				}
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			if doc.Meta.Pagination.Total != len(doc.Data) {
				t.Errorf("total %d for %d sets", doc.Meta.Pagination.Total, len(doc.Data))
			}
			for _, d := range doc.Data { // the harness has sets of its own
				if code := f.do(t, tc.token, http.MethodGet, "/api/v2/varsets/"+d.ID, nil).Code; code != http.StatusOK {
					t.Errorf("the list holds %s, which answers %d", d.ID, code)
				}
			}
			listed := map[string]bool{}
			for _, d := range doc.Data {
				listed[d.ID] = true
			}
			for _, id := range all {
				want := slices.Contains(tc.want, id)
				opens := f.do(t, tc.token, http.MethodGet, "/api/v2/varsets/"+id, nil).Code == http.StatusOK
				if listed[id] != want || opens != want {
					t.Errorf("%s: listed %t, opens %t, want %t", id, listed[id], opens, want)
				}
			}
		})
	}
}

func TestVarsetReads_HiddenAnswersAsMissing(t *testing.T) {
	f := setupVarsetReads(t)
	refs := func(typ, id string) map[string]any {
		return map[string]any{"data": []any{map[string]any{"type": typ, "id": id}}}
	}
	variable := map[string]any{"data": map[string]any{"type": "vars", "attributes": map[string]any{"key": "k", "value": "v"}}}
	for name, token := range map[string]string{
		"team without access":           f.token(t, nil, ""),
		"project-scoped key":            f.scopedKey(t, "project:"+f.project.ID.String()+":write"),
		"read-only project-scoped key":  f.scopedKey(t, "project:"+f.project.ID.String()+":read"),
		"token of another organization": otherOrgToken(t, f.scopedTokensFixture),
	} {
		for _, tc := range []struct {
			method, path string
			body         any
		}{
			{http.MethodGet, "", nil},
			{http.MethodPatch, "", map[string]any{"data": map[string]any{"type": "varsets", "attributes": map[string]any{"description": "x"}}}},
			{http.MethodDelete, "", nil},
			{http.MethodPost, "/relationships/workspaces", refs("workspaces", f.wsInP.ID)},
			{http.MethodPost, "/relationships/workspaces", map[string]any{"data": []any{}}},
			{http.MethodDelete, "/relationships/workspaces", map[string]any{"data": "x"}},
			{http.MethodPost, "/relationships/projects", map[string]any{"data": []any{}}},
			{http.MethodDelete, "/relationships/projects", map[string]any{"data": "x"}},
			{http.MethodDelete, "/relationships/projects", refs("projects", f.project.ID.String())},
			{http.MethodGet, "/relationships/vars", nil},
			{http.MethodPost, "/relationships/vars", variable},
			{http.MethodGet, "/relationships/vars/" + f.varQ, nil},
			{http.MethodPatch, "/relationships/vars/" + f.varQ, variable},
			{http.MethodDelete, "/relationships/vars/" + f.varQ, nil},
			{http.MethodGet, "/relationships/vars/var-none", nil},
		} {
			for _, base := range []string{"/api/v2/varsets/", "/api/v2/organizations/" + f.org.Name + "/varsets/", "/api/v2/organizations/no-such-org/varsets/"} {
				hidden := f.do(t, token, tc.method, base+f.setQ+tc.path, tc.body)
				missing := f.do(t, token, tc.method, base+"varset-none"+tc.path, tc.body)
				// The token's own limits come first: its scope, and the organization a path names.
				refused := strings.HasPrefix(name, "read-only") && tc.method != http.MethodGet ||
					strings.HasPrefix(name, "token of another") && strings.Contains(base, f.org.Name)
				if !refused && hidden.Code != http.StatusNotFound {
					t.Errorf("%s: %s %s<set>%s = %d %s, want 404", name, tc.method, base, tc.path, hidden.Code, hidden.Body.String())
				}
				if hidden.Code < 400 || hidden.Code != missing.Code || hidden.Body.String() != missing.Body.String() {
					t.Errorf("%s: %s %s<set>%s: a hidden set = %d %s, a missing one = %d %s", name, tc.method, base, tc.path,
						hidden.Code, hidden.Body.String(), missing.Code, missing.Body.String())
				}
			}
		}
	}
	// A readable set the caller may not write is no secret, whatever the variable is.
	reader := f.token(t, nil, "")
	for _, path := range []string{"", "/relationships/vars/var-none"} {
		if rec := f.do(t, reader, http.MethodDelete, "/api/v2/varsets/"+f.orgSet+path, nil); rec.Code != http.StatusForbidden {
			t.Errorf("DELETE a readable set%s = %d %s, want 403", path, rec.Code, rec.Body.String())
		}
	}
	// A variable is found only under its own set.
	for _, method := range []string{http.MethodGet, http.MethodPatch, http.MethodDelete} {
		if rec := f.do(t, f.h.token, method, "/api/v2/varsets/"+f.setP+"/relationships/vars/"+f.varQ, variable); rec.Code != http.StatusNotFound {
			t.Errorf("%s a variable under another set = %d %s, want 404", method, rec.Code, rec.Body.String())
		}
	}
	var left int64
	if err := f.h.db.Model(&models.VariableSet{}).Where("id = ?", f.setQ).Count(&left).Error; err != nil || left != 1 {
		t.Errorf("the hidden set is gone (%v)", err)
	}
}

func TestVarsetReads_CreateDoesNotRevealProjects(t *testing.T) {
	f := setupVarsetReads(t)
	create := func(token, project string, global bool) (int, string) {
		rec := f.do(t, token, http.MethodPost, "/api/v2/organizations/"+f.org.Name+"/varsets", map[string]any{"data": map[string]any{
			"type": "varsets", "attributes": map[string]any{"name": "vr-new-" + uuid.NewString()[:8], "global": global},
			"relationships": map[string]any{"parent": map[string]any{"data": map[string]any{"type": "projects", "id": project}}},
		}})
		return rec.Code, strings.ReplaceAll(rec.Body.String(), project, "<project>")
	}
	for name, token := range map[string]string{
		"team managing all workspaces": f.token(t, &models.TeamOrganizationAccess{ManageWorkspaces: true}, "read"),
		"team without access":          f.token(t, nil, ""),
		"project-scoped key":           f.scopedKey(t, "project:"+f.project.ID.String()+":write"),
	} {
		for _, global := range []bool{false, true} {
			code, body := create(token, f.other.ID.String(), global)
			missing, missingBody := create(token, uuid.NewString(), global)
			if missing != http.StatusNotFound || code != missing || body != missingBody {
				t.Errorf("%s, global %t: a hidden project = %d %s, a missing one = %d %s", name, global, code, body, missing, missingBody)
			}
		}
	}
	if code, body := create(f.token(t, nil, "read"), f.project.ID.String(), false); code != http.StatusForbidden {
		t.Errorf("a project the caller may read and not write = %d %s, want 403", code, body)
	}
}

func TestVarsetReads_AttachmentsTheCallerMayRead(t *testing.T) {
	f := setupVarsetReads(t)
	p, q := f.project.ID.String(), f.other.ID.String()
	for _, tc := range []struct {
		name, token string
		want        []string
	}{
		{"organization owner", f.h.token, []string{p, q, f.wsInP.ID, f.wsInQ.ID}},
		{"team reading P", f.token(t, &models.TeamOrganizationAccess{ReadAnsible: true}, "read"), []string{p, f.wsInP.ID}},
		{"team without access", f.token(t, &models.TeamOrganizationAccess{ReadAnsible: true}, ""), nil},
		// A workspace names its project, and its Variables tab needs to know the set applies through it.
		{"team reading a workspace in P", f.teamToken(t, "read"), []string{p, f.wsInP.ID}},
		// It may attach and detach the set, so it sees what it changes.
		{"team managing all workspaces", f.token(t, &models.TeamOrganizationAccess{ManageWorkspaces: true, ReadAnsible: true}, ""), []string{p, q, f.wsInP.ID, f.wsInQ.ID}},
	} {
		for _, path := range []string{
			"/api/v2/varsets/" + f.orgSet,
			"/api/v2/organizations/" + f.org.Name + "/varsets",
			"/api/v2/ansible/job-templates/" + f.template + "/variable-sets",
		} {
			t.Run(tc.name+" "+strings.NewReplacer(f.orgSet, "ID", f.org.Name, "ORG", f.template, "ID").Replace(path), func(t *testing.T) {
				rec := f.do(t, tc.token, http.MethodGet, path, nil)
				template := strings.HasSuffix(path, "/variable-sets")
				if template && rec.Code == http.StatusForbidden && strings.HasPrefix(tc.name, "team ") && tc.name != "team reading P" {
					return // the listing needs variable set access in the template's project
				}
				if rec.Code != http.StatusOK {
					t.Fatalf("GET = %d %s", rec.Code, rec.Body.String())
				}
				type set struct {
					ID         string
					Attributes struct {
						Workspaces int `json:"workspace-count"`
						Projects   int `json:"project-count"`
					}
					Relationships struct {
						Projects, Workspaces struct{ Data []struct{ ID string } }
					}
				}
				var doc struct{ Data json.RawMessage }
				if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
					t.Fatal(err)
				}
				var sets []set
				if json.Unmarshal(doc.Data, &sets) != nil {
					sets = make([]set, 1)
					if err := json.Unmarshal(doc.Data, &sets[0]); err != nil {
						t.Fatal(err)
					}
				}
				i := slices.IndexFunc(sets, func(s set) bool { return s.ID == f.orgSet })
				if i < 0 {
					t.Fatalf("the set is missing: %s", rec.Body.String())
				}
				projects, workspaces := sets[i].Relationships.Projects.Data, sets[i].Relationships.Workspaces.Data
				got := []string{}
				for _, d := range append(slices.Clone(projects), workspaces...) {
					got = append(got, d.ID)
				}
				want := slices.Clone(tc.want)
				if template { // it lists no workspaces
					want = slices.DeleteFunc(want, func(id string) bool { return strings.HasPrefix(id, "ws-") })
				}
				slices.Sort(got)
				slices.Sort(want)
				if !slices.Equal(got, want) {
					t.Errorf("attachments %v, want %v", got, want)
				}
				if a := sets[i].Attributes; a.Projects != len(projects) || a.Workspaces != len(workspaces) {
					t.Errorf("counts %+v, want %d projects and %d workspaces", a, len(projects), len(workspaces))
				}
			})
		}
	}
}

// A job template lists the sets that reach it and that the caller may read. The set P owns without being
// attached to it reaches nothing.
func TestVarsetReads_TemplateListsReadableSets(t *testing.T) {
	f := setupVarsetReads(t)
	for name, tc := range map[string]struct {
		token string
		want  []string
	}{
		"organization owner": {f.h.token, []string{f.orgSet, f.setP}},
		"project-scoped key": {f.scopedKey(t, "project:"+f.project.ID.String()+":read"), []string{f.setP}},
	} {
		rec := f.do(t, tc.token, http.MethodGet, "/api/v2/ansible/job-templates/"+f.template+"/variable-sets", nil)
		var doc struct {
			Data []struct{ ID string }
			Meta struct {
				Pagination struct {
					Total int `json:"total-count"`
				}
			}
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%s: GET = %d %s (%v)", name, rec.Code, rec.Body.String(), err)
		}
		if doc.Meta.Pagination.Total != len(doc.Data) {
			t.Errorf("%s: total %d for %d sets", name, doc.Meta.Pagination.Total, len(doc.Data))
		}
		var got []string
		for _, d := range doc.Data {
			if code := f.do(t, tc.token, http.MethodGet, "/api/v2/varsets/"+d.ID, nil).Code; code != http.StatusOK {
				t.Errorf("%s: the list holds %s, which answers %d", name, d.ID, code)
			}
			if slices.Contains([]string{f.orgSet, f.setP, f.setP2, f.setQ}, d.ID) { // the harness has sets of its own
				got = append(got, d.ID)
			}
		}
		slices.Sort(got)
		slices.Sort(tc.want)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: sets %v, want %v", name, got, tc.want)
		}
	}
}

// A set that reaches a workspace only through its project still shows that project to someone who reads
// just the workspace: the workspace page uses it to tell which sets apply.
func TestVarsetReads_ProjectShownThroughItsWorkspace(t *testing.T) {
	f := setupVarsetReads(t)
	if err := f.h.db.Where("variable_set_id = ?", f.orgSet).Delete(&models.VariableSetWorkspace{}).Error; err != nil {
		t.Fatal(err)
	}
	rec := f.do(t, f.teamToken(t, "read"), http.MethodGet, "/api/v2/varsets/"+f.orgSet, nil)
	if body := rec.Body.String(); rec.Code != http.StatusOK || !strings.Contains(body, f.project.ID.String()) || strings.Contains(body, f.other.ID.String()) {
		t.Errorf("GET = %d %s, want the project of the readable workspace and no other", rec.Code, body)
	}
}

// An attachment to another organization is refused, and one stored before that is shown to nobody.
func TestVarsetReads_AttachmentsStayInTheOrganization(t *testing.T) {
	f := setupVarsetReads(t)
	s := uuid.NewString()[:8]
	org := models.Organization{ID: uuid.New(), Name: "vr-foreign-" + s}
	project := models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "vr-foreign-" + s}
	workspace := models.Workspace{ID: "ws-vrf" + s + "0000", ProjectID: project.ID, Name: "vr-foreign-" + s}
	for _, row := range []any{
		&org, &project, &workspace,
		&models.VariableSetProject{VariableSetID: f.orgSet, ProjectID: project.ID},
		&models.VariableSetWorkspace{VariableSetID: f.orgSet, WorkspaceID: workspace.ID},
	} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	for _, path := range []string{"/api/v2/varsets/" + f.orgSet, "/api/v2/organizations/" + f.org.Name + "/varsets"} {
		rec := f.do(t, f.h.token, http.MethodGet, path, nil)
		if body := rec.Body.String(); rec.Code != http.StatusOK || strings.Contains(body, project.ID.String()) || strings.Contains(body, workspace.ID) {
			t.Errorf("GET %s = %d, naming another organization's project or workspace: %s", path, rec.Code, body)
		}
	}
	rec := f.do(t, f.h.token, http.MethodPatch, "/api/v2/varsets/"+f.orgSet, map[string]any{"data": map[string]any{"type": "varsets", "attributes": map[string]any{"description": "x"}}})
	if body := rec.Body.String(); rec.Code != http.StatusOK || !strings.Contains(body, `"workspace-count":2,"project-count":2`) {
		t.Errorf("PATCH = %d, counting another organization's project or workspace: %s", rec.Code, body)
	}
	var links int64
	if err := f.h.db.Model(&models.VariableSetWorkspace{}).Where("variable_set_id = ?", f.orgSet).Count(&links).Error; err != nil || links != 3 {
		t.Errorf("%d stored workspace links after the update, want 3 (%v)", links, err)
	}
	for typ, id := range map[string]string{"projects": project.ID.String(), "workspaces": workspace.ID} {
		name := "vr-new-" + uuid.NewString()[:8]
		rec := f.do(t, f.h.token, http.MethodPost, "/api/v2/organizations/"+f.org.Name+"/varsets", map[string]any{"data": map[string]any{
			"type": "varsets", "attributes": map[string]any{"name": name},
			"relationships": map[string]any{typ: map[string]any{"data": []any{map[string]any{"type": typ, "id": id}}}},
		}})
		var stored int64
		if err := f.h.db.Model(&models.VariableSet{}).Where("name = ?", name).Count(&stored).Error; err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusNotFound || stored != 0 {
			t.Errorf("creating a set attached to foreign %s = %d %s, %d stored", typ, rec.Code, rec.Body.String(), stored)
		}
	}
}

// Seeing every attachment comes with being able to change them, which a read-only key is not, whatever
// its owner may do.
func TestVarsetReads_ReadOnlyKeyOfAnEditor(t *testing.T) {
	f := setupVarsetReads(t)
	s := uuid.NewString()[:8]
	user := models.User{ID: uuid.New(), ZitadelSubject: "vr-ed-" + s, Email: "vr-ed-" + s + "@test.local"}
	team := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "vr-ed-" + s}
	for _, row := range []any{
		&user, &team,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: user.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID},
		&models.TeamOrganizationAccess{ID: uuid.New(), TeamID: team.ID, ManageProjects: true},
	} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	for level, all := range map[string]bool{"read": false, "write": true} {
		_, token, err := f.keys.CreateAPIKey(user.ID, "vr-ed-"+level+s, []string{"org:" + f.org.ID.String() + ":" + level}, nil)
		if err != nil {
			t.Fatal(err)
		}
		rec := f.do(t, token, http.MethodGet, "/api/v2/varsets/"+f.orgSet, nil)
		// "Manage all projects" reads every project and, by itself, no workspace.
		if got := strings.Contains(rec.Body.String(), f.wsInQ.ID); rec.Code != http.StatusOK || got != all {
			t.Errorf("%s key: GET = %d, all attachments shown: %t, want %t", level, rec.Code, got, all)
		}
	}
}

// The sets of a template are part of reading the template.
func TestVarsetReads_TemplateListNeedsTheTemplate(t *testing.T) {
	f := setupVarsetReads(t)
	team := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "vr-" + uuid.NewString()[:8]}
	custom, read := "custom", "read"
	for _, row := range []any{&team, &models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: f.project.ID, Access: &custom, ProjectVariableSets: &read}} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	_, token, err := f.keys.CreateTeamToken(f.owner.ID, team.ID, f.org.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	template := "/api/v2/ansible/job-templates/" + f.template
	if code := f.do(t, token, http.MethodGet, template, nil).Code; code != http.StatusForbidden {
		t.Fatalf("the team opens the template: %d", code)
	}
	if rec := f.do(t, token, http.MethodGet, template+"/variable-sets", nil); rec.Code != http.StatusForbidden {
		t.Errorf("GET the template's sets = %d %s, want 403", rec.Code, rec.Body.String())
	}
}
