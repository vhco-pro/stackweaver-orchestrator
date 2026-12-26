// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/variable"
	"gorm.io/gorm"
)

// effectiveVariablesRoute serves the preview the way ansible_routes.go registers it.
func (f *playbookDetailFixture) effectiveVariablesRoute() {
	orgRepo := repository.NewOrganizationRepository(f.db)
	projectRepo := repository.NewProjectRepository(f.db)
	setRepo := repository.NewVariableSetRepository(f.db)
	svc := variable.NewServiceWithTemplateVariables(repository.NewVariableRepository(f.db), setRepo, nil,
		repository.NewAnsibleJobTemplateVariableRepository(f.db), []byte("0123456789abcdef0123456789abcdef"))
	h := NewEffectiveVariablesHandler(repository.NewAnsibleJobTemplateRepository(f.db), setRepo, svc,
		auth.NewService(repository.NewUserRepository(f.db)), rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), projectRepo))
	f.router.GET("/ansible/job-templates/:id/effective-variables", h.Get)
}

// varset seeds a variable set with one env variable per key, owned by the organization (global)
// or by the fixture's project and attached to it.
func (f *playbookDetailFixture) varset(t *testing.T, name string, projectOwned, priority bool, vars map[string]string) *models.VariableSet {
	t.Helper()
	vs := &models.VariableSet{ID: "varset-" + uuid.NewString()[:16], OrganizationID: f.org.ID, Name: name + "-" + f.sfx, Priority: priority, Global: !projectOwned, Scope: "organization"}
	if projectOwned {
		vs.ProjectID = &f.project.ID
		vs.Scope = "project"
	}
	f.create(t, vs, func() { f.db.Delete(&models.VariableSet{}, "id = ?", vs.ID) })
	if projectOwned {
		f.create(t, &models.VariableSetProject{VariableSetID: vs.ID, ProjectID: f.project.ID}, func() {
			f.db.Delete(&models.VariableSetProject{}, "variable_set_id = ?", vs.ID)
		})
	}
	for k, v := range vars {
		row := &models.VariableSetVariable{ID: "var-" + uuid.NewString()[:16], VariableSetID: vs.ID, Key: k, Value: v, Category: "env"}
		f.create(t, row, func() { f.db.Delete(&models.VariableSetVariable{}, "id = ?", row.ID) })
	}
	return vs
}

func (f *playbookDetailFixture) templateVariable(t *testing.T, tpl *models.AnsibleJobTemplate, key, value string, sensitive bool) {
	t.Helper()
	row := &models.AnsibleJobTemplateVariable{ID: "var-" + uuid.NewString()[:16], JobTemplateID: tpl.ID, Key: key, Value: value, Category: "env", Sensitive: sensitive}
	f.create(t, row, func() { f.db.Delete(&models.AnsibleJobTemplateVariable{}, "id = ?", row.ID) })
}

// preview reads the template's effective variables as user, or as the owner.
func (f *playbookDetailFixture) preview(t *testing.T, tpl *models.AnsibleJobTemplate, user ...uuid.UUID) (int, map[string]any, []map[string]any) {
	t.Helper()
	code, body := f.get(t, "/ansible/job-templates/"+tpl.ID.String()+"/effective-variables", user...)
	if code != http.StatusOK {
		return code, body, nil
	}
	if _, has := body["data"]; has {
		t.Fatalf("the preview answered with a data member: %v", body)
	}
	meta, _ := body["meta"].(map[string]any)
	ev, ok := meta["effective-variables"].(map[string]any)
	if !ok {
		t.Fatalf("no meta.effective-variables: %v", body)
	}
	raw, _ := ev["entries"].([]any)
	entries := make([]map[string]any, len(raw))
	for i, r := range raw {
		entries[i], _ = r.(map[string]any)
	}
	return code, ev, entries
}

func entriesFor(entries []map[string]any, name string) []map[string]any {
	var out []map[string]any
	for _, e := range entries {
		if e["name"] == name {
			out = append(out, e)
		}
	}
	return out
}

// TestEffectiveVariables_OwnerSeesTheMergeWithSecretsMasked (AC-04).
func TestEffectiveVariables_OwnerSeesTheMergeWithSecretsMasked(t *testing.T) {
	f := setupPlaybookDetail(t)
	f.effectiveVariablesRoute()
	tpl := f.template(t, "preview")
	tpl.ExtraVars = models.InventoryVariables{"region": "eu-west"}
	if err := f.db.Model(tpl).Update("extra_vars", tpl.ExtraVars).Error; err != nil {
		t.Fatal(err)
	}
	f.varset(t, "regional", false, false, map[string]string{"region": "us-east", "owner": "ops"})
	f.templateVariable(t, tpl, "db_password", "hunter2", true)

	code, ev, entries := f.preview(t, tpl)
	if code != http.StatusOK {
		t.Fatalf("owner preview = %d %v", code, ev)
	}
	if ev["complete"] != true || ev["withheld"] != false {
		t.Fatalf("complete/withheld = %v/%v", ev["complete"], ev["withheld"])
	}
	region := entriesFor(entries, "region")
	if len(region) != 2 {
		t.Fatalf("region entries = %v, want the set's and the extra var's", region)
	}
	for _, e := range region {
		switch e["source"] {
		case "template-extra-vars":
			if e["wins"] != true || e["value"] != "eu-west" {
				t.Errorf("the template extra var should win: %v", e)
			}
		case "variable-set":
			over, _ := e["overridden-by"].(map[string]any)
			if e["wins"] != false || over["source"] != "template-extra-vars" {
				t.Errorf("the set entry should be overridden by the extra var: %v", e)
			}
		}
	}
	pw := entriesFor(entries, "db_password")
	if len(pw) != 1 || pw[0]["value"] != nil || pw[0]["sensitive"] != true || pw[0]["source"] != "template-variable" {
		t.Fatalf("the sensitive template variable = %v, want a masked entry", pw)
	}
	if p := entriesFor(entries, "stackweaver_job_template_id"); len(p) != 0 {
		t.Fatalf("the merge has an entry for a variable the job sets when it is queued: %v", p)
	}
}

// TestEffectiveVariables_AFailedSetReadIsIncomplete (AC-04): when the project-owned variable set
// query fails, the preview says it is incomplete and still shows the organization's set, and a
// launch's merge fails, so no job starts without the variables that could not be read.
func TestEffectiveVariables_AFailedSetReadIsIncomplete(t *testing.T) {
	f := setupPlaybookDetail(t)
	f.effectiveVariablesRoute()
	tpl := f.template(t, "failed-read")
	f.varset(t, "org-wide", false, false, map[string]string{"owner": "ops"})
	f.varset(t, "project-only", true, false, map[string]string{"tier": "web"})
	name := "ev-fail-" + uuid.NewString()[:8]
	if err := f.db.Callback().Query().After("gorm:query").Register(name, func(tx *gorm.DB) {
		if tx.Statement.Table == "variable_sets" && slices.Contains(tx.Statement.Vars, any(f.project.ID)) {
			_ = tx.AddError(errors.New("project variable sets down"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.db.Callback().Query().Remove(name) })

	code, ev, entries := f.preview(t, tpl)
	if code != http.StatusOK {
		t.Fatalf("preview = %d %v", code, ev)
	}
	if ev["complete"] != false || ev["reason"] == "" || ev["reason"] == nil {
		t.Fatalf("complete/reason = %v/%v, want an incomplete preview with a reason", ev["complete"], ev["reason"])
	}
	if len(entriesFor(entries, "owner")) != 1 {
		t.Errorf("the organization's set should still show: %v", entries)
	}

	svc := variable.NewServiceWithTemplateVariables(repository.NewVariableRepository(f.db), repository.NewVariableSetRepository(f.db), nil,
		repository.NewAnsibleJobTemplateVariableRepository(f.db), []byte("0123456789abcdef0123456789abcdef"))
	merged, _, err := svc.GetVariablesForAnsibleJob(context.Background(), tpl.ProjectID, &tpl.ID, nil, nil, nil)
	if err == nil {
		t.Fatalf("a launch's merge = %v, want the read error", merged)
	}
	if !strings.Contains(err.Error(), "project variable sets down") {
		t.Errorf("a launch's merge failed with %v, want the read error", err)
	}
}

// TestEffectiveVariables_WithholdsSetsTheCallerCannotRead (AC-04): a template reader who may read the
// organization's sets but not the project's sees no entry for any name a project set defines.
func TestEffectiveVariables_WithholdsSetsTheCallerCannotRead(t *testing.T) {
	f := setupPlaybookDetail(t)
	f.effectiveVariablesRoute()
	tpl := f.template(t, "mixed")
	tpl.ExtraVars = models.InventoryVariables{"secret_name": "from-template"}
	if err := f.db.Model(tpl).Update("extra_vars", tpl.ExtraVars).Error; err != nil {
		t.Fatal(err)
	}
	f.varset(t, "org-open", false, false, map[string]string{"visible": "yes"})
	f.varset(t, "proj-closed", true, false, map[string]string{"secret_name": "hidden", "only_closed": "x"})
	reader := f.templateReader(t)

	code, ev, entries := f.preview(t, tpl, reader)
	if code != http.StatusOK {
		t.Fatalf("reader preview = %d %v", code, ev)
	}
	if ev["withheld"] != true {
		t.Fatalf("withheld = %v, want true", ev["withheld"])
	}
	for _, name := range []string{"secret_name", "only_closed"} {
		if got := entriesFor(entries, name); len(got) != 0 {
			t.Errorf("%s leaked to a caller who cannot read its set: %v", name, got)
		}
	}
	if got := entriesFor(entries, "visible"); len(got) != 1 {
		t.Errorf("the readable organization set's entry is missing: %v", entries)
	}

	_, ownerEV, ownerEntries := f.preview(t, tpl)
	if ownerEV["withheld"] != false || len(entriesFor(ownerEntries, "secret_name")) != 2 {
		t.Errorf("the owner should see every entry: %v", ownerEntries)
	}
}

// TestEffectiveVariables_RefusesACallerWithoutTemplateRead (AC-04).
func TestEffectiveVariables_RefusesACallerWithoutTemplateRead(t *testing.T) {
	f := setupPlaybookDetail(t)
	f.effectiveVariablesRoute()
	tpl := f.template(t, "closed")
	outsider := &models.User{ID: uuid.New(), ZitadelSubject: "pbdetail-out-" + f.sfx, Email: "pbdetail-out-" + f.sfx + "@test.local"}
	f.create(t, outsider, func() { f.db.Delete(&models.User{}, "id = ?", outsider.ID) })
	member := &models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: outsider.ID}
	f.create(t, member, func() { f.db.Delete(&models.OrganizationMember{}, "id = ?", member.ID) })

	if code, body, _ := f.preview(t, tpl, outsider.ID); code != http.StatusForbidden {
		t.Fatalf("a member without template read got %d %v, want 403", code, body)
	}
	if code, _ := f.get(t, "/ansible/job-templates/"+uuid.NewString()+"/effective-variables"); code != http.StatusNotFound {
		t.Fatalf("an unknown template answered %d, want 404", code)
	}
}

// TestEffectiveVariables_JobCatalog (#1620, AC-09): the preview names the variables a job sets itself,
// the same for everybody, and marks an entry stored under a reserved name where its reader sees it.
func TestEffectiveVariables_JobCatalog(t *testing.T) {
	f := setupPlaybookDetail(t)
	f.effectiveVariablesRoute()
	tpl := f.template(t, "catalog")
	tpl.ExtraVars = models.InventoryVariables{"awx_job_id": "7", "tower_user_name": "from-template", "region": "eu-west"}
	if err := f.db.Model(tpl).Update("extra_vars", tpl.ExtraVars).Error; err != nil {
		t.Fatal(err)
	}
	f.varset(t, "closed", true, false, map[string]string{"tower_user_name": "hidden"})

	shared := map[string]string{
		"job_id": "Always", "job_launch_type": "Always",
		"user_id":       "When a person or a token launched the job",
		"user_name":     "When the user who launched the job has a user name",
		"user_email":    "When the user who launched the job has an email address",
		"schedule_id":   "When the job came from a schedule that still exists",
		"schedule_name": "When the job came from a schedule that still exists",

		"workflow_job_id":          "When a workflow started the job",
		"workflow_job_name":        "When a workflow of the job's own project started the job",
		"workflow_job_launch_type": "When a workflow of the job's own project started the job",
		"inventory_id":             "Always", "inventory_name": "Always",
		"job_template_id": "When the job has a job template", "job_template_name": "When the job has a job template",
		"project_revision": "When the job runs a snapshot of its playbook's repository", "project_scm_branch": "When the job runs a snapshot of its playbook's repository",
	}
	want := map[string]string{"stackweaver_project_id": "Always", "stackweaver_playbook_id": "When the job runs a playbook"}
	for name, condition := range shared {
		want["stackweaver_"+name], want["awx_"+name], want["tower_"+name] = condition, condition, condition
	}
	wantCatalog := func(who string, ev map[string]any) {
		t.Helper()
		list, _ := ev["job-variables"].([]any)
		got := map[string]string{}
		for _, item := range list {
			v, _ := item.(map[string]any)
			name, _ := v["name"].(string)
			got[name], _ = v["condition"].(string)
			if len(v) != 2 {
				t.Errorf("%s: a job variable is %v, want its name and condition alone", who, v)
			}
		}
		if len(list) != len(want) || !maps.Equal(got, want) {
			t.Errorf("%s: job-variables are\n%v\nwant\n%v", who, got, want)
		}
	}

	code, ev, entries := f.preview(t, tpl)
	if code != http.StatusOK {
		t.Fatalf("preview = %d %v", code, ev)
	}
	wantCatalog("the owner", ev)
	for name, reserved := range map[string]int{"awx_job_id": 1, "tower_user_name": 2, "region": 0} {
		marked := 0
		for _, e := range entriesFor(entries, name) {
			if e["reserved"] == true {
				marked++
			}
		}
		if marked != reserved {
			t.Errorf("%s has %d entries marked reserved, want %d: %v", name, marked, reserved, entriesFor(entries, name))
		}
	}

	// A reader who may not read the set learns nothing of the name it defines: the entries are the ones
	// the preview had before a name could be reserved, and the one they may see is marked.
	_, ev, entries = f.preview(t, tpl, f.templateReader(t))
	wantCatalog("the reader", ev)
	if ev["withheld"] != true {
		t.Errorf("withheld = %v, want true", ev["withheld"])
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	const (
		awx    = `{"name":"awx_job_id","overridden-by":null,"priority":false,"reserved":true,"sensitive":false,"source":"template-extra-vars","source-id":null,"source-name":null,"value":"7","wins":true}`
		region = `{"name":"region","overridden-by":null,"priority":false,"sensitive":false,"source":"template-extra-vars","source-id":null,"source-name":null,"value":"eu-west","wins":true}`
	)
	if got := string(raw); got != "["+awx+","+region+"]" {
		t.Errorf("the reader's entries are\n%s\nwant\n%s", got, "["+awx+","+region+"]")
	}
}
