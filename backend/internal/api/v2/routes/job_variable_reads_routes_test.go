// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// jobReads is varsetReads with variables in the sets that reach the template: one of the
// organization's set, two of the project's, and one both define.
type jobReads struct{ *varsetReads }

type shownJob struct {
	ID         string
	Attributes struct {
		ExtraVars map[string]any `json:"extra-vars"`
		Withheld  *bool          `json:"extra-vars-withheld"`
	}
}

func setupJobReads(t *testing.T) *jobReads {
	t.Helper()
	f := &jobReads{setupVarsetReads(t)}
	for _, v := range []models.VariableSetVariable{
		{VariableSetID: f.orgSet, Key: "org_region", Value: "eu"},
		{VariableSetID: f.orgSet, Key: "both", Value: "org"},
		{VariableSetID: f.setP, Key: "both", Value: "p"},
		{VariableSetID: f.setP, Key: "p_plain", Value: "p"},
		{VariableSetID: f.setP, Key: "p_overridden", Value: "p"},
	} {
		v.ID, v.Category = "var-"+uuid.NewString()[:12], "env"
		if err := f.h.db.Create(&v).Error; err != nil {
			t.Fatalf("seed a set variable: %v", err)
		}
	}
	if err := f.h.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).
		Select("extra_vars", "ask_variables_on_launch").
		Updates(&models.AnsibleJobTemplate{ExtraVars: models.InventoryVariables{"own": "t"}, AskVariablesOnLaunch: true}).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.h.db.Where("project_id = ?", f.project.ID).Delete(&models.AnsibleJob{}) })
	return f
}

// post sends a launch or relaunch and returns the job it answers with.
func (f *jobReads) post(t *testing.T, token, path string, body any) shownJob {
	t.Helper()
	rec := f.do(t, token, http.MethodPost, path, body)
	var doc struct{ Data shownJob }
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || rec.Code != http.StatusCreated {
		t.Fatalf("POST %s = %d %s", path, rec.Code, rec.Body.String())
	}
	return doc.Data
}

func (f *jobReads) launch(t *testing.T, token string) shownJob {
	t.Helper()
	return f.post(t, token, "/api/v2/ansible/job-templates/"+f.template+"/launch", map[string]any{"data": map[string]any{
		"type": "ansible-jobs", "attributes": map[string]any{"extra-vars": map[string]any{"p_overridden": "mine"}},
	}})
}

// check compares the shown names, without the platform's own variables.
func (j shownJob) check(t *testing.T, what string, withheld bool, want ...string) {
	t.Helper()
	got := []string{}
	for _, k := range slices.Sorted(maps.Keys(j.Attributes.ExtraVars)) {
		if len(k) < 12 || k[:12] != "stackweaver_" {
			got = append(got, k)
		}
	}
	slices.Sort(want)
	if !slices.Equal(got, want) || j.Attributes.Withheld == nil || *j.Attributes.Withheld != withheld {
		flag := "absent"
		if j.Attributes.Withheld != nil {
			flag = map[bool]string{true: "true", false: "false"}[*j.Attributes.Withheld]
		}
		t.Errorf("%s: extra vars %v, withheld %s; want %v, %t", what, got, flag, want, withheld)
	}
}

func (f *jobReads) get(t *testing.T, token, id string) shownJob {
	t.Helper()
	rec := f.do(t, token, http.MethodGet, "/api/v2/ansible/jobs/"+id, nil)
	var doc struct{ Data shownJob }
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("GET the job = %d %s", rec.Code, rec.Body.String())
	}
	return doc.Data
}

var (
	allJobVars     = []string{"both", "org_region", "own", "p_overridden", "p_plain"}
	withoutProject = []string{"org_region", "own"}
	withoutOrg     = []string{"own", "p_overridden", "p_plain"}
)

// A job shows the variables it took from a variable set only to someone who may read that set, by the
// rule of the template's effective variables: a hidden set's name is left out whoever else sets it.
func TestJobVariableReads(t *testing.T) {
	f := setupJobReads(t)
	launched := f.launch(t, f.h.token)
	launched.check(t, "the launch answer", false, allJobVars...)

	limited := f.token(t, &models.TeamOrganizationAccess{ReadAnsible: true}, "")
	for _, tc := range []struct {
		name, token string
		withheld    bool
		want        []string
	}{
		{"organization owner", f.h.token, false, allJobVars},
		{"team reading P", f.token(t, &models.TeamOrganizationAccess{ReadAnsible: true}, "read"), false, allJobVars},
		{"team reading only Ansible", limited, true, withoutProject},
		{"project-scoped key", f.scopedKey(t, "project:"+f.project.ID.String()+":read"), true, withoutOrg},
	} {
		f.get(t, tc.token, launched.ID).check(t, tc.name, tc.withheld, tc.want...)
	}

	for _, path := range []string{
		"/api/v2/organizations/" + f.org.Name + "/ansible/jobs?page[size]=100",
		"/api/v2/projects/" + f.project.ID.String() + "/ansible/jobs",
	} {
		rec := f.do(t, limited, http.MethodGet, path, nil)
		var doc struct{ Data []shownJob }
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body.String())
		}
		i := slices.IndexFunc(doc.Data, func(j shownJob) bool { return j.ID == launched.ID })
		if i < 0 {
			t.Fatalf("GET %s does not list the job", path)
		}
		doc.Data[i].check(t, path, true, withoutProject...)
	}
}

// What a job took from a set stays hidden when the set is gone and when the job is run again.
func TestJobVariableReads_OutliveTheSet(t *testing.T) {
	f := setupJobReads(t)
	// Deleting the set takes its variables through the delete rules the API applies on every start.
	if _, err := models.ReconcileFKDeleteRules(f.h.db); err != nil {
		t.Fatal(err)
	}
	launched := f.launch(t, f.h.token)
	if rec := f.do(t, f.h.token, http.MethodDelete, "/api/v2/varsets/"+f.setP, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE the set = %d %s", rec.Code, rec.Body.String())
	}
	limited := f.token(t, &models.TeamOrganizationAccess{ReadAnsible: true}, "")
	f.get(t, limited, launched.ID).check(t, "after the set is deleted", true, withoutProject...)

	again := f.post(t, f.h.token, "/api/v2/ansible/jobs/"+launched.ID+"/actions/relaunch", nil)
	again.check(t, "the relaunch answer", false, allJobVars...)
	f.get(t, limited, again.ID).check(t, "the relaunched job", true, withoutProject...)
}

// A job from before the names were recorded does not say what it inherited, so only someone who may read
// the sets of the organization and of the project sees its variables. Running it again changes nothing.
func TestJobVariableReads_JobWithoutARecord(t *testing.T) {
	f := setupJobReads(t)
	launched := f.launch(t, f.h.token)
	if err := f.h.db.Exec("UPDATE ansible_jobs SET variable_set_names = NULL WHERE id = ?", launched.ID).Error; err != nil {
		t.Fatal(err)
	}
	limited := f.token(t, &models.TeamOrganizationAccess{ReadAnsible: true}, "")
	key := f.scopedKey(t, "project:"+f.project.ID.String()+":read")
	again := f.post(t, f.h.token, "/api/v2/ansible/jobs/"+launched.ID+"/actions/relaunch", nil)
	for what, id := range map[string]string{"the old job": launched.ID, "its relaunch": again.ID} {
		f.get(t, f.h.token, id).check(t, what+", owner", false, allJobVars...)
		for who, token := range map[string]string{"team reading only Ansible": limited, "project-scoped key": key} {
			job := f.get(t, token, id)
			job.check(t, what+", "+who, true)
			if len(job.Attributes.ExtraVars) != 0 {
				t.Errorf("%s, %s: extra vars %v, want none", what, who, job.Attributes.ExtraVars)
			}
		}
	}
}

// Someone who may run the template but not read the project's sets gets the filtered answer from every
// request that returns the job, while the job itself keeps all of its variables.
func TestJobVariableReads_RestrictedLauncher(t *testing.T) {
	f := setupJobReads(t)
	secret := models.VariableSetVariable{ID: "var-" + uuid.NewString()[:12], VariableSetID: f.setP, Key: "p_secret", Value: "s", Category: "env", Sensitive: true}
	if err := f.h.db.Create(&secret).Error; err != nil {
		t.Fatal(err)
	}
	runner := f.token(t, &models.TeamOrganizationAccess{ManageAnsible: true}, "")
	launched := f.launch(t, runner)
	launched.check(t, "the launch answer", true, withoutProject...)
	f.get(t, f.h.token, launched.ID).check(t, "the owner", false, append([]string{"p_secret"}, allJobVars...)...)

	var job models.AnsibleJob
	if err := f.h.db.First(&job, "id = ?", launched.ID).Error; err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]any{"both": "org", "org_region": "eu", "own": "t", "p_overridden": "mine", "p_plain": "p"} {
		if job.ExtraVars[name] != want {
			t.Errorf("the job runs with %s = %v, want %v", name, job.ExtraVars[name], want)
		}
	}
	if _, ok := job.SecretExtraVars["p_secret"]; !ok {
		t.Error("the job runs without p_secret")
	}

	queue := "/api/v2/organizations/" + f.org.Name + "/ansible/jobs/queue"
	rec := f.do(t, runner, http.MethodGet, queue, nil)
	var doc struct{ Data []shownJob }
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d %s", queue, rec.Code, rec.Body.String())
	}
	i := slices.IndexFunc(doc.Data, func(j shownJob) bool { return j.ID == launched.ID })
	if i < 0 {
		t.Fatalf("the queue does not list the job: %s", rec.Body.String())
	}
	doc.Data[i].check(t, "the queue", true, withoutProject...)

	rec = f.do(t, runner, http.MethodPost, "/api/v2/ansible/jobs/"+launched.ID+"/actions/cancel", nil)
	var cancelled struct{ Data shownJob }
	if err := json.Unmarshal(rec.Body.Bytes(), &cancelled); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("cancelling = %d %s", rec.Code, rec.Body.String())
	}
	cancelled.Data.check(t, "the cancel answer", true, withoutProject...)
	f.post(t, runner, "/api/v2/ansible/jobs/"+launched.ID+"/actions/relaunch", nil).check(t, "the relaunch answer", true, withoutProject...)
}
