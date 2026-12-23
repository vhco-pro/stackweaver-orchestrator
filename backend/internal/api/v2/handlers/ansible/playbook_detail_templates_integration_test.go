// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// templateRoutes serves the job template reads the way ansible_routes.go registers them.
func (f *playbookDetailFixture) templateRoutes() {
	f.router.GET("/ansible/job-templates/:id", f.handler.GetTemplate)
	f.router.GET("/projects/:id/ansible/job-templates", f.handler.ListTemplates)
	f.router.GET("/organizations/:name/ansible/job-templates", f.handler.ListTemplatesByOrganization)
}

func (f *playbookDetailFixture) template(t *testing.T, name string) *models.AnsibleJobTemplate {
	t.Helper()
	inv := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.org.ID, Name: "pbdetail-inv-" + name + "-" + f.sfx, Type: models.InventoryTypeStatic}
	f.create(t, inv, func() { f.db.Delete(&models.AnsibleInventory{}, "id = ?", inv.ID) })
	tpl := &models.AnsibleJobTemplate{ID: uuid.New(), ProjectID: f.project.ID, PlaybookID: f.playbook.ID, InventoryID: inv.ID, Name: name + "-" + f.sfx}
	f.create(t, tpl, func() { f.db.Delete(&models.AnsibleJobTemplate{}, "id = ?", tpl.ID) })
	return tpl
}

// job records a finished job of tpl created at, optionally one slice of a sliced launch.
func (f *playbookDetailFixture) job(t *testing.T, tpl *models.AnsibleJobTemplate, status models.AnsibleJobStatus, at time.Time, slice *uuid.UUID) uuid.UUID {
	t.Helper()
	j := &models.AnsibleJob{
		ID: uuid.New(), ProjectID: f.project.ID, InventoryID: tpl.InventoryID, PlaybookID: &f.playbook.ID, TemplateID: &tpl.ID,
		Status: status, CreatedAt: at, FinishedAt: &at, SliceGroupID: slice,
	}
	if slice != nil {
		// Slices are numbered in launch order from 1, as LaunchFromTemplate numbers them.
		var earlier int64
		if err := f.db.Model(&models.AnsibleJob{}).Where("slice_group_id = ?", *slice).Count(&earlier).Error; err != nil {
			t.Fatal(err)
		}
		j.SliceCount = 3
		j.SliceNumber = int(earlier) + 1
	}
	f.create(t, j, func() { f.db.Delete(&models.AnsibleJob{}, "id = ?", j.ID) })
	return j.ID
}

// templateReader is a member of the organization who may read job templates but not jobs.
func (f *playbookDetailFixture) templateReader(t *testing.T) uuid.UUID {
	t.Helper()
	user := &models.User{ID: uuid.New(), ZitadelSubject: "pbdetail-reader-" + f.sfx, Email: "pbdetail-reader-" + f.sfx + "@test.local"}
	f.create(t, user, func() { f.db.Delete(&models.User{}, "id = ?", user.ID) })
	member := &models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: user.ID}
	f.create(t, member, func() { f.db.Delete(&models.OrganizationMember{}, "id = ?", member.ID) })
	team := &models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "template-readers"}
	f.create(t, team, func() { f.db.Delete(&models.Team{}, "id = ?", team.ID) })
	tm := &models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID}
	f.create(t, tm, func() { f.db.Delete(&models.TeamMember{}, "id = ?", tm.ID) })
	access := &models.TeamOrganizationAccess{ID: uuid.New(), TeamID: team.ID, ReadAnsibleJobTemplates: true}
	f.create(t, access, func() { f.db.Delete(&models.TeamOrganizationAccess{}, "id = ?", access.ID) })
	return user.ID
}

func recentRuns(t *testing.T, resource map[string]any) []map[string]any {
	t.Helper()
	attrs, _ := resource["attributes"].(map[string]any)
	raw, ok := attrs["recent-runs"]
	if !ok {
		t.Fatalf("the template resource has no recent-runs key: %v", attrs)
	}
	if raw == nil {
		return nil
	}
	list, _ := raw.([]any)
	runs := make([]map[string]any, len(list))
	for i, r := range list {
		runs[i], _ = r.(map[string]any)
	}
	return runs
}

// TestPlaybookDetailTemplateRecentRuns (AC-13): a job template reports its eight newest runs, a
// sliced launch counted once with its aggregate status, null for a caller who may read the
// template but not its jobs, in the template read and both lists.
func TestPlaybookDetailTemplateRecentRuns(t *testing.T) {
	f := setupPlaybookDetail(t)
	f.templateRoutes()
	base := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)

	busy := f.template(t, "busy")
	var newest []uuid.UUID
	for i := range 10 {
		newest = append([]uuid.UUID{f.job(t, busy, models.AnsibleJobStatusSuccessful, base.Add(time.Duration(i)*time.Minute), nil)}, newest...)
	}
	_, body := f.get(t, "/ansible/job-templates/"+busy.ID.String())
	data, _ := body["data"].(map[string]any)
	runs := recentRuns(t, data)
	if len(runs) != 8 {
		t.Fatalf("ten jobs gave %d runs, want the eight newest", len(runs))
	}
	for i, r := range runs {
		if r["id"] != newest[i].String() || r["status"] != "successful" || r["job-count"] != float64(1) {
			t.Errorf("run %d = %v, want job %s", i, r, newest[i])
		}
	}

	sliced := f.template(t, "sliced")
	earlier := f.job(t, sliced, models.AnsibleJobStatusSuccessful, base, nil)
	group := uuid.New()
	first := f.job(t, sliced, models.AnsibleJobStatusSuccessful, base.Add(time.Minute), &group)
	failedSlice := f.job(t, sliced, models.AnsibleJobStatusFailed, base.Add(time.Minute+time.Second), &group)
	f.job(t, sliced, models.AnsibleJobStatusSuccessful, base.Add(time.Minute+2*time.Second), &group)
	_, body = f.get(t, "/organizations/"+f.org.Name+"/ansible/job-templates?page[size]=100")
	var slicedRes map[string]any
	list, _ := body["data"].([]any)
	for _, d := range list {
		if res, _ := d.(map[string]any); res["id"] == sliced.ID.String() {
			slicedRes = res
		}
	}
	runs = recentRuns(t, slicedRes)
	if len(runs) != 2 || runs[0]["id"] != first.String() || runs[0]["status"] != "failed" || runs[0]["job-count"] != float64(3) ||
		runs[1]["id"] != earlier.String() || runs[1]["status"] != "successful" {
		t.Errorf("a sliced launch after an ordinary job gave %v", runs)
	}
	// A failed run names its failed slice, so the page can show it beyond the ten newest jobs (#1312).
	if runs[0]["failed-job-id"] != failedSlice.String() {
		t.Errorf("the failed run's failed-job-id = %v, want the failed slice %s", runs[0]["failed-job-id"], failedSlice)
	}
	if v, ok := runs[1]["failed-job-id"]; ok && v != nil {
		t.Errorf("a successful run carries failed-job-id %v", v)
	}

	slicedRuns := func() []map[string]any {
		t.Helper()
		_, body := f.get(t, "/ansible/job-templates/"+sliced.ID.String())
		data, _ := body["data"].(map[string]any)
		return recentRuns(t, data)
	}
	// A relaunched slice keeps its group and its number (RelaunchJob): it joins its launch and is
	// never a second head.
	at := base.Add(time.Hour)
	relaunch := &models.AnsibleJob{
		ID: uuid.New(), ProjectID: f.project.ID, InventoryID: sliced.InventoryID, PlaybookID: &f.playbook.ID, TemplateID: &sliced.ID,
		Status: models.AnsibleJobStatusSuccessful, CreatedAt: at, FinishedAt: &at, SliceGroupID: &group, SliceNumber: 1, SliceCount: 3,
	}
	f.create(t, relaunch, func() { f.db.Delete(&models.AnsibleJob{}, "id = ?", relaunch.ID) })
	if runs := slicedRuns(); len(runs) != 2 || runs[0]["id"] != first.String() || runs[0]["job-count"] != float64(4) {
		t.Errorf("a relaunched slice 1 gave %v, want it counted in its launch", runs)
	}
	// Deleting slice 1 leaves the launch, headed by its earliest remaining job.
	if err := f.db.Delete(&models.AnsibleJob{}, "id = ?", first).Error; err != nil {
		t.Fatal(err)
	}
	if runs := slicedRuns(); len(runs) != 2 || runs[0]["id"] == first.String() || runs[0]["status"] != "failed" || runs[0]["job-count"] != float64(3) {
		t.Errorf("a launch without its slice 1 gave %v, want its three remaining jobs", runs)
	}

	reader := f.templateReader(t)
	for _, path := range []string{
		"/ansible/job-templates/" + sliced.ID.String(),
		"/projects/" + f.project.ID.String() + "/ansible/job-templates",
		"/organizations/" + f.org.Name + "/ansible/job-templates",
	} {
		code, body := f.get(t, path, reader)
		if code != http.StatusOK {
			t.Fatalf("GET %s as a template reader answered %d", path, code)
		}
		resources := []any{body["data"]}
		if list, ok := body["data"].([]any); ok {
			resources = list
		}
		for _, r := range resources {
			res, _ := r.(map[string]any)
			if runs := recentRuns(t, res); runs != nil {
				t.Errorf("GET %s shows a template reader without job read the runs %v", path, runs)
			}
		}
	}
}

// projectReader is a member of the organization whose team holds access on the fixture's project.
func (f *playbookDetailFixture) projectReader(t *testing.T, name, level string) uuid.UUID {
	t.Helper()
	user := &models.User{ID: uuid.New(), ZitadelSubject: "pbdetail-" + name + "-" + f.sfx, Email: "pbdetail-" + name + "-" + f.sfx + "@test.local"}
	f.create(t, user, func() { f.db.Delete(&models.User{}, "id = ?", user.ID) })
	member := &models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: user.ID}
	f.create(t, member, func() { f.db.Delete(&models.OrganizationMember{}, "id = ?", member.ID) })
	team := &models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: name}
	f.create(t, team, func() { f.db.Delete(&models.Team{}, "id = ?", team.ID) })
	tm := &models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID}
	f.create(t, tm, func() { f.db.Delete(&models.TeamMember{}, "id = ?", tm.ID) })
	access := &models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: f.project.ID, Access: &level}
	f.create(t, access, func() { f.db.Delete(&models.TeamProjectAccess{}, "id = ?", access.ID) })
	return user.ID
}

// rbacTables are the tables a permission check reads.
var rbacTables = []string{
	"projects", "organizations", "workspaces", "organization_members", "teams", "team_members",
	"team_organization_accesses", "team_project_accesses", "team_workspace_accesses",
}

// TestPlaybookDetailRecentRunsCostOneQuery (AC-13 of the playbook detail redesign, AC-01 of
// rbac-lookup-reuse): a template list page reads every template's runs in one query, whatever the
// page holds; showing them costs that one statement and no repeated permission lookup; and that
// query can use the template index.
func TestPlaybookDetailRecentRunsCostOneQuery(t *testing.T) {
	f := setupPlaybookDetail(t)
	f.templateRoutes()
	at := time.Now().Add(-time.Hour)
	jobReader := f.projectReader(t, "job-reader", "read")
	templateReader := f.templateReader(t)
	// tables lists the table of every statement one list request runs, through every GORM path
	// that runs one: Query, Row (which Raw(...).Scan uses) and Raw.
	tables := func(user uuid.UUID) []string {
		var seen []string
		name := "test:count-" + uuid.NewString()
		record := func(tx *gorm.DB) {
			table := tx.Statement.Table
			if table == "" && strings.Contains(tx.Statement.SQL.String(), "FROM ansible_jobs") {
				table = "ansible_jobs"
			}
			seen = append(seen, table)
		}
		if err := f.db.Callback().Query().After("gorm:query").Register(name, record); err != nil {
			t.Fatal(err)
		}
		if err := f.db.Callback().Row().After("gorm:row").Register(name, record); err != nil {
			t.Fatal(err)
		}
		if err := f.db.Callback().Raw().After("gorm:raw").Register(name, record); err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = f.db.Callback().Query().Remove(name)
			_ = f.db.Callback().Row().Remove(name)
			_ = f.db.Callback().Raw().Remove(name)
		}()
		if code, _ := f.get(t, "/projects/"+f.project.ID.String()+"/ansible/job-templates", user); code != http.StatusOK {
			t.Fatalf("listing the templates answered %d", code)
		}
		return seen
	}
	count := func(seen []string, table string) int {
		n := 0
		for _, s := range seen {
			if s == table {
				n++
			}
		}
		return n
	}
	judge := func(label string) {
		withJobs, withoutJobs := tables(jobReader), tables(templateReader)
		if len(withJobs)-len(withoutJobs) != 1 || count(withJobs, "ansible_jobs")-count(withoutJobs, "ansible_jobs") != 1 {
			t.Errorf("%s: a job reader's list ran %d statements, a template-only reader's %d: showing the runs must cost one ansible_jobs statement\njob reader: %v\ntemplate reader: %v",
				label, len(withJobs), len(withoutJobs), withJobs, withoutJobs)
		}
		for _, seen := range [][]string{withJobs, withoutJobs} {
			for _, table := range rbacTables {
				if n := count(seen, table); n > 1 {
					t.Errorf("%s: one list request read %s %d times: %v", label, table, n, seen)
				}
			}
			if n := count(seen, "users"); n != 1 {
				t.Errorf("%s: one list request read users %d times, want once: %v", label, n, seen)
			}
		}
	}
	one := f.template(t, "one")
	f.job(t, one, models.AnsibleJobStatusSuccessful, at, nil)
	judge("one template")
	withOne := len(tables(jobReader))
	two := f.template(t, "two")
	f.job(t, two, models.AnsibleJobStatusFailed, at, nil)
	judge("two templates")
	if withTwo := len(tables(jobReader)); withTwo != withOne {
		t.Errorf("a list of two templates made %d queries, one template %d: the runs must cost one query per page", withTwo, withOne)
	}

	var plan []string
	err := f.db.Transaction(func(tx *gorm.DB) error {
		// Sorting is off too: with the statistics of a nearly empty table, reading another index and
		// sorting costs the planner as little as the ordered walk.
		if err := tx.Exec("SET LOCAL enable_seqscan = off; SET LOCAL enable_sort = off").Error; err != nil {
			return err
		}
		return tx.Raw("EXPLAIN "+repository.RecentTemplateRunsSQL, repository.UUIDArrayLiteral([]uuid.UUID{one.ID, two.ID}), 8).Scan(&plan).Error
	})
	if err != nil {
		t.Fatal(err)
	}
	// An ordered walk of the index, which stops at the limit, not a bitmap read of every job.
	if !strings.Contains(strings.Join(plan, "\n"), "Index Scan using idx_ansible_jobs_template_created") {
		t.Errorf("the run-history query does not walk idx_ansible_jobs_template_created in order:\n%s", strings.Join(plan, "\n"))
	}
}
