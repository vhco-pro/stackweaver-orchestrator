// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type workspaceSearchResponse struct {
	Data []struct {
		ID         string
		Attributes struct {
			LatestChangeAt time.Time `json:"latest-change-at"`
		}
		Relationships struct {
			CurrentRun struct{ Data struct{ ID string } } `json:"current-run"`
		}
	}
	Included []struct {
		ID, Type   string
		Attributes struct{ Name string }
	}
	Meta struct {
		FleetSearch bool                              `json:"fleet-search"`
		Counts      *repository.WorkspaceSearchCounts `json:"status-group-counts"`
		Pagination  struct {
			Page  int  `json:"current-page"`
			Next  *int `json:"next-page"`
			Total int  `json:"total-count"`
		}
	}
}

func readWorkspaceSearch(t *testing.T, rec *httptest.ResponseRecorder) workspaceSearchResponse {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("list returned %d: %s", rec.Code, rec.Body)
	}
	var doc workspaceSearchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func workspaceSearchPages(t *testing.T, get func(string) *httptest.ResponseRecorder, query url.Values, size int, want []string, check func(workspaceSearchResponse)) {
	t.Helper()
	var got []string
	query = cloneWorkspaceQuery(query)
	query.Set("page[size]", strconv.Itoa(size))
	for page := 1; ; page++ {
		query.Set("page[number]", strconv.Itoa(page))
		doc := readWorkspaceSearch(t, get(query.Encode()))
		if doc.Meta.Pagination.Total != len(want) {
			t.Fatalf("total on page %d = %d, want %d", page, doc.Meta.Pagination.Total, len(want))
		}
		if check != nil {
			check(doc)
		}
		for _, ws := range doc.Data {
			got = append(got, ws.ID)
		}
		if doc.Meta.Pagination.Next == nil {
			break
		}
		if *doc.Meta.Pagination.Next != page+1 || len(got) != page*size || len(got) >= len(want) {
			t.Fatalf("next page %d after page %d and %d rows", *doc.Meta.Pagination.Next, page, len(got))
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("workspace IDs = %v, want %v", got, want)
	}
}

func cloneWorkspaceQuery(query url.Values) url.Values {
	copy := make(url.Values, len(query))
	for k, v := range query {
		copy[k] = slices.Clone(v)
	}
	return copy
}

type workspaceListFixture struct {
	db     *gorm.DB
	org    *models.Organization
	router http.Handler
	token  string
}

func (f workspaceListFixture) get(t *testing.T, query string) *httptest.ResponseRecorder {
	t.Helper()
	return workspaceSearchGet(t, f.router, "/api/v2/organizations/"+f.org.Name+"/workspaces?"+query, f.token)
}

func newWorkspaceListFixture(t *testing.T) workspaceListFixture {
	t.Helper()
	db := openWorkspaceSearchDB(t)
	suffix := uuid.NewString()[:8]
	org := &models.Organization{Name: "fleet-list-" + suffix}
	owner := &models.User{ZitadelSubject: org.Name, Email: org.Name + "@test.local"}
	createWorkspaceSearchRow(t, db, org)
	createWorkspaceSearchRow(t, db, owner)
	createWorkspaceSearchRow(t, db, &models.OrganizationMember{OrganizationID: org.ID, UserID: owner.ID})
	team := &models.Team{OrganizationID: org.ID, Name: "owners"}
	createWorkspaceSearchRow(t, db, team)
	createWorkspaceSearchRow(t, db, &models.TeamMember{TeamID: team.ID, UserID: owner.ID})
	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db),
		repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	key, secret, err := keys.CreateUserToken(owner.ID, "fleet-search", nil)
	token := workspaceSearchToken(t, db, key, secret, err)
	router := workspaceSearchRouter(t, db, keys)
	return workspaceListFixture{db: db, org: org, router: router, token: token}
}

func TestWorkspaceSearch_FindsBeyondTheFirstPage(t *testing.T) {
	f := newWorkspaceListFixture(t)
	db, org := f.db, f.org
	get := func(query string) *httptest.ResponseRecorder { return f.get(t, query) }
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(seconds int) time.Time { return start.Add(time.Duration(seconds) * time.Second) }
	var projects [3]models.Project
	for i := range projects {
		projects[i] = models.Project{OrganizationID: org.ID, Name: fmt.Sprintf("project-%d", i)}
		createWorkspaceSearchRow(t, db, &projects[i])
	}
	var all, inProject []string
	tail := []*models.Workspace{
		{Name: "alpha-tail", CreatedAt: at(125), UpdatedAt: at(166), Description: "Description needle"},
		{Name: "alpha-tail-end", CreatedAt: at(125), UpdatedAt: at(167), VCSRepository: "org/Repository-Needle"},
		{Name: "pre-alpha-tail", CreatedAt: at(127), UpdatedAt: at(165)},
		{Name: "pct%", CreatedAt: at(128)},
		{Name: "under_", CreatedAt: at(129)},
	}
	idPrefix := "ws-" + uuid.NewString()[:8]
	for i := range 130 {
		ws := &models.Workspace{Name: fmt.Sprintf("fleet-%03d", i), CreatedAt: at(i)}
		if i >= 125 {
			ws = tail[i-125]
		}
		ws.ID = fmt.Sprintf("%s%08d", idPrefix, i)
		ws.ProjectID = projects[i%len(projects)].ID
		createWorkspaceSearchRow(t, db, ws)
		all = append(all, ws.ID)
		if ws.ProjectID == projects[0].ID {
			inProject = append(inProject, ws.ID)
		}
	}
	for i, status := range []models.RunStatus{models.RunStatusPlanned, models.RunStatusErrored, models.RunStatusPending} {
		createWorkspaceSearchRow(t, db, &models.Run{
			WorkspaceID: tail[i].ID, Status: status, Operation: models.RunOperationPlanAndApply, CreatedAt: at(130),
		})
	}
	for _, version := range []*models.StateVersion{
		{WorkspaceID: tail[0].ID, Version: 1, CreatedAt: at(163)},
		{WorkspaceID: tail[0].ID, Version: 2, CreatedAt: at(162)},
		{WorkspaceID: tail[1].ID, Version: 1, CreatedAt: at(161)},
	} {
		createWorkspaceSearchRow(t, db, version)
	}
	createWorkspaceSearchRow(t, db, &models.TagBinding{WorkspaceID: &tail[1].ID, Key: "tail", Value: "yes"})

	a, b, c := tail[0].ID, tail[1].ID, tail[2].ID
	changeAt := map[string]time.Time{a: at(162), b: at(161), c: at(127)}
	checkTimes := func(t *testing.T, doc workspaceSearchResponse) {
		t.Helper()
		for _, ws := range doc.Data {
			if want := changeAt[ws.ID]; !ws.Attributes.LatestChangeAt.Equal(want) {
				t.Errorf("row %s latest-change-at = %v, want %v", ws.ID, ws.Attributes.LatestChangeAt, want)
			}
		}
	}
	for _, tc := range []struct {
		name, query string
		want        []string
	}{
		{"name beyond first page", "search[name]=ALPHA-TAIL", []string{a, b, c}},
		{"description", "q=description+NEEDLE", []string{a}},
		{"repository", "q=repository-needle", []string{b}},
		{"percent", "search[name]=%25", []string{tail[3].ID}},
		{"underscore", "search[name]=_", []string{tail[4].ID}},
		{"wildcard exact", "search[wildcard-name]=ALPHA-TAIL", []string{a}},
		{"wildcard prefix", "search[wildcard-name]=alpha-tail*", []string{a, b}},
		{"wildcard suffix", "search[wildcard-name]=*alpha-tail", []string{a, c}},
		{"wildcard contains", "search[wildcard-name]=*alpha-tail*", []string{a, b, c}},
		{"project across pages", "filter[project][id]=" + projects[0].ID.String(), inProject},
		{"missing project", "filter[project][id]=" + uuid.NewString(), nil},
		{"run statuses", "filter[current-run][status]=planned,pending", []string{a, c}},
		{"status group", "filter[status-group]=on_hold", []string{c}},
		{"tag", "filter[tagged][0][key]=tail&filter[tagged][0][value]=yes", []string{b}},
		{"tag key", "filter[tagged][0][key]=tail", []string{b}},
		{"name asc", "search[name]=alpha-tail&sort=name", []string{a, b, c}},
		{"name desc", "search[name]=alpha-tail&sort=-name", []string{c, b, a}},
		{"run asc", "sort=current-run.created-at", append([]string{a, b, c}, slices.Delete(slices.Clone(all), 125, 128)...)},
		{"run desc", "sort=-current-run.created-at", append([]string{a, b, c}, slices.Delete(slices.Clone(all), 125, 128)...)},
		{"change asc", "search[name]=alpha-tail&sort=latest-change-at", []string{c, b, a}},
		{"change desc", "search[name]=alpha-tail&sort=-latest-change-at", []string{a, b, c}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query, err := url.ParseQuery(tc.query)
			if err != nil {
				t.Fatal(err)
			}
			workspaceSearchPages(t, get, query, 20, tc.want, func(doc workspaceSearchResponse) {
				if tc.name == "change asc" || tc.name == "change desc" {
					checkTimes(t, doc)
				}
			})
		})
	}
	t.Run("paging normalization", func(t *testing.T) {
		doc := readWorkspaceSearch(t, get("page[size]=1000&page[number]=0"))
		if doc.Meta.Pagination.Page != 1 || doc.Meta.Pagination.Next == nil || *doc.Meta.Pagination.Next != 2 || len(doc.Data) != 100 || doc.Meta.Pagination.Total != 130 {
			t.Fatalf("normalized page has %d rows and pagination %+v", len(doc.Data), doc.Meta.Pagination)
		}
	})
	for _, query := range []string{"filter[current-run][status]=unknown", "filter[status-group]=unknown", "sort=unknown", "search[wildcard-name]=a*b"} {
		t.Run(query, func(t *testing.T) {
			if rec := get(query); rec.Code != http.StatusBadRequest {
				t.Errorf("invalid parameter returned %d, want 400", rec.Code)
			}
		})
	}
	t.Run("capability signal and project include", func(t *testing.T) {
		doc := readWorkspaceSearch(t, get("q=&include=project,effective_tag_bindings"))
		if !doc.Meta.FleetSearch || doc.Meta.Counts != nil {
			t.Errorf("q alone returned signal %v and counts %v", doc.Meta.FleetSearch, doc.Meta.Counts)
		}
		got := make(map[string]string)
		for _, item := range doc.Included {
			if item.Type == "projects" {
				if _, exists := got[item.ID]; exists {
					t.Errorf("included project %s twice", item.ID)
				}
				got[item.ID] = item.Attributes.Name
			}
		}
		for _, p := range projects {
			if got[p.ID.String()] != p.Name {
				t.Errorf("included project %s = %q, want %q", p.ID, got[p.ID.String()], p.Name)
			}
		}
	})
}

func TestWorkspaceSearch_StatusGroupCounts(t *testing.T) {
	f := newWorkspaceListFixture(t)
	db, org := f.db, f.org
	get := func(query string) *httptest.ResponseRecorder { return f.get(t, query) }
	project := &models.Project{OrganizationID: org.ID, Name: "statuses"}
	createWorkspaceSearchRow(t, db, project)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	suffix := uuid.NewString()[:8]
	members := make(map[string][]string)
	current := make(map[string]string)
	for i, fixture := range []struct {
		name, group string
		status      models.RunStatus
	}{
		{"target-confirmable", "needs_attention", models.RunStatusPlanned},
		{"post-plan", "needs_attention", models.RunStatusPostPlanCompleted},
		{"target-pending", "on_hold", models.RunStatusPending},
		{"pre-plan-complete", "on_hold", models.RunStatusPrePlanCompleted},
		{"target-error", "errored", models.RunStatusErrored},
		{"planning", "running", models.RunStatusPlanning},
		{"applying", "running", models.RunStatusApplying},
		{"pre-plan-running", "running", models.RunStatusPrePlanRunning},
		{"post-plan-running", "running", models.RunStatusPostPlanRunning},
		{"pre-apply-running", "running", models.RunStatusPreApplyRunning},
		{"post-apply-running", "running", models.RunStatusPostApplyRunning},
		{"post-apply-complete", "running", models.RunStatusPostApplyCompleted},
		{"applied-after-error", "success", models.RunStatusApplied},
		{"finished-plan", "success", models.RunStatusPlannedAndFinished},
		{"plan-only", "success", models.RunStatusPlanned},
		{"speculative", "success", models.RunStatusPlanned},
		{"tied-error", "errored", models.RunStatusErrored},
		{"target-no-run", "", ""},
	} {
		ws := &models.Workspace{ProjectID: project.ID, Name: fixture.name, CreatedAt: start.Add(time.Duration(i) * time.Second)}
		createWorkspaceSearchRow(t, db, ws)
		if fixture.status == "" {
			continue
		}
		run := &models.Run{
			ID: fmt.Sprintf("run-%s%06dz", suffix, i), WorkspaceID: ws.ID,
			Status: fixture.status, Operation: models.RunOperationPlanAndApply, CreatedAt: start.Add(time.Hour),
		}
		switch fixture.name {
		case "plan-only":
			run.Operation = models.RunOperationPlanOnly
		case "speculative":
			version := &models.ConfigurationVersion{WorkspaceID: ws.ID, Speculative: true}
			createWorkspaceSearchRow(t, db, version)
			run.ConfigurationVersionID = &version.ID
		case "applied-after-error":
			createWorkspaceSearchRow(t, db, &models.Run{
				WorkspaceID: ws.ID, Status: models.RunStatusErrored, Operation: run.Operation, CreatedAt: start,
			})
		case "target-confirmable":
			createWorkspaceSearchRow(t, db, &models.Run{
				WorkspaceID: ws.ID, Status: models.RunStatusPending, Operation: run.Operation, CreatedAt: run.CreatedAt.Add(time.Minute),
			})
		case "tied-error":
			createWorkspaceSearchRow(t, db, &models.Run{
				ID: fmt.Sprintf("run-%s%06da", suffix, i), WorkspaceID: ws.ID,
				Status: models.RunStatusApplied, Operation: run.Operation, CreatedAt: run.CreatedAt,
			})
		}
		createWorkspaceSearchRow(t, db, run)
		members[fixture.group] = append(members[fixture.group], ws.ID)
		current[ws.ID] = run.ID
	}
	want := repository.WorkspaceSearchCounts{All: 18, NeedsAttention: 2, OnHold: 2, Errored: 2, Running: 7, Success: 4}
	checkCounts := func(t *testing.T, doc workspaceSearchResponse, want repository.WorkspaceSearchCounts) {
		t.Helper()
		if !doc.Meta.FleetSearch || doc.Meta.Counts == nil || *doc.Meta.Counts != want {
			t.Errorf("signal = %v, counts = %+v, want true and %+v", doc.Meta.FleetSearch, doc.Meta.Counts, want)
		}
	}
	t.Run("counts", func(t *testing.T) {
		checkCounts(t, readWorkspaceSearch(t, get("status-group-counts=true")), want)
	})
	t.Run("counts with text filter", func(t *testing.T) {
		doc := readWorkspaceSearch(t, get("q=target&status-group-counts=true"))
		checkCounts(t, doc, repository.WorkspaceSearchCounts{All: 4, NeedsAttention: 1, OnHold: 1, Errored: 1})
	})
	for _, group := range []string{"needs_attention", "on_hold", "errored", "running", "success"} {
		t.Run(group, func(t *testing.T) {
			query := url.Values{"filter[status-group]": {group}, "status-group-counts": {"true"}}
			workspaceSearchPages(t, get, query, 5, members[group], func(doc workspaceSearchResponse) {
				checkCounts(t, doc, want)
				for _, ws := range doc.Data {
					if got := ws.Relationships.CurrentRun.Data.ID; got != current[ws.ID] {
						t.Errorf("workspace %s renders run %s, want %s", ws.ID, got, current[ws.ID])
					}
				}
			})
		})
	}
}

func TestWorkspaceSearch_OneView(t *testing.T) {
	f := newWorkspaceListFixture(t)
	db, org := f.db, f.org
	get := func(query string) *httptest.ResponseRecorder { return f.get(t, query) }
	project := &models.Project{OrganizationID: org.ID, Name: "snapshot"}
	createWorkspaceSearchRow(t, db, project)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	first := &models.Workspace{ProjectID: project.ID, Name: "first", CreatedAt: start}
	second := &models.Workspace{ProjectID: project.ID, Name: "second", CreatedAt: start.Add(time.Minute)}
	createWorkspaceSearchRow(t, db, first)
	createWorkspaceSearchRow(t, db, second)
	oldRun := &models.Run{WorkspaceID: first.ID, Status: models.RunStatusPending, CreatedAt: start}
	createWorkspaceSearchRow(t, db, oldRun)
	createWorkspaceSearchRow(t, db, &models.TagBinding{WorkspaceID: &first.ID, Key: "env", Value: "prod"})
	tag := &models.TagBinding{WorkspaceID: &second.ID, Key: "env", Value: "prod"}
	createWorkspaceSearchRow(t, db, tag)

	// Commit on a separate connection after Search has counted the matches and
	// before it reads the page. A different view would see the tag and run changes.
	newRun := &models.Run{WorkspaceID: first.ID, Status: models.RunStatusErrored, CreatedAt: start.Add(time.Hour)}
	changed := false
	const hook = "workspace_search_test:change_after_total"
	if err := db.Callback().Query().After("gorm:query").Register(hook, func(query *gorm.DB) {
		if changed || query.Error != nil || query.Statement.Table != "workspaces" ||
			!strings.HasPrefix(query.Statement.SQL.String(), `SELECT count(*) FROM "workspaces"`) {
			return
		}
		changed = true
		if err := db.Transaction(func(writer *gorm.DB) error {
			if err := writer.Create(newRun).Error; err != nil {
				return err
			}
			return writer.Model(tag).Update("value", "dev").Error
		}); err != nil {
			t.Errorf("committing workspace changes: %v", err)
			_ = query.AddError(err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if newRun.ID != "" {
			if err := db.Delete(newRun).Error; err != nil {
				t.Errorf("removing newer run: %v", err)
			}
		}
		if err := db.Callback().Query().Remove(hook); err != nil {
			t.Errorf("removing workspace search callback: %v", err)
		}
	})

	check := func(doc workspaceSearchResponse, ids []string, want repository.WorkspaceSearchCounts, run string) {
		t.Helper()
		if doc.Meta.Pagination.Total != len(ids) || doc.Meta.Pagination.Next != nil ||
			doc.Meta.Counts == nil || *doc.Meta.Counts != want {
			t.Errorf("pagination = %+v, counts = %+v, want %d matches and %+v", doc.Meta.Pagination, doc.Meta.Counts, len(ids), want)
		}
		var listed []string
		for i, row := range doc.Data {
			listed = append(listed, row.ID)
			if i == 0 && row.Relationships.CurrentRun.Data.ID != run {
				t.Errorf("latest run on the first row = %s, want %s", row.Relationships.CurrentRun.Data.ID, run)
			}
		}
		if !slices.Equal(listed, ids) {
			t.Errorf("workspace IDs = %v, want %v", listed, ids)
		}
	}
	query := "page[size]=2&status-group-counts=true&filter[tagged][0][key]=env&filter[tagged][0][value]=prod"
	doc := readWorkspaceSearch(t, get(query))
	if !changed {
		t.Fatal("the hook between the total and the page did not run")
	}
	check(doc, []string{first.ID, second.ID}, repository.WorkspaceSearchCounts{All: 2, OnHold: 1}, oldRun.ID)
	check(readWorkspaceSearch(t, get(query)), []string{first.ID}, repository.WorkspaceSearchCounts{All: 1, Errored: 1}, newRun.ID)
}

type effectiveTagValue struct {
	ID, Type   string
	Attributes struct {
		Key, Value string
		Count      int `json:"workspace-count"`
	}
}

func readEffectiveTagValues(t *testing.T, rec *httptest.ResponseRecorder) ([]effectiveTagValue, int, *int) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("tag values returned %d, want 200: %s", rec.Code, rec.Body)
	}
	var doc struct {
		Data []effectiveTagValue
		Meta struct {
			Pagination struct {
				Total int  `json:"total-count"`
				Next  *int `json:"next-page"`
			}
		}
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Data == nil {
		t.Error("tag values data is null")
	}
	return doc.Data, doc.Meta.Pagination.Total, doc.Meta.Pagination.Next
}

func TestWorkspaceSearch_EffectiveTags(t *testing.T) {
	f := newWorkspaceListFixture(t)
	project := &models.Project{OrganizationID: f.org.ID, Name: "inherited"}
	createWorkspaceSearchRow(t, f.db, project)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a := &models.Workspace{ProjectID: project.ID, Name: "a", CreatedAt: start, TagNames: `["owner","owner","env"]`}
	b := &models.Workspace{ProjectID: project.ID, Name: "b", CreatedAt: start.Add(time.Minute), TagNames: `["owner","env"]`}
	c := &models.Workspace{ProjectID: project.ID, Name: "c", CreatedAt: start.Add(2 * time.Minute), TagNames: `["owner","owner"]`}
	for _, ws := range []*models.Workspace{a, b, c} {
		createWorkspaceSearchRow(t, f.db, ws)
	}
	for _, tag := range []*models.TagBinding{
		{ProjectID: &project.ID, Key: "env", Value: "prod"},
		{WorkspaceID: &b.ID, Key: "env", Value: "dev"},
		{WorkspaceID: &c.ID, Key: "team", Value: "x"},
		{WorkspaceID: &a.ID, Key: "a=b", Value: "c"},
		{WorkspaceID: &b.ID, Key: "a", Value: "b=c"},
		{WorkspaceID: &a.ID, Key: "owner"},
		{WorkspaceID: &b.ID, Key: "owner", Value: "platform"},
	} {
		createWorkspaceSearchRow(t, f.db, tag)
	}
	getValues := func(t *testing.T, query string) ([]effectiveTagValue, int, *int) {
		t.Helper()
		return readEffectiveTagValues(t, workspaceSearchGet(t, f.router,
			"/api/v2/organizations/"+f.org.Name+"/workspace-tag-values?"+query, f.token))
	}
	t.Run("values and paging", func(t *testing.T) {
		values, total, next := getValues(t, "page[size]=4")
		if total != 7 || next == nil || *next != 2 || len(values) != 4 {
			t.Fatalf("page 1 returned %d values, total %d, next %v", len(values), total, next)
		}
		remaining, total, next := getValues(t, "page[size]=4&page[number]=2")
		if total != 7 || next != nil || len(remaining) != 3 {
			t.Fatalf("page 2 returned %d values, total %d, next %v", len(remaining), total, next)
		}
		want := []struct {
			key, value   string
			count        int
			workspaceIDs []string
		}{
			{"a", "b=c", 1, []string{b.ID}},
			{"a=b", "c", 1, []string{a.ID}},
			{"env", "dev", 1, nil},
			{"env", "prod", 2, nil},
			{"owner", "", 2, []string{a.ID, c.ID}},
			{"owner", "platform", 1, []string{b.ID}},
			{"team", "x", 1, nil},
		}
		ids := make(map[string]bool)
		for i, item := range append(values, remaining...) {
			if item.Type != "workspace-tag-values" || item.Attributes.Key != want[i].key ||
				item.Attributes.Value != want[i].value || item.Attributes.Count != want[i].count {
				t.Errorf("value %d = %+v, want %+v", i, item, want[i])
			}
			if ids[item.ID] {
				t.Errorf("duplicate tag value ID %q", item.ID)
			}
			ids[item.ID] = true
			keyPart, valuePart, ok := strings.Cut(item.ID, "=")
			key, keyErr := url.PathUnescape(keyPart)
			value, valueErr := url.PathUnescape(valuePart)
			if !ok || keyErr != nil || valueErr != nil || key != want[i].key || value != want[i].value {
				t.Fatalf("tag ID %q does not decode to %q and %q", item.ID, want[i].key, want[i].value)
			}
			if wantIDs := want[i].workspaceIDs; len(wantIDs) > 0 {
				query := url.Values{
					"filter[tagged][0][key]": {key}, "filter[tagged][0][value]": {value}, "status-group-counts": {"true"},
				}
				if value == "" {
					query.Set("filter[tagged][0][match-empty]", "true")
				}
				workspaceSearchPages(t, func(q string) *httptest.ResponseRecorder { return f.get(t, q) }, query, 20, wantIDs, func(doc workspaceSearchResponse) {
					if counts := doc.Meta.Counts; counts == nil || counts.All != int64(item.Attributes.Count) {
						t.Errorf("facet counts = %+v, want All = %d for tag %q", counts, item.Attributes.Count, item.ID)
					}
				})
			}
		}
	})
	t.Run("search key and value", func(t *testing.T) {
		for _, query := range []string{"q=ENV", "q=PROD"} {
			items, total, _ := getValues(t, query)
			want := 2
			if query == "q=PROD" {
				want = 1
			}
			if total != want || len(items) != want || items[want-1].Attributes.Value != "prod" {
				t.Errorf("%s returned %d values and total %d, want %d values including prod", query, len(items), total, want)
			}
		}
	})
	for _, tc := range []struct {
		query string
		want  []string
	}{
		{"filter[tagged][0][key]=env&filter[tagged][0][value]=prod", []string{a.ID, c.ID}},
		{"filter[tagged][0][key]=env", []string{a.ID, b.ID, c.ID}},
		{"filter[tagged][0][key]=owner&filter[tagged][0][value]=", []string{a.ID, b.ID, c.ID}},
		{"search[tags]=env", []string{a.ID, b.ID, c.ID}},
		{"search[exclude-tags]=team", []string{a.ID, b.ID}},
	} {
		t.Run(tc.query, func(t *testing.T) {
			query, err := url.ParseQuery(tc.query)
			if err != nil {
				t.Fatal(err)
			}
			workspaceSearchPages(t, func(q string) *httptest.ResponseRecorder { return f.get(t, q) }, query, 20, tc.want, nil)
		})
	}
}
