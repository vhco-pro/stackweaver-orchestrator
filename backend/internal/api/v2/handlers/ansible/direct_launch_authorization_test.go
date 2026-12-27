// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Who may launch a job without a template (#1438), through the authentication, the org wall and the
// handler the server mounts, with real API keys:
//
//   - the launch is authorized in the project of the playbook it names: job template write and job
//     execute there, read of the playbook and of the inventory, and credential use when it names
//     credentials;
//   - a playbook or an inventory the caller may not read answers like one that does not exist;
//   - the job runs in the playbook's project, and a `project` that names another one is refused;
//   - a pool the project may not use answers like a pool that does not exist.
//
// Every refusal stores no job and no work item. An allowed launch of the same playbook and inventory
// stores a job and two work items, the playbook's capture and the inventory's update-on-launch sync,
// so the counts after a refusal can fail.
//
// Gated behind `integration`, and fails without $TEST_DATABASE_URL. Cleanup is row-scoped. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run 'TestDirectLaunch'

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// directLaunchFixture is an organization with two projects, P and the older Q, that each hold a
// playbook and an inventory, a credential of P, and a second organization with a playbook and an
// inventory of its own. The playbooks have a repository and no snapshot, and the inventories of the
// first organization a source that syncs on launch. owner belongs to the first organization's owners team.
type directLaunchFixture struct {
	router *gin.Engine
	db     *gorm.DB
	keys   *apikey.Service
	sfx    string

	org      *models.Organization
	owner    *models.User
	p, q     *models.Project
	projects []uuid.UUID

	playbookP, playbookQ, inventoryP, inventoryQ, credentialP string
	foreignPlaybook, foreignInventory                         string
}

func setupDirectLaunch(t *testing.T) *directLaunchFixture {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Fatal("TEST_DATABASE_URL is required: these tests are the proof of who may launch directly")
	}
	db, err := dbtest.Open(t, dbURL, &gorm.Config{})
	if err != nil {
		t.Fatalf("connecting to the test database: %v", err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("migrating the tables: %v", err)
	}
	sfx := uuid.NewString()[:8]

	orgA := &models.Organization{ID: uuid.New(), Name: "dlaunch-a-" + sfx}
	orgB := &models.Organization{ID: uuid.New(), Name: "dlaunch-b-" + sfx}
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "dlaunch-own-" + sfx, Email: "dlaunch-own-" + sfx + "@test.local"}
	owners := &models.Team{ID: uuid.New(), OrganizationID: orgA.ID, Name: "owners"}
	// Q is the organization's first project: the order of ListByOrganization is created_at, id.
	projQ := &models.Project{ID: uuid.New(), OrganizationID: orgA.ID, Name: "dlaunch-q-" + sfx, CreatedAt: time.Now().Add(-time.Hour)}
	projP := &models.Project{ID: uuid.New(), OrganizationID: orgA.ID, Name: "dlaunch-p-" + sfx}
	projB := &models.Project{ID: uuid.New(), OrganizationID: orgB.ID, Name: "dlaunch-b-" + sfx}

	inventory := func(org uuid.UUID, project *uuid.UUID, name string) *models.AnsibleInventory {
		return &models.AnsibleInventory{ID: uuid.New(), OrganizationID: org, ProjectID: project, Name: name + sfx, Type: models.InventoryTypeStatic}
	}
	connection := func(org uuid.UUID) *models.VCSConnection {
		return &models.VCSConnection{ID: uuid.New(), OrganizationID: org, Provider: models.VCSProviderGitHub, InstallationID: "4242", AccountName: "dlaunch-" + uuid.NewString()[:8]}
	}
	connA, connB := connection(orgA.ID), connection(orgB.ID)
	playbook := func(project, conn uuid.UUID, name string) *models.AnsiblePlaybook {
		return &models.AnsiblePlaybook{
			ID: uuid.New(), ProjectID: project, Name: name + sfx, PlaybookPath: "site.yml", SourceMode: "cached",
			VCSConnectionID: &conn, VCSRepository: "acme/playbooks",
		}
	}
	pbP, pbQ, pbB := playbook(projP.ID, connA.ID, "dlaunch-pb-p-"), playbook(projQ.ID, connA.ID, "dlaunch-pb-q-"), playbook(projB.ID, connB.ID, "dlaunch-pb-b-")
	invP, invQ := inventory(orgA.ID, &projP.ID, "dlaunch-inv-p-"), inventory(orgA.ID, &projQ.ID, "dlaunch-inv-q-")
	invB := inventory(orgB.ID, &projB.ID, "dlaunch-inv-b-")
	source := func(inv *models.AnsibleInventory) *models.AnsibleInventorySource {
		return &models.AnsibleInventorySource{
			ID: uuid.New(), InventoryID: inv.ID, Name: "dlaunch-src-" + uuid.NewString()[:8], Type: models.InventorySourceTypeCustom,
			Enabled: true, UpdateOnLaunch: true, Status: models.InventorySourceStatusNeverSynced,
		}
	}
	credP := &models.AnsibleCredential{ID: uuid.New(), OrganizationID: orgA.ID, ProjectID: &projP.ID, Name: "dlaunch-ssh-" + sfx, Type: models.CredentialTypeSSH}

	orgIDs := []uuid.UUID{orgA.ID, orgB.ID}
	projectIDs := []uuid.UUID{projP.ID, projQ.ID, projB.ID}
	// Registered before the first row is written, so a seed that fails half way leaves nothing.
	t.Cleanup(func() {
		remove := func(what string, res *gorm.DB) {
			if res.Error != nil {
				t.Errorf("removing the %s: %v", what, res.Error)
			}
		}
		// The members are read before their rows go; the owner is named, in case seeding stopped early.
		users := []uuid.UUID{owner.ID}
		var members []uuid.UUID
		remove("members read", db.Model(&models.OrganizationMember{}).Where("organization_id IN ?", orgIDs).Pluck("user_id", &members))
		users = append(users, members...)

		// Children before parents, every statement scoped to this run's rows.
		teamIDs := db.Model(&models.Team{}).Select("id").Where("organization_id IN ?", orgIDs)
		jobIDs := db.Model(&models.AnsibleJob{}).Select("id").Where("project_id IN ?", projectIDs)
		inventoryIDs := db.Model(&models.AnsibleInventory{}).Select("id").Where("organization_id IN ?", orgIDs)
		remove("job credentials", db.Exec("DELETE FROM ansible_job_credentials WHERE ansible_job_id IN (?)", jobIDs))
		remove("work items", db.Where("organization_id IN ?", orgIDs).Delete(&models.WorkItem{}))
		remove("jobs", db.Where("project_id IN ?", projectIDs).Delete(&models.AnsibleJob{}))
		remove("playbooks", db.Where("project_id IN ?", projectIDs).Delete(&models.AnsiblePlaybook{}))
		remove("credentials", db.Where("organization_id IN ?", orgIDs).Delete(&models.AnsibleCredential{}))
		remove("inventory sources", db.Where("inventory_id IN (?)", inventoryIDs).Delete(&models.AnsibleInventorySource{}))
		remove("inventories", db.Where("organization_id IN ?", orgIDs).Delete(&models.AnsibleInventory{}))
		remove("VCS connections", db.Where("organization_id IN ?", orgIDs).Delete(&models.VCSConnection{}))
		remove("pool projects", db.Exec("DELETE FROM agent_pool_allowed_projects WHERE project_id IN ?", projectIDs))
		remove("pools", db.Where("organization_id IN ?", orgIDs).Delete(&models.AgentPool{}))
		remove("API keys", db.Where("organization_id IN ?", orgIDs).Delete(&models.APIKey{}))
		remove("organization access", db.Where("team_id IN (?)", teamIDs).Delete(&models.TeamOrganizationAccess{}))
		remove("project access", db.Where("team_id IN (?)", teamIDs).Delete(&models.TeamProjectAccess{}))
		remove("team members", db.Where("team_id IN (?)", teamIDs).Delete(&models.TeamMember{}))
		remove("teams", db.Where("organization_id IN ?", orgIDs).Delete(&models.Team{}))
		remove("projects", db.Where("id IN ?", projectIDs).Delete(&models.Project{}))
		remove("organization members", db.Where("organization_id IN ?", orgIDs).Delete(&models.OrganizationMember{}))
		remove("organizations", db.Where("id IN ?", orgIDs).Delete(&models.Organization{}))
		remove("users", db.Where("id IN ?", users).Delete(&models.User{}))
	})

	for _, row := range []any{
		orgA, orgB, owner, owners, projQ, projP, projB, connA, connB,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: orgA.ID, UserID: owner.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: owner.ID},
		pbP, pbQ, pbB, invP, invQ, invB, source(invP), source(invQ), credP,
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}

	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	teamRepo := repository.NewTeamRepository(db)
	templateRepo := repository.NewAnsibleJobTemplateRepository(db)
	keys := apikey.NewService(repository.NewAPIKeyRepository(db), orgRepo, projectRepo, teamRepo)
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(keys)
	rbacService := rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo)
	// No queue: a launch stores the job and dispatches nothing.
	jobService := ansiblesvc.NewJobService(repository.NewAnsibleJobRepository(db), repository.NewAnsiblePlaybookRepository(db),
		repository.NewAnsibleInventoryRepository(db), templateRepo, projectRepo, nil)
	jobService.SetOrganizationRepo(orgRepo)
	// As routes.SetupAnsibleRoutes wires them: a launch requests its captures and syncs.
	jobService.SetWorkItems(ansiblesvc.NewWorkItemService(db, nil))
	jobService.SetInventorySourceRepo(repository.NewAnsibleInventorySourceRepository(db))
	jobs := NewJobHandler(jobService, projectRepo, orgRepo, templateRepo, authService, rbacService)

	// The chain of /api/v2 in routes.SetupV2Routes: authentication, then the org wall.
	gin.SetMode(gin.TestMode)
	router := gin.New()
	v2 := router.Group("/api/v2")
	v2.Use(middleware.AuthMiddleware(authService))
	v2.Use(middleware.RBACLookupMemo())
	v2.Use(middleware.OrgResolutionWall(middleware.NewDBOrgResolver(db)))
	v2.POST("/organizations/:name/ansible/jobs", jobs.LaunchByOrganization)
	v2.GET("/organizations/:name/ansible/jobs", jobs.ListByOrganization)
	v2.GET("/projects/:id/ansible/jobs", jobs.ListByProject)
	v2.GET("/ansible/jobs/:id", jobs.Get)

	return &directLaunchFixture{
		router: router, db: db, keys: keys, sfx: sfx, org: orgA, owner: owner, p: projP, q: projQ,
		projects:  []uuid.UUID{projP.ID, projQ.ID},
		playbookP: pbP.ID.String(), playbookQ: pbQ.ID.String(),
		inventoryP: invP.ID.String(), inventoryQ: invQ.ID.String(), credentialP: credP.ID.String(),
		foreignPlaybook: pbB.ID.String(), foreignInventory: invB.ID.String(),
	}
}

// projectKey is a key of user scoped to one project at a level, as the API key endpoint mints it.
func (f *directLaunchFixture) projectKey(t *testing.T, user uuid.UUID, project *models.Project, level string) string {
	t.Helper()
	_, token, err := f.keys.CreateAPIKey(user, "dlaunch-"+uuid.NewString()[:8], []string{"project:" + project.ID.String() + ":" + level}, nil)
	if err != nil {
		t.Fatalf("minting a key scoped to project %s: %v", project.Name, err)
	}
	return token
}

// teamKey creates a team with the organization access and the project roles given, and mints its
// team token. A nil access gives the team no organization access.
func (f *directLaunchFixture) teamKey(t *testing.T, access *models.TeamOrganizationAccess, roles map[uuid.UUID]string) string {
	t.Helper()
	team := &models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "dlaunch-" + uuid.NewString()[:8]}
	if err := f.db.Create(team).Error; err != nil {
		t.Fatalf("seeding a team: %v", err)
	}
	if access != nil {
		row := *access
		row.ID, row.TeamID = uuid.New(), team.ID
		if err := f.db.Create(&row).Error; err != nil {
			t.Fatalf("seeding the team's organization access: %v", err)
		}
	}
	for project, role := range roles {
		if err := f.db.Create(&models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: project, Access: &role}).Error; err != nil {
			t.Fatalf("seeding the team's project role: %v", err)
		}
	}
	_, token, err := f.keys.CreateTeamToken(f.owner.ID, team.ID, f.org.ID, nil)
	if err != nil {
		t.Fatalf("minting a team token: %v", err)
	}
	return token
}

// member is a user of the organization who belongs to one team with the project roles given.
func (f *directLaunchFixture) member(t *testing.T, roles map[uuid.UUID]string) uuid.UUID {
	t.Helper()
	s := uuid.NewString()[:8]
	user := &models.User{ID: uuid.New(), ZitadelSubject: "dlaunch-mem-" + s, Email: "dlaunch-mem-" + s + "@test.local"}
	team := &models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "dlaunch-" + s}
	rows := []any{
		user, team,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: user.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID},
	}
	for project, role := range roles {
		rows = append(rows, &models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: project, Access: &role})
	}
	for _, row := range rows {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	return user.ID
}

// launchToggles is the organization access a direct launch needs and nothing more.
func launchToggles() *models.TeamOrganizationAccess {
	return &models.TeamOrganizationAccess{
		ManageAnsibleJobTemplates: true, ManageAnsibleJobs: true,
		ReadAnsiblePlaybooks: true, ReadAnsibleInventories: true, ReadAnsibleCredentials: true,
	}
}

// directLaunch is the relationships of a launch; an empty value leaves the relationship out.
type directLaunch struct {
	project, playbook, inventory, pool string
	credentials                        []string
}

// own is a launch of P's playbook against P's inventory with P's credential, naming no project.
func (f *directLaunchFixture) own() directLaunch {
	return directLaunch{playbook: f.playbookP, inventory: f.inventoryP, credentials: []string{f.credentialP}}
}

func (f *directLaunchFixture) launch(t *testing.T, token string, l directLaunch) (int, []byte) {
	t.Helper()
	toOne := map[string]string{"playbook": l.playbook, "inventory": l.inventory}
	if l.project != "" {
		toOne["project"] = l.project
	}
	if l.pool != "" {
		toOne["agent-pool"] = l.pool
	}
	return f.send(t, token, neighbourDocument(t, "ansible-jobs", map[string]any{"name": "dlaunch-" + uuid.NewString()[:8]}, toOne, l.credentials))
}

// send posts a launch document as it is.
func (f *directLaunchFixture) send(t *testing.T, token, body string) (int, []byte) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/organizations/"+f.org.Name+"/ansible/jobs", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/vnd.api+json")
	r.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, r)
	return rec.Code, rec.Body.Bytes()
}

// stored counts the jobs of the first organization's projects and the work items of the organization.
func (f *directLaunchFixture) stored(t *testing.T) [2]int64 {
	t.Helper()
	var n [2]int64
	if err := f.db.Model(&models.AnsibleJob{}).Where("project_id IN ?", f.projects).Count(&n[0]).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.WorkItem{}).Where("organization_id = ?", f.org.ID).Count(&n[1]).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

// assertRefused requires the status and the detail of a refusal, and that it stored nothing.
func (f *directLaunchFixture) assertRefused(t *testing.T, before [2]int64, code int, body []byte, wantCode int, wantDetail string) {
	t.Helper()
	if code != wantCode {
		t.Errorf("status %d %s, want %d", code, body, wantCode)
	} else if got := detail(t, body); got != wantDetail {
		t.Errorf("detail %q, want %q", got, wantDetail)
	}
	if after := f.stored(t); after != before {
		t.Errorf("the refused launch stored jobs and work items %v, had %v", after, before)
	}
}

// assertLaunched requires 201 and a stored job with the project, playbook, inventory and
// credentials given.
func (f *directLaunchFixture) assertLaunched(t *testing.T, code int, body []byte, project uuid.UUID, l directLaunch) {
	t.Helper()
	if code != http.StatusCreated {
		t.Fatalf("status %d %s, want 201", code, body)
	}
	var doc struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || doc.Data.ID == "" {
		t.Fatalf("no job in the response: %s", body)
	}
	var job models.AnsibleJob
	if err := f.db.First(&job, "id = ?", doc.Data.ID).Error; err != nil {
		t.Fatalf("reloading job %s: %v", doc.Data.ID, err)
	}
	if job.ProjectID != project || job.PlaybookID.String() != l.playbook || job.InventoryID.String() != l.inventory {
		t.Errorf("the job has project %s, playbook %s and inventory %s, want %s, %s and %s",
			job.ProjectID, job.PlaybookID, job.InventoryID, project, l.playbook, l.inventory)
	}
	var credentials []string
	if err := f.db.Raw("SELECT ansible_credential_id FROM ansible_job_credentials WHERE ansible_job_id = ? ORDER BY ansible_credential_id", job.ID).Scan(&credentials).Error; err != nil {
		t.Fatal(err)
	}
	want := slices.Sorted(slices.Values(l.credentials))
	if !slices.Equal(credentials, want) {
		t.Errorf("the job holds credentials %v, want %v", credentials, want)
	}
}

// assertRequestedWork is the control of the counts assertRefused compares: the first allowed launch of
// a playbook and an inventory stores one job, the playbook's capture and the source's sync.
func (f *directLaunchFixture) assertRequestedWork(t *testing.T, before [2]int64) {
	t.Helper()
	if after := f.stored(t); after != [2]int64{before[0] + 1, before[1] + 2} {
		t.Errorf("the allowed launch left jobs and work items %v, had %v; want one job and two work items more", after, before)
	}
	for _, kind := range []string{models.WorkItemPlaybookSnapshot, models.WorkItemDynamicSourceSync} {
		var n int64
		if err := f.db.Model(&models.WorkItem{}).Where("organization_id = ? AND kind = ? AND triggered_by = ?", f.org.ID, kind, "launch").Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("%d work items of kind %s, want the one the launch requested", n, kind)
		}
	}
}

const (
	directLaunchForbidden   = "You don't have permission to launch jobs directly in this project; it needs job template write and job execute"
	directLaunchCredentials = "You do not have permission to use credentials in this project"
)

// AC-01.
func TestDirectLaunch_ProjectAndTeamKeys(t *testing.T) {
	f := setupDirectLaunch(t)
	for name, token := range map[string]string{
		"a project-scoped key":                f.projectKey(t, f.owner.ID, f.p, "write"),
		"a key of a team with the write role": f.teamKey(t, nil, map[uuid.UUID]string{f.p.ID: "write"}),
	} {
		t.Run(name+" without a project", func(t *testing.T) {
			code, body := f.launch(t, token, f.own())
			f.assertLaunched(t, code, body, f.p.ID, f.own())
		})
		t.Run(name+" naming the project", func(t *testing.T) {
			l := f.own()
			l.project = f.p.ID.String()
			code, body := f.launch(t, token, l)
			f.assertLaunched(t, code, body, f.p.ID, l)
		})
	}
}

// AC-02.
func TestDirectLaunch_OrganizationToggles(t *testing.T) {
	f := setupDirectLaunch(t)
	for name, access := range map[string]*models.TeamOrganizationAccess{
		"the toggles a launch needs":      launchToggles(),
		"organization Ansible management": {ManageAnsible: true},
	} {
		t.Run(name, func(t *testing.T) {
			code, body := f.launch(t, f.teamKey(t, access, nil), f.own())
			f.assertLaunched(t, code, body, f.p.ID, f.own())
		})
	}
}

func TestDirectLaunch_CredentialDetailWithUnreadableProject(t *testing.T) {
	f := setupDirectLaunch(t)
	token := f.teamKey(t, launchToggles(), nil)
	launch := f.own()
	launch.credentials = []string{uuid.NewString()}
	code, body := f.launch(t, token, launch)
	assertBadRequest(t, code, body, "credential not found among the credentials of the organization or of the playbook's project")
}

// AC-03.
func TestDirectLaunch_RefusesAMissingRight(t *testing.T) {
	f := setupDirectLaunch(t)
	for _, tc := range []struct {
		name   string
		remove func(*models.TeamOrganizationAccess)
		code   int
		detail string
	}{
		{"job template management", func(a *models.TeamOrganizationAccess) { a.ManageAnsibleJobTemplates = false }, http.StatusForbidden, directLaunchForbidden},
		{"job management", func(a *models.TeamOrganizationAccess) { a.ManageAnsibleJobs = false }, http.StatusForbidden, directLaunchForbidden},
		{"playbook read", func(a *models.TeamOrganizationAccess) { a.ReadAnsiblePlaybooks = false }, http.StatusNotFound, "Playbook not found"},
		{"inventory read", func(a *models.TeamOrganizationAccess) { a.ReadAnsibleInventories = false }, http.StatusNotFound, "Inventory not found"},
		{"credential read", func(a *models.TeamOrganizationAccess) { a.ReadAnsibleCredentials = false }, http.StatusForbidden, directLaunchCredentials},
	} {
		t.Run("without "+tc.name, func(t *testing.T) {
			access := launchToggles()
			tc.remove(access)
			token := f.teamKey(t, access, nil)
			before := f.stored(t)
			code, body := f.launch(t, token, f.own())
			f.assertRefused(t, before, code, body, tc.code, tc.detail)
		})
	}
	t.Run("with every right", func(t *testing.T) {
		before := f.stored(t)
		code, body := f.launch(t, f.teamKey(t, launchToggles(), nil), f.own())
		f.assertLaunched(t, code, body, f.p.ID, f.own())
		f.assertRequestedWork(t, before)
	})
}

// AC-04.
func TestDirectLaunch_UnreadableLooksMissing(t *testing.T) {
	f := setupDirectLaunch(t)
	token := f.projectKey(t, f.owner.ID, f.p, "write")
	for _, tc := range []struct {
		name   string
		detail string
		launch func(id string) directLaunch
		ids    map[string]string
	}{
		{
			"the playbook", "Playbook not found",
			func(id string) directLaunch { l := f.own(); l.playbook = id; return l },
			map[string]string{"unreadable": f.playbookQ, "of another organization": f.foreignPlaybook, "missing": uuid.NewString()},
		},
		{
			"the inventory", "Inventory not found",
			func(id string) directLaunch { l := f.own(); l.inventory = id; return l },
			map[string]string{"unreadable": f.inventoryQ, "of another organization": f.foreignInventory, "missing": uuid.NewString()},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := f.stored(t)
			_, missing := f.launch(t, token, tc.launch(tc.ids["missing"]))
			for kind, id := range tc.ids {
				code, body := f.launch(t, token, tc.launch(id))
				f.assertRefused(t, before, code, body, http.StatusNotFound, tc.detail)
				if string(body) != string(missing) {
					t.Errorf("%s answers %s, a missing one %s; want the same bytes", kind, body, missing)
				}
			}
		})
	}
}

// AC-05.
func TestDirectLaunch_KeyScopeAndOwner(t *testing.T) {
	f := setupDirectLaunch(t)
	t.Run("a key scoped to another project than the playbook's", func(t *testing.T) {
		// Its owner is an organization owner, who holds every right in P.
		token := f.projectKey(t, f.owner.ID, f.q, "write")
		before := f.stored(t)
		code, body := f.launch(t, token, f.own())
		f.assertRefused(t, before, code, body, http.StatusNotFound, "Playbook not found")
	})
	t.Run("a key whose owner only reads the project", func(t *testing.T) {
		reader := f.member(t, map[uuid.UUID]string{f.p.ID: "read"})
		token := f.projectKey(t, reader, f.p, "write")
		before := f.stored(t)
		code, body := f.launch(t, token, f.own())
		f.assertRefused(t, before, code, body, http.StatusForbidden, directLaunchForbidden)
	})
}

// AC-06.
func TestDirectLaunch_InventoryOfAnotherProject(t *testing.T) {
	f := setupDirectLaunch(t)
	l := f.own()
	l.inventory = f.inventoryQ

	t.Run("without job execute in the inventory's project", func(t *testing.T) {
		token := f.teamKey(t, nil, map[uuid.UUID]string{f.p.ID: "write", f.q.ID: "read"})
		before := f.stored(t)
		code, body := f.launch(t, token, l)
		f.assertRefused(t, before, code, body, http.StatusForbidden, "You don't have permission to run jobs in the inventory's project")
	})
	t.Run("with job execute in the inventory's project", func(t *testing.T) {
		token := f.teamKey(t, nil, map[uuid.UUID]string{f.p.ID: "write", f.q.ID: "write"})
		before := f.stored(t)
		code, body := f.launch(t, token, l)
		f.assertLaunched(t, code, body, f.p.ID, l)
		f.assertRequestedWork(t, before)
	})
}

// AC-07.
func TestDirectLaunch_ProjectMustBeThePlaybooks(t *testing.T) {
	f := setupDirectLaunch(t)
	// The caller holds no right in Q, the project the first request names.
	token := f.teamKey(t, nil, map[uuid.UUID]string{f.p.ID: "write"})

	t.Run("naming another project", func(t *testing.T) {
		l := f.own()
		l.project = f.q.ID.String()
		before := f.stored(t)
		code, body := f.launch(t, token, l)
		f.assertRefused(t, before, code, body, http.StatusBadRequest, "The playbook does not belong to the project the request names")
	})
	t.Run("naming no project, in an organization whose first project is another", func(t *testing.T) {
		first, _, err := repository.NewProjectRepository(f.db).ListByOrganization(f.org.ID, 1, 0)
		if err != nil || len(first) != 1 || first[0].ID != f.q.ID {
			t.Fatalf("the organization's first project is %v (%v), want Q", first, err)
		}
		code, body := f.launch(t, token, f.own())
		f.assertLaunched(t, code, body, f.p.ID, f.own())
	})
}

// AC-07: a project relationship that is not one identifier of a project is refused and never read as
// an omitted one. The refusal names the relationship and comes before any lookup, so it is the same
// for a playbook that does not exist.
func TestDirectLaunch_IncompleteProjectIsNotAnOmittedOne(t *testing.T) {
	f := setupDirectLaunch(t)
	token := f.projectKey(t, f.owner.ID, f.p, "write")
	document := func(playbook, project string) string {
		return `{"data":{"type":"ansible-jobs","attributes":{"name":"dlaunch-project"},"relationships":{"project":` + project +
			`,"playbook":{"data":{"type":"ansible-playbooks","id":"` + playbook + `"}},"inventory":{"data":{"type":"ansible-inventories","id":"` + f.inventoryP + `"}}}}}`
	}
	// The playbook's own project, so only the member under test can refuse it.
	own := f.p.ID.String()
	const (
		invalidID = "Invalid project ID"
		wrongType = `data.relationships.project.data.type must be "projects" (got "workspaces")`
		noType    = `data.relationships.project.data.type must be "projects" (got "")`
		notOne    = `data.relationships.project must be an object whose "data" is null or one identifier with the type "projects" and an id`
	)

	for name, tc := range map[string]struct{ project, want string }{
		"an empty id":                {`{"data":{"type":"projects","id":""}}`, invalidID},
		"a blank id":                 {`{"data":{"type":"projects","id":"  "}}`, invalidID},
		"a null id":                  {`{"data":{"type":"projects","id":null}}`, invalidID},
		"no id":                      {`{"data":{"type":"projects"}}`, invalidID},
		"an empty data":              {`{"data":{}}`, invalidID},
		"a malformed id":             {`{"data":{"type":"projects","id":"not-a-uuid"}}`, invalidID},
		"no data":                    {`{}`, invalidID},
		"null for an object":         {`null`, invalidID},
		"another type":               {`{"data":{"type":"workspaces","id":"` + own + `"}}`, wrongType},
		"no type":                    {`{"data":{"id":"` + own + `"}}`, noType},
		"a null type":                {`{"data":{"type":null,"id":"` + own + `"}}`, noType},
		"an array of identifiers":    {`{"data":[{"type":"projects","id":"` + own + `"}]}`, notOne},
		"an empty array":             {`{"data":[]}`, notOne},
		"an array for the object":    {`[]`, notOne},
		"a string for an identifier": {`{"data":"` + own + `"}`, notOne},
		"a number for an id":         {`{"data":{"type":"projects","id":7}}`, notOne},
		// The last of two members counts, as everywhere in the body: the null does not hide it.
		"an identifier after a null": {`{"data":null,"data":{"type":"workspaces","id":"` + own + `"}}`, wrongType},
	} {
		for kind, playbook := range map[string]string{"": f.playbookP, ", for a playbook that does not exist": uuid.NewString()} {
			t.Run(name+kind, func(t *testing.T) {
				before := f.stored(t)
				code, body := f.send(t, token, document(playbook, tc.project))
				f.assertRefused(t, before, code, body, http.StatusBadRequest, tc.want)
			})
		}
	}
	for name, project := range map[string]string{
		"null data names no project": `{"data":null}`,
		"the playbook's project":     `{"data":{"type":"projects","id":"` + own + `"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			code, body := f.send(t, token, document(f.playbookP, project))
			f.assertLaunched(t, code, body, f.p.ID, directLaunch{playbook: f.playbookP, inventory: f.inventoryP})
		})
	}
}

// AC-08.
func TestDirectLaunch_UnusablePoolLooksMissing(t *testing.T) {
	f := setupDirectLaunch(t)
	token := f.projectKey(t, f.owner.ID, f.p, "write")
	// A pool of the organization that lets Q use it and not P.
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: f.org.ID, Name: "dlaunch-pool-" + f.sfx, Kind: models.AgentPoolKindCustomer}
	if err := f.db.Create(pool).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Exec("INSERT INTO agent_pool_allowed_projects (agent_pool_id, project_id) VALUES (?, ?)", pool.ID, f.q.ID).Error; err != nil {
		t.Fatal(err)
	}
	before := f.stored(t)

	l := f.own()
	l.pool = pool.ID.String()
	code, body := f.launch(t, token, l)
	f.assertRefused(t, before, code, body, http.StatusBadRequest, ansiblesvc.ErrPoolNotFound.Error())

	l.pool = uuid.NewString()
	codeMissing, missing := f.launch(t, token, l)
	f.assertRefused(t, before, codeMissing, missing, http.StatusBadRequest, ansiblesvc.ErrPoolNotFound.Error())
	if string(body) != string(missing) {
		t.Errorf("a pool the project may not use answers %s, a missing one %s; want the same bytes", body, missing)
	}
}
