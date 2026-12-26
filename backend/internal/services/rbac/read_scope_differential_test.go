// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package rbac

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// readWorld is two organizations with projects, workspaces and teams whose grants are drawn at
// random, among them grants on the other organization's projects and workspaces, which no route
// creates and which must never be honoured.
type readWorld struct {
	db         *gorm.DB
	svc        *Service
	orgs       []uuid.UUID
	projects   []models.Project
	workspaces []models.Workspace
	callers    map[string]caller
}

type caller struct {
	user uuid.UUID
	subj *Subject
}

func (c caller) context(ctx context.Context) context.Context {
	if c.subj == nil {
		return ctx
	}
	return WithSubject(ctx, *c.subj)
}

func pick[T any](r *rand.Rand, from ...T) T { return from[r.IntN(len(from))] }

func newReadWorld(t *testing.T, db *gorm.DB, r *rand.Rand) *readWorld {
	t.Helper()
	create := func(row any) {
		t.Helper()
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("creating %T: %v", row, err)
		}
	}
	w := &readWorld{db: db, callers: map[string]caller{}}
	w.svc = NewServiceWithTeams(repository.NewOrganizationRepository(db), repository.NewTeamRepository(db), repository.NewProjectRepository(db))
	for range 2 {
		org := models.Organization{ID: uuid.New(), Name: "rs-" + uuid.NewString()[:12]}
		create(&org)
		w.orgs = append(w.orgs, org.ID)
		for p := range 4 {
			project := models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: fmt.Sprintf("p%d", p)}
			create(&project)
			w.projects = append(w.projects, project)
			for n := range 3 {
				ws := models.Workspace{ProjectID: project.ID, Name: fmt.Sprintf("w%d-%d", p, n)}
				create(&ws)
				create(&models.Run{WorkspaceID: ws.ID, Operation: models.RunOperationPlanAndApply, Status: models.RunStatusPending})
				w.workspaces = append(w.workspaces, ws)
			}
		}
	}
	user := func(orgs ...uuid.UUID) uuid.UUID {
		id := uuid.New()
		subject := id.String()
		create(&models.User{ID: id, ZitadelSubject: subject, Name: "u", Email: subject + "@example.test"})
		for _, org := range orgs {
			create(&models.OrganizationMember{ID: uuid.New(), OrganizationID: org, UserID: id})
		}
		return id
	}
	custom := func() *string { return pick(r, nil, new("none"), new("read"), new("plan"), new("apply")) }
	join := func(u, org uuid.UUID, name string) uuid.UUID {
		team := models.Team{ID: uuid.New(), OrganizationID: org, Name: name}
		create(&team)
		create(&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: u})
		if name == "owners" {
			return team.ID
		}
		if r.IntN(4) == 0 {
			create(&models.TeamOrganizationAccess{ID: uuid.New(), TeamID: team.ID, ReadWorkspaces: r.IntN(2) == 0, ReadProjects: r.IntN(2) == 0})
		}
		for _, p := range w.projects {
			if r.IntN(3) == 0 {
				create(&models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: p.ID, Access: new(pick(r, "read", "write", "maintain", "admin", "custom")), WorkspaceRuns: custom()})
			}
		}
		for _, ws := range w.workspaces {
			if r.IntN(5) == 0 {
				create(&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: team.ID, WorkspaceID: ws.ID, Access: pick(r, nil, new("read"), new("plan"), new("write"), new("admin"), new("custom")), Runs: custom()})
			}
		}
		return team.ID
	}
	a, b := w.orgs[0], w.orgs[1]
	for i := range 4 {
		u := user(a, b)
		team := join(u, a, fmt.Sprintf("t%d", i))
		join(u, a, fmt.Sprintf("t%d-second", i))
		join(u, b, fmt.Sprintf("t%d", i))
		w.callers[fmt.Sprintf("member %d", i)] = caller{user: u}
		w.callers[fmt.Sprintf("team key %d", i)] = caller{u, &Subject{kind: subjectTeam, organizationID: a, teamID: team}}
		w.callers[fmt.Sprintf("denied team key %d", i)] = caller{u, &Subject{kind: subjectTeam, organizationID: a, teamID: team, denied: true}}
		for _, level := range []string{"read", "admin", ""} {
			w.callers[fmt.Sprintf("project key %d %q", i, level)] = caller{u, &Subject{kind: subjectProject, organizationID: a, projectID: pick(r, w.projects...).ID, level: level}}
		}
	}
	owner := user(a, b)
	join(owner, a, "owners")
	w.callers["owner of one"] = caller{user: owner}
	w.callers["project key of the owner"] = caller{owner, &Subject{kind: subjectProject, organizationID: a, projectID: w.projects[0].ID, level: "read"}}
	w.callers["member without a team"] = caller{user: user(a)}
	w.callers["stranger"] = caller{user: user()}
	return w
}

// TestReadScopeAgreesWithSingleReads: whatever grants a caller holds, each listing narrowed in SQL
// holds exactly the resources the caller could read one by one (CheckResourcePermission), and its
// total counts them.
func TestReadScopeAgreesWithSingleReads(t *testing.T) {
	db := dbtest.Throwaway(t, "readscope_", &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	partial := 0
	for round := range 3 {
		w := newReadWorld(t, db, rand.New(rand.NewPCG(seed, uint64(round)))) //nolint:gosec // G404: test data, not a secret
		for name, c := range w.callers {
			// One request's lookups are memoized, as the API does it, which keeps this test to seconds.
			ctx := c.context(memoContext(t))
			for i, org := range w.orgs {
				where := fmt.Sprintf("seed %d round %d: %s in organization %d", seed, round, name, i)
				single := func(kind ResourceType, id string, project uuid.UUID, perm Permission) bool {
					t.Helper()
					ok, err := w.svc.CheckResourcePermission(ctx, c.user, kind, id, perm, &project)
					if err != nil {
						t.Fatalf("%s: %v", where, err)
					}
					return ok
				}
				inOrg := map[uuid.UUID]bool{}
				var wantProjects []string
				for _, p := range w.projects {
					inOrg[p.ID] = p.OrganizationID == org
					if inOrg[p.ID] && single(ResourceTypeProject, p.ID.String(), p.ID, PermissionProjectRead) {
						wantProjects = append(wantProjects, p.ID.String())
					}
				}
				readable := func(perm Permission) (ids []string) {
					for _, ws := range w.workspaces {
						if inOrg[ws.ProjectID] && single(ResourceTypeTerraformWorkspace, ws.ID, ws.ProjectID, perm) {
							ids = append(ids, ws.ID)
						}
					}
					return ids
				}
				wantWorkspaces, wantRuns := readable(PermissionWorkspaceRead), readable(PermissionRunRead)
				if n := len(wantWorkspaces); n > 0 && n < len(w.workspaces)/2 {
					partial++
				}
				same := func(what string, got []string, total int64, want []string) {
					t.Helper()
					slices.Sort(got)
					slices.Sort(want)
					if !slices.Equal(got, want) || total != int64(len(want)) {
						t.Errorf("%s: %s list %v (total %d), single reads allow %v", where, what, got, total, want)
					}
				}

				projects, err := w.svc.ProjectReadScope(ctx, c.user, org)
				if err != nil {
					t.Fatal(err)
				}
				projectRows, total, err := repository.NewProjectRepository(db).ListReadable(projects, 100, 0)
				if err != nil {
					t.Fatal(err)
				}
				same("project", idsOf(projectRows, func(p models.Project) string { return p.ID.String() }), total, wantProjects)

				workspaces, err := w.svc.WorkspaceReadScope(ctx, c.user, org, PermissionWorkspaceRead)
				if err != nil {
					t.Fatal(err)
				}
				workspaceRows, total, err := repository.NewWorkspaceRepository(db).ListReadable(workspaces, 100, 0)
				if err != nil {
					t.Fatal(err)
				}
				same("workspace", idsOf(workspaceRows, func(ws models.Workspace) string { return ws.ID }), total, wantWorkspaces)

				runs, err := w.svc.WorkspaceReadScope(ctx, c.user, org, PermissionRunRead)
				if err != nil {
					t.Fatal(err)
				}
				ofRun := func(run models.Run) string { return run.WorkspaceID }
				runRows, total, err := repository.NewRunRepository(db).ListReadableByOrganization(runs, 100, 0)
				if err != nil {
					t.Fatal(err)
				}
				same("run", idsOf(runRows, ofRun), total, wantRuns)
				if runRows, total, err = repository.NewRunRepository(db).ListReadableQueued(runs, 100); err != nil {
					t.Fatal(err)
				}
				same("queue", idsOf(runRows, ofRun), total, wantRuns)

				// The same rule over rows already loaded.
				var orgProjects []models.Project
				var orgWorkspaces []models.Workspace
				for _, p := range w.projects {
					if inOrg[p.ID] {
						orgProjects = append(orgProjects, p)
					}
				}
				for _, ws := range w.workspaces {
					if inOrg[ws.ProjectID] {
						orgWorkspaces = append(orgWorkspaces, ws)
					}
				}
				keptProjects, err := w.svc.ReadableProjects(ctx, c.user, org, orgProjects)
				if err != nil {
					t.Fatal(err)
				}
				same("loaded project", idsOf(keptProjects, func(p models.Project) string { return p.ID.String() }), int64(len(keptProjects)), wantProjects)
				keptWorkspaces, err := w.svc.ReadableWorkspaces(ctx, c.user, org, orgWorkspaces, PermissionWorkspaceRead)
				if err != nil {
					t.Fatal(err)
				}
				same("loaded workspace", idsOf(keptWorkspaces, func(ws models.Workspace) string { return ws.ID }), int64(len(keptWorkspaces)), wantWorkspaces)
			}

			// The dashboard counts both organizations with one scope.
			var scope repository.DashboardScope
			for _, org := range w.orgs {
				if err := w.svc.AddDashboardScope(ctx, c.user, org, &scope); err != nil {
					t.Fatal(err)
				}
			}
			counts, err := repository.NewDashboardRepository(db).OrgSummariesScoped(w.orgs, time.Now(), time.Now(), &scope)
			if err != nil {
				t.Fatal(err)
			}
			for i, org := range w.orgs {
				var wantWorkspaces, wantProjects int64
				for _, p := range w.projects {
					if p.OrganizationID != org {
						continue
					}
					if ok, err := w.svc.CheckResourcePermission(ctx, c.user, ResourceTypeProject, p.ID.String(), PermissionProjectRead, &p.ID); err != nil {
						t.Fatal(err)
					} else if ok {
						wantProjects++
					}
					for _, ws := range w.workspaces {
						if ws.ProjectID != p.ID {
							continue
						}
						if ok, err := w.svc.CheckWorkspacePermission(ctx, c.user, ws.ID, PermissionWorkspaceRead, p.ID); err != nil {
							t.Fatal(err)
						} else if ok {
							wantWorkspaces++
						}
					}
				}
				if got := counts[org]; got.Workspaces != wantWorkspaces || got.Projects != wantProjects {
					t.Errorf("seed %d round %d: %s: dashboard of organization %d counts %d projects and %d workspaces, want %d and %d",
						seed, round, name, i, got.Projects, got.Workspaces, wantProjects, wantWorkspaces)
				}
			}
		}
	}
	if partial < 10 {
		t.Errorf("only %d callers could read some but not all workspaces; the comparison proves little", partial)
	}
}

func idsOf[T any](rows []T, id func(T) string) []string {
	var out []string
	for _, row := range rows {
		out = append(out, id(row))
	}
	return out
}
