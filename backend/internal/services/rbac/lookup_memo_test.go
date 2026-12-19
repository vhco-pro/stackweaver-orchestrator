// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package rbac

// Tests for the request-scoped RBAC lookup memo (docs/internal/plans/security/rbac-lookup-reuse.md,
// AC-02 to AC-06 and AC-08).

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// statementCounter records the table of every statement GORM runs through its Query, Row and Raw
// callbacks while it is on.
type statementCounter struct {
	mu     sync.Mutex
	on     bool
	tables []string
}

func countStatements(t *testing.T, db *gorm.DB) *statementCounter {
	t.Helper()
	c := &statementCounter{}
	name := "lookup-memo:count-" + uuid.NewString()
	record := func(tx *gorm.DB) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.on {
			table := tx.Statement.Table
			if table == "" {
				table = "raw:" + tx.Statement.SQL.String()
			}
			c.tables = append(c.tables, table)
		}
	}
	if err := db.Callback().Query().After("gorm:query").Register(name, record); err != nil {
		t.Fatal(err)
	}
	if err := db.Callback().Row().After("gorm:row").Register(name, record); err != nil {
		t.Fatal(err)
	}
	if err := db.Callback().Raw().After("gorm:raw").Register(name, record); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = db.Callback().Query().Remove(name)
		_ = db.Callback().Row().Remove(name)
		_ = db.Callback().Raw().Remove(name)
	})
	return c
}

// during returns the tables read while fn ran.
func (c *statementCounter) during(fn func()) []string {
	c.mu.Lock()
	c.on, c.tables = true, nil
	c.mu.Unlock()
	fn()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.on = false
	return append([]string(nil), c.tables...)
}

func count(tables []string, table string) int {
	n := 0
	for _, t := range tables {
		if t == table {
			n++
		}
	}
	return n
}

// memoFixture is two organizations. Alice is in teams T1 (write on A1, admin on its workspace a,
// read on A3) and T3 (read on A2, manages VCS settings) of organization A; Bob is in team TB (read on B) of organization
// B only.
type memoFixture struct {
	db               *gorm.DB
	service          *Service
	orgA, orgB       uuid.UUID
	a1, a2, a3, b    uuid.UUID
	wsA1a, wsA1b     string
	alice, bob       uuid.UUID
	t1, t3, tb       uuid.UUID
	t1A1, t1A3, t3A2 uuid.UUID
}

func setupMemoFixture(t *testing.T) *memoFixture {
	t.Helper()
	db := openPermissionReadDB(t)
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("migrating the test schema: %v", err)
	}
	s := uuid.NewString()[:8]
	f := &memoFixture{
		db: db, orgA: uuid.New(), orgB: uuid.New(), a1: uuid.New(), a2: uuid.New(), a3: uuid.New(), b: uuid.New(),
		wsA1a: "ws-m" + s + "a", wsA1b: "ws-m" + s + "b", alice: uuid.New(), bob: uuid.New(),
		t1: uuid.New(), t3: uuid.New(), tb: uuid.New(), t1A1: uuid.New(), t1A3: uuid.New(), t3A2: uuid.New(),
	}
	level := func(l string) *string { return &l }
	rows := []any{
		&models.Organization{ID: f.orgA, Name: "memo-a-" + s},
		&models.Organization{ID: f.orgB, Name: "memo-b-" + s},
		&models.Project{ID: f.a1, OrganizationID: f.orgA, Name: "a1-" + s},
		&models.Project{ID: f.a2, OrganizationID: f.orgA, Name: "a2-" + s},
		&models.Project{ID: f.a3, OrganizationID: f.orgA, Name: "a3-" + s},
		&models.Project{ID: f.b, OrganizationID: f.orgB, Name: "b-" + s},
		&models.Workspace{ID: f.wsA1a, ProjectID: f.a1, Name: "a-" + s},
		&models.Workspace{ID: f.wsA1b, ProjectID: f.a1, Name: "b-" + s},
		&models.User{ID: f.alice, ZitadelSubject: "memo-alice-" + s, Email: "alice-" + s + "@test.local"},
		&models.User{ID: f.bob, ZitadelSubject: "memo-bob-" + s, Email: "bob-" + s + "@test.local"},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA, UserID: f.alice},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgB, UserID: f.bob},
		&models.Team{ID: f.t1, OrganizationID: f.orgA, Name: "t1-" + s},
		&models.Team{ID: f.t3, OrganizationID: f.orgA, Name: "t3-" + s},
		&models.Team{ID: f.tb, OrganizationID: f.orgB, Name: "tb-" + s},
		&models.TeamMember{ID: uuid.New(), TeamID: f.t1, UserID: f.alice},
		&models.TeamMember{ID: uuid.New(), TeamID: f.t3, UserID: f.alice},
		&models.TeamMember{ID: uuid.New(), TeamID: f.tb, UserID: f.bob},
		&models.TeamProjectAccess{ID: f.t1A1, TeamID: f.t1, ProjectID: f.a1, Access: level("write")},
		&models.TeamProjectAccess{ID: f.t1A3, TeamID: f.t1, ProjectID: f.a3, Access: level("read")},
		&models.TeamProjectAccess{ID: f.t3A2, TeamID: f.t3, ProjectID: f.a2, Access: level("read")},
		&models.TeamProjectAccess{ID: uuid.New(), TeamID: f.tb, ProjectID: f.b, Access: level("read")},
		&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: f.t1, WorkspaceID: f.wsA1a, Access: level("admin")},
		&models.TeamOrganizationAccess{ID: uuid.New(), TeamID: f.t3, ManageVCSSettings: true},
	}
	for _, row := range rows {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for i := len(rows) - 1; i >= 0; i-- {
			if err := db.Delete(rows[i]).Error; err != nil {
				t.Error(err)
			}
		}
		for _, name := range []string{"memo-a-" + s, "memo-b-" + s} {
			if err := db.Where("name = ?", name).Delete(&models.ReservedOrganizationName{}).Error; err != nil {
				t.Error(err)
			}
		}
	})
	f.service = NewServiceWithTeams(repository.NewOrganizationRepository(db), repository.NewTeamRepository(db), repository.NewProjectRepository(db))
	return f
}

func (f *memoFixture) project(ctx context.Context, user, project uuid.UUID, permission Permission) (bool, error) {
	return f.service.CheckResourcePermission(ctx, user, ResourceTypeProject, project.String(), permission, &project)
}

func (f *memoFixture) workspace(ctx context.Context, user uuid.UUID, workspace string) (bool, error) {
	return f.service.CheckWorkspacePermission(ctx, user, workspace, PermissionWorkspaceRead, f.a1)
}

func memoContext(t *testing.T) context.Context {
	t.Helper()
	ctx, release := WithLookupMemo(t.Context())
	t.Cleanup(release)
	return ctx
}

func TestLookupMemoReusesRows(t *testing.T) {
	f := setupMemoFixture(t)
	counter := countStatements(t, f.db)
	ctx := memoContext(t)

	var allowed bool
	var err error
	first := counter.during(func() { allowed, err = f.project(ctx, f.alice, f.a1, PermissionProjectRead) })
	if !allowed || err != nil || len(first) == 0 {
		t.Fatalf("first check = %t, %v after %d statements", allowed, err, len(first))
	}
	if again := counter.during(func() { allowed, err = f.project(ctx, f.alice, f.a1, PermissionProjectWrite) }); !allowed || err != nil || len(again) != 0 {
		t.Errorf("second check on the same caller and project = %t, %v after statements %v, want none", allowed, err, again)
	}

	// Two workspaces of one project share everything but their own workspace grants.
	wsA := counter.during(func() { allowed, err = f.workspace(ctx, f.alice, f.wsA1a) })
	if !allowed || err != nil {
		t.Fatalf("workspace a = %t, %v", allowed, err)
	}
	wsB := counter.during(func() { allowed, err = f.workspace(ctx, f.alice, f.wsA1b) })
	if !allowed || err != nil {
		t.Fatalf("workspace b = %t, %v", allowed, err)
	}
	for name, tables := range map[string][]string{"a": wsA, "b": wsB} {
		for _, table := range tables {
			if table != "team_workspace_accesses" {
				t.Errorf("workspace %s read %s again: %v", name, table, tables)
			}
		}
		if n := count(tables, "team_workspace_accesses"); n != 2 {
			t.Errorf("workspace %s read %d workspace grants, want one per team (2)", name, n)
		}
	}
	if again := counter.during(func() { _, _ = f.workspace(ctx, f.alice, f.wsA1a) }); len(again) != 0 {
		t.Errorf("a repeated workspace check read %v", again)
	}
	// Each workspace answers from its own grant row: T1 is admin on workspace a only.
	for _, c := range []struct {
		workspace string
		want      bool
	}{{f.wsA1a, true}, {f.wsA1b, false}, {f.wsA1a, true}, {f.wsA1b, false}} {
		admin, err := f.service.CheckWorkspaceAdminPermission(ctx, f.alice, c.workspace, f.a1)
		if err != nil || admin != c.want {
			t.Errorf("workspace admin on %s = %t, %v, want %t", c.workspace, admin, err, c.want)
		}
	}

	// Each team's organization access comes from its own row: T3 has one, T1 none. A fresh memo,
	// because the workspace admin checks above already read T1's.
	orgCtx := memoContext(t)
	for round := range 2 {
		var t3Access, t1Access *models.TeamOrganizationAccess
		reads := counter.during(func() {
			if t3Access, err = f.service.organizationAccess(orgCtx, f.t3); err != nil {
				t.Fatal(err)
			}
			if t1Access, err = f.service.organizationAccess(orgCtx, f.t1); err != nil {
				t.Fatal(err)
			}
		})
		if t3Access == nil || !t3Access.ManageVCSSettings || t3Access.TeamID != f.t3 {
			t.Errorf("round %d: T3's organization access = %+v, want its own row", round, t3Access)
		}
		if t1Access != nil {
			t.Errorf("round %d: T1's organization access = %+v, want none", round, t1Access)
		}
		if want := map[int]int{0: 2, 1: 0}[round]; len(reads) != want {
			t.Errorf("round %d read %v, want %d statements", round, reads, want)
		}
	}

	// The organization access fallback and the team with its grants.
	if _, err := f.service.GetEffectivePermissions(ctx, f.alice, f.orgA); err != nil {
		t.Fatal(err)
	}
	if again := counter.during(func() { _, err = f.service.GetEffectivePermissions(ctx, f.alice, f.orgA) }); err != nil || len(again) != 0 {
		t.Errorf("repeated effective permissions = %v after statements %v, want none", err, again)
	}
	dashboard := counter.during(func() {
		var scope repository.DashboardScope
		err = f.service.AddDashboardScope(ctx, f.alice, f.orgA,
			[]models.Workspace{{ID: f.wsA1a, ProjectID: f.a1}, {ID: f.wsA1b, ProjectID: f.a1}},
			[]models.Project{{ID: f.a1}, {ID: f.a2}, {ID: f.a3}}, &scope)
	})
	if err != nil {
		t.Fatal(err)
	}
	// Alice is in two teams of organization A; each team and its grants is read once, not once per
	// pass the dashboard scope makes.
	if n := count(dashboard, "team_project_accesses"); n != 2 {
		t.Errorf("the dashboard scope read the teams' grants %d times, want once per team (2): %v", n, dashboard)
	}
}

func TestLookupMemoIsolatesTenants(t *testing.T) {
	f := setupMemoFixture(t)
	ctx := memoContext(t)
	for _, c := range []struct {
		name    string
		user    uuid.UUID
		project uuid.UUID
		want    bool
	}{
		{"alice in her organization", f.alice, f.a1, true},
		{"alice in an organization she is not in", f.alice, f.b, false},
		{"bob in his organization", f.bob, f.b, true},
		{"bob in alice's organization", f.bob, f.a1, false},
		{"alice again", f.alice, f.a1, true},
	} {
		got, err := f.project(ctx, c.user, c.project, PermissionProjectRead)
		if err != nil || got != c.want {
			t.Errorf("%s = %t, %v, want %t", c.name, got, err, c.want)
		}
	}
}

func TestLookupMemoCapsScopedKeys(t *testing.T) {
	f := setupMemoFixture(t)
	projectKey := Subject{kind: subjectProject, organizationID: f.orgA, projectID: f.a1, level: "read"}
	teamKey := Subject{kind: subjectTeam, organizationID: f.orgA, teamID: f.t1}
	// One request per key: each key's checks run in order on its own memo.
	memos := map[subjectKind]context.Context{}
	for _, c := range []struct {
		name       string
		subject    Subject
		project    uuid.UUID
		permission Permission
		want       bool
	}{
		{"project key on its project", projectKey, f.a1, PermissionProjectRead, true},
		{"project key on a project its owner reads", projectKey, f.a2, PermissionProjectRead, false},
		{"project key above its level", projectKey, f.a1, PermissionProjectWrite, false},
		{"team key on a project its team reaches", teamKey, f.a1, PermissionProjectRead, true},
		{"team key on a project only its owner reaches", teamKey, f.a2, PermissionProjectRead, false},
		{"team key on another project its team reaches", teamKey, f.a3, PermissionProjectRead, true},
	} {
		ctx, ok := memos[c.subject.kind]
		if !ok {
			ctx = WithSubject(memoContext(t), c.subject)
			memos[c.subject.kind] = ctx
		}
		got, err := f.project(ctx, f.alice, c.project, c.permission)
		if err != nil || got != c.want {
			t.Errorf("%s = %t, %v, want %t", c.name, got, err, c.want)
		}
		without, err := f.project(WithSubject(t.Context(), c.subject), f.alice, c.project, c.permission)
		if err != nil || without != got {
			t.Errorf("%s: without a memo %t, %v, with one %t", c.name, without, err, got)
		}
	}
}

func TestLookupMemoKeepsErrors(t *testing.T) {
	f := setupMemoFixture(t)
	counter := countStatements(t, f.db)
	failed := errors.New("grant read failed")
	var fault bool
	name := "lookup-memo:fault-" + uuid.NewString()
	if err := f.db.Callback().Query().Before("gorm:query").Register(name, func(tx *gorm.DB) {
		if fault && tx.Statement.Table == "team_project_accesses" {
			_ = tx.AddError(failed)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.db.Callback().Query().Remove(name) })
	ctx := memoContext(t)

	fault = true
	if allowed, err := f.project(ctx, f.alice, f.a1, PermissionProjectRead); allowed || !errors.Is(err, failed) {
		t.Fatalf("a failed grant read = %t, %v, want the error", allowed, err)
	}
	fault = false
	var allowed bool
	var err error
	tables := counter.during(func() { allowed, err = f.project(ctx, f.alice, f.a1, PermissionProjectRead) })
	if !allowed || err != nil {
		t.Errorf("the check after the failure = %t, %v, want allowed", allowed, err)
	}
	if count(tables, "team_project_accesses") == 0 {
		t.Errorf("the check after the failure did not read the grants again: %v", tables)
	}
}

func TestLookupMemoLifetime(t *testing.T) {
	f := setupMemoFixture(t)
	counter := countStatements(t, f.db)
	first := memoContext(t)
	if allowed, err := f.project(first, f.alice, f.a3, PermissionProjectRead); !allowed || err != nil {
		t.Fatalf("before the revocation = %t, %v", allowed, err)
	}
	if err := f.db.Delete(&models.TeamProjectAccess{}, "id = ?", f.t1A3).Error; err != nil {
		t.Fatal(err)
	}
	second, release := WithLookupMemo(t.Context())
	if allowed, err := f.project(second, f.alice, f.a3, PermissionProjectRead); allowed || err != nil {
		t.Errorf("the next request after the revocation = %t, %v, want denied", allowed, err)
	}
	release()
	if tables := counter.during(func() { _, _ = f.project(second, f.alice, f.a3, PermissionProjectRead) }); len(tables) == 0 {
		t.Error("a check through a released memo read nothing from the database")
	}
}

func TestLookupMemoConcurrent(t *testing.T) {
	f := setupMemoFixture(t)
	counter := countStatements(t, f.db)
	ctx := memoContext(t)
	const workers = 16
	// together runs fn on workers goroutines that start at once and returns the tables they read.
	together := func(fn func() error) []string {
		var start, done sync.WaitGroup
		start.Add(1)
		errs := make([]error, workers)
		tables := counter.during(func() {
			for i := range workers {
				done.Add(1)
				go func() {
					defer done.Done()
					start.Wait()
					errs[i] = fn()
				}()
			}
			start.Done()
			done.Wait()
		})
		for i, err := range errs {
			if err != nil {
				t.Errorf("worker %d: %v", i, err)
			}
		}
		return tables
	}
	teamKey := Subject{kind: subjectTeam, organizationID: f.orgA, teamID: f.t1}
	// Each operation reaches a different read kind of the memo; on a fresh memo, sixteen identical
	// concurrent calls read exactly what one call alone reads.
	for _, op := range []struct {
		name string
		run  func(context.Context) error
	}{
		{"project, membership, teams and project grant", func(ctx context.Context) error {
			_, err := f.project(ctx, f.alice, f.a1, PermissionProjectRead)
			return err
		}},
		{"workspace grant", func(ctx context.Context) error {
			_, err := f.workspace(ctx, f.alice, f.wsA1a)
			return err
		}},
		{"team organization access", func(ctx context.Context) error {
			_, err := f.service.GetEffectivePermissions(ctx, f.alice, f.orgA)
			return err
		}},
		{"team with its grants", func(ctx context.Context) error {
			_, err := f.service.ReadableProjects(ctx, f.alice, f.orgA, []models.Project{{ID: f.a1}})
			return err
		}},
		{"team of a team key", func(ctx context.Context) error {
			_, err := f.project(WithSubject(ctx, teamKey), f.alice, f.a1, PermissionProjectRead)
			return err
		}},
	} {
		alone := counter.during(func() {
			if err := op.run(memoContext(t)); err != nil {
				t.Fatal(err)
			}
		})
		shared := memoContext(t)
		if burst := together(func() error { return op.run(shared) }); len(burst) != len(alone) {
			t.Errorf("%s: %d concurrent identical calls read %v, one call alone %v", op.name, workers, burst, alone)
		}
	}
	type check struct {
		user    uuid.UUID
		project uuid.UUID
		perm    Permission
	}
	checks := []check{
		{f.alice, f.a1, PermissionProjectWrite},
		{f.alice, f.a2, PermissionProjectRead},
		{f.alice, f.a2, PermissionProjectWrite},
		{f.alice, f.a3, PermissionProjectRead},
		{f.alice, f.b, PermissionProjectRead},
		{f.bob, f.b, PermissionProjectRead},
		{f.bob, f.a1, PermissionProjectRead},
		{f.bob, f.b, PermissionProjectWrite},
	}
	want := make([]bool, len(checks))
	for i, c := range checks {
		var err error
		if want[i], err = f.project(t.Context(), c.user, c.project, c.perm); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range checks {
				i := (j + w) % len(checks)
				got, err := f.project(ctx, checks[i].user, checks[i].project, checks[i].perm)
				if err != nil || got != want[i] {
					mu.Lock()
					t.Errorf("%s: worker %d got %t, %v, want %t", fmt.Sprint(checks[i]), w, got, err, want[i])
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
}
