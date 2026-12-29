// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/dbtest"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// openWithPath opens a fixture database as role r with the given search path on every connection.
func openWithPath(t *testing.T, f *audittest.Fixture, name string, r audittest.Role, path string) *gorm.DB {
	t.Helper()
	dsn, err := f.DSN(name, r)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if path != "" {
		q := u.Query()
		q.Set("search_path", path)
		u.RawQuery = q.Encode()
	}
	db, err := dbtest.Open(t, u.String(), &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// TestTwoRolePreflight proves the part of AC-09 that comes before the migration: with a login that does
// not own the database, runs as someone else, or resolves names in a schema others can write to, the
// migration is refused, naming what is wrong, before it runs a statement of its own.
func TestTwoRolePreflight(t *testing.T) {
	reached := errors.New("the migration was reached")
	for _, tc := range []struct {
		label   string
		prepare string // %[1]s is the database's name
		path    string
		login   string // the configured login, the migration login when empty
		names   []string
	}{
		{"nothing wrong", "", MigrationPreflightSearchPath, "", nil},
		{"another owner of the database", `ALTER DATABASE "%[1]s" OWNER TO "%[1]s_other"; GRANT CONNECT ON DATABASE "%[1]s" TO "%[1]s_mig"`, MigrationPreflightSearchPath, "", []string{"the database", "%[1]s_other", "%[1]s_mig"}},
		{"a login that runs as another role", `GRANT "%[1]s_app" TO "%[1]s_mig"; ALTER ROLE "%[1]s_mig" SET role = '%[1]s_app'`, MigrationPreflightSearchPath, "", []string{"%[1]s_mig", "runs as", "%[1]s_app"}},
		{"another login than the configured one", "", MigrationPreflightSearchPath, "%[1]s_priv", []string{"%[1]s_mig", "%[1]s_priv"}},
		{"another owner of the schema", `ALTER SCHEMA public OWNER TO "%[1]s_other"`, MigrationPreflightSearchPath, "", []string{"the schema public", "%[1]s_other"}},
		{"CREATE for another role", `GRANT CREATE ON SCHEMA public TO "%[1]s_other"`, MigrationPreflightSearchPath, "", []string{"CREATE", "public", "%[1]s_other"}},
		{"CREATE inherited from a superuser role", `ALTER ROLE "%[1]s_priv" SUPERUSER; GRANT CREATE ON SCHEMA public TO "%[1]s_priv"; GRANT "%[1]s_priv" TO "%[1]s_other" WITH INHERIT TRUE, SET FALSE`, MigrationPreflightSearchPath, "", []string{"CREATE", "public", "%[1]s_other"}},
		{"CREATE for the runtime login", `GRANT CREATE ON SCHEMA public TO "%[1]s_app"`, MigrationPreflightSearchPath, "", []string{"CREATE", "public", "%[1]s_app"}},
		{"CREATE for everyone", `GRANT CREATE ON SCHEMA public TO PUBLIC`, MigrationPreflightSearchPath, "", []string{"CREATE", "public", "PUBLIC"}},
		{"another search path", "", "", "", []string{"search path"}},
		{"uuid-ossp owned by another role", `GRANT CREATE ON DATABASE "%[1]s" TO "%[1]s_app"; GRANT CREATE ON SCHEMA public TO "%[1]s_app";
			SET ROLE "%[1]s_app"; CREATE EXTENSION "uuid-ossp"; RESET ROLE;
			REVOKE CREATE ON SCHEMA public FROM "%[1]s_app"; REVOKE CREATE ON DATABASE "%[1]s" FROM "%[1]s_app"`, MigrationPreflightSearchPath, "", []string{"extension uuid-ossp", "owned by %[1]s_app"}},
		{"uuid-ossp in another schema", `CREATE SCHEMA elsewhere; CREATE EXTENSION "uuid-ossp" SCHEMA elsewhere`, MigrationPreflightSearchPath, "", []string{"uuid-ossp", "elsewhere"}},
	} {
		t.Run(tc.label, func(t *testing.T) {
			f := audittest.New(t)
			name := f.TwoRoleDatabase(false)
			admin := openWithPath(t, f, name, audittest.Superuser, "")
			if tc.prepare != "" {
				if err := admin.Exec(strings.ReplaceAll(tc.prepare, "%[1]s", name)).Error; err != nil {
					t.Fatal(err)
				}
			}
			login := name + "_mig"
			if tc.login != "" {
				login = strings.ReplaceAll(tc.login, "%[1]s", name)
			}
			migration := openWithPath(t, f, name, audittest.Migration, tc.path)
			err := Migrate(t.Context(), migration, Options{
				TwoRole: &TwoRole{MigrationLogin: login, Runtime: openWithPath(t, f, name, audittest.App, "")},
				hook:    func(string) error { return reached },
			})
			if len(tc.names) == 0 {
				if !errors.Is(err, reached) {
					t.Fatalf("a sound setup did not reach the migration: %v", err)
				}
			} else {
				if err == nil || errors.Is(err, reached) {
					t.Fatalf("the migration was not refused: %v", err)
				}
				for _, want := range tc.names {
					if want = strings.ReplaceAll(want, "%[1]s", name); !strings.Contains(err.Error(), want) {
						t.Errorf("the refusal does not name %q: %v", want, err)
					}
				}
			}
			var relations int64
			if err := admin.Raw(`SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace`).Scan(&relations).Error; err != nil {
				t.Fatal(err)
			}
			if relations != 0 {
				t.Errorf("%d relations exist before the migration", relations)
			}
		})
	}
}

func TestTwoRolePreflightSearchPath(t *testing.T) {
	f := audittest.New(t)
	name := f.TwoRoleDatabase(false)
	migration := openWithPath(t, f, name, audittest.Migration, MigrationPreflightSearchPath)
	runtime := openWithPath(t, f, name, audittest.App, "")
	paths := map[string]string{}
	if err := migration.Callback().Row().Before("gorm:row").Register("test:preflight_search_path", func(tx *gorm.DB) {
		query := tx.Statement.SQL.String()
		switch {
		case strings.Contains(query, "pg_try_advisory_lock"):
			query = "taking the lock"
		case strings.Contains(query, "AS schema_owner"):
			query = "reading the migration login"
		default:
			return
		}
		var path string
		if err := tx.Statement.ConnPool.QueryRowContext(tx.Statement.Context, "SHOW search_path").Scan(&path); err != nil {
			t.Fatal(err)
		}
		paths[query] = path
	}); err != nil {
		t.Fatal(err)
	}
	reached := errors.New("the migration was reached")
	err := Migrate(t.Context(), migration, Options{
		TwoRole: &TwoRole{MigrationLogin: name + "_mig", Runtime: runtime},
		hook:    func(string) error { return reached },
	})
	if !errors.Is(err, reached) {
		t.Fatalf("a sound setup did not reach the migration: %v", err)
	}
	for _, step := range []string{"taking the lock", "reading the migration login"} {
		if path := paths[step]; path != "pg_catalog, pg_temp" {
			t.Errorf("%s used search path %q, want pg_catalog, pg_temp", step, path)
		}
	}
}

func TestTwoRolePreflightRefusesObjectsAfterCreateIsRevoked(t *testing.T) {
	for _, tc := range []struct {
		object string
		create string
	}{
		{"leftover_table", "CREATE TABLE public.leftover_table (id integer)"},
		{"leftover_function", "CREATE FUNCTION public.leftover_function() RETURNS integer LANGUAGE sql AS 'SELECT 1'"},
		{"leftover_type", "CREATE TYPE public.leftover_type AS ENUM ('example')"},
	} {
		t.Run(tc.object, func(t *testing.T) {
			f := audittest.New(t)
			name := f.TwoRoleDatabase(false)
			admin := openWithPath(t, f, name, audittest.Superuser, "")
			migration := openWithPath(t, f, name, audittest.Migration, MigrationPreflightSearchPath)
			runtime := openWithPath(t, f, name, audittest.App, "")
			owner := name + "_app"
			mustExec(t, admin, `GRANT CREATE ON SCHEMA public TO "`+owner+`"`)
			mustExec(t, runtime, tc.create)
			mustExec(t, admin, `REVOKE CREATE ON SCHEMA public FROM "`+owner+`"`)

			reached := errors.New("the migration was reached")
			err := Migrate(t.Context(), migration, Options{
				TwoRole: &TwoRole{MigrationLogin: name + "_mig", Runtime: runtime},
				hook:    func(string) error { return reached },
			})
			if !errors.Is(err, errNotMigrationLogin) || !strings.Contains(err.Error(), "public."+tc.object) || !strings.Contains(err.Error(), owner) {
				t.Fatalf("want preflight refusal naming the remaining object and its owner, got %v", err)
			}
		})
	}
}

// TestTwoRoleMigration proves the parts of AC-07 and AC-10 that go through the whole migration: it runs
// on the migration login and leaves the runtime login able to serve; and when the audit step refuses a
// later release's start, the application migrations before it stay, the version is published only by the
// start after the correction, and a table that start created is the runtime login's to use.
func TestTwoRoleMigration(t *testing.T) {
	f := audittest.New(t)
	name := f.TwoRoleDatabase(false)
	admin := openWithPath(t, f, name, audittest.Superuser, "")
	migration := openWithPath(t, f, name, audittest.Migration, MigrationPreflightSearchPath)
	runtime := openWithPath(t, f, name, audittest.App, "")
	migrate := func() error {
		return Migrate(t.Context(), migration, Options{TwoRole: &TwoRole{MigrationLogin: name + "_mig", Runtime: runtime}})
	}
	versions := func(when string, published, inProgress int) {
		t.Helper()
		p, i, err := RecordedVersion(t.Context(), runtime)
		if err != nil {
			t.Fatalf("%s: the runtime login reads the version: %v", when, err)
		}
		if p != published || i != inProgress {
			t.Errorf("%s: published %d and in progress %d, want %d and %d", when, p, i, published, inProgress)
		}
	}
	privileges := func() (held string) {
		t.Helper()
		if err := admin.Raw(`SELECT string_agg(p, ',' ORDER BY p) FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE']) p WHERE has_table_privilege(?, ?, p)`, name+"_app", "public.audit_logs").Scan(&held).Error; err != nil {
			t.Fatal(err)
		}
		return held
	}
	if err := migrate(); err != nil {
		t.Fatalf("the first migration: %v", err)
	}
	versions("after the first migration", baseVersion, baseVersion)
	if err := runtime.Exec(`INSERT INTO organizations (id, name, cost_estimation_enabled, ansible_job_retention_days) VALUES (uuid_generate_v4(), 'two-role', false, 0)`).Error; err != nil {
		t.Errorf("the runtime login cannot serve: %v", err)
	}
	if err := runtime.Exec(`UPDATE schema_version SET version = 1`).Error; err == nil {
		t.Error("the runtime login can write the schema version")
	}
	before := privileges()

	// The next release starts while a privilege has drifted and one of its tables does not exist yet.
	next := baseVersion + 1
	versionOverride = strconv.Itoa(next)
	t.Cleanup(func() { versionOverride = "" })
	mustExec(t, admin, `DROP TABLE run_images`)
	mustExec(t, admin, `REVOKE INSERT ON audit_logs FROM "`+name+`_app"`)
	if err := migrate(); err == nil || !strings.Contains(err.Error(), "INSERT on public.audit_logs") {
		t.Fatalf("the drifted start = %v, want a refusal naming INSERT on public.audit_logs", err)
	}
	versions("after the refusal", baseVersion, next)
	if exists, err := tableExists(admin, "run_images"); err != nil || !exists {
		t.Errorf("the application migration before the refusal did not stay (%v)", err)
	}
	mustExec(t, admin, `GRANT INSERT ON audit_logs TO "`+name+`_app"`)
	if err := migrate(); err != nil {
		t.Fatalf("the start after the correction: %v", err)
	}
	versions("after the correction", next, next)
	if err := runtime.Exec(`DELETE FROM run_images`).Error; err != nil {
		t.Errorf("the runtime login cannot use a table a later start created: %v", err)
	}
	if after := privileges(); after != before {
		t.Errorf("the runtime login holds %s on audit_logs, before it held %s", after, before)
	}
}

// TestTwoRolePreflightMigrationRecords proves that a start is refused, before it reads the recorded
// version, when the runtime login could write one of the tables the migration records itself in.
func TestTwoRolePreflightMigrationRecords(t *testing.T) {
	f := audittest.New(t)
	name := f.TwoRoleDatabase(false)
	admin := openWithPath(t, f, name, audittest.Superuser, "")
	migration := openWithPath(t, f, name, audittest.Migration, MigrationPreflightSearchPath)
	runtime := openWithPath(t, f, name, audittest.App, "")
	options := func(hook func(string) error) Options {
		return Options{TwoRole: &TwoRole{MigrationLogin: name + "_mig", Runtime: runtime}, hook: hook}
	}
	if err := Migrate(t.Context(), migration, options(nil)); err != nil {
		t.Fatalf("the first migration: %v", err)
	}
	app, other := `"`+name+`_app"`, `"`+name+`_other"`
	for _, tc := range []struct{ label, do, undo, names string }{
		{"a table privilege", "GRANT UPDATE ON public.schema_version TO " + app, "REVOKE UPDATE ON public.schema_version FROM " + app, "UPDATE on public.schema_version"},
		{"a column privilege", "GRANT INSERT (name) ON public.schema_migration_steps TO " + app, "REVOKE INSERT (name) ON public.schema_migration_steps FROM " + app, "INSERT on a column of public.schema_migration_steps"},
		{
			"a role reachable only with SET ROLE",
			"GRANT DELETE ON public.schema_migration_seed TO " + other + "; GRANT " + other + " TO " + app + " WITH INHERIT FALSE",
			"REVOKE " + other + " FROM " + app + "; REVOKE DELETE ON public.schema_migration_seed FROM " + other,
			"DELETE on public.schema_migration_seed",
		},
	} {
		t.Run(tc.label, func(t *testing.T) {
			mustExec(t, admin, tc.do)
			defer mustExec(t, admin, tc.undo)
			reached := errors.New("the recorded version was read")
			err := Migrate(t.Context(), migration, options(func(string) error { return reached }))
			if err == nil || errors.Is(err, reached) || !strings.Contains(err.Error(), tc.names) {
				t.Fatalf("want a refusal naming %q before the recorded version is read, got %v", tc.names, err)
			}
		})
	}
	if err := Migrate(t.Context(), migration, options(nil)); err != nil {
		t.Errorf("a start with everything put back: %v", err)
	}
}

func TestTwoRoleQuotedMigrationLogin(t *testing.T) {
	f := audittest.New(t)
	name := f.TwoRoleDatabase(false)
	admin := openWithPath(t, f, name, audittest.Superuser, "")
	dsn, err := f.DSN(name, audittest.Migration)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	oldLogin, login := u.User.Username(), name+" Migration"
	password, _ := u.User.Password()
	if err := admin.Exec(`ALTER ROLE "` + oldLogin + `" RENAME TO "` + login + `"`).Error; err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := admin.Exec(`ALTER ROLE "` + login + `" RENAME TO "` + oldLogin + `"`).Error; err != nil {
			t.Error(err)
		}
	}()
	u.User = url.UserPassword(login, password)
	q := u.Query()
	q.Set("search_path", MigrationPreflightSearchPath)
	u.RawQuery = q.Encode()
	migration, err := dbtest.Open(t, u.String(), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := migration.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	runtime := openWithPath(t, f, name, audittest.App, "")
	for range 2 {
		if err := Migrate(t.Context(), migration, Options{TwoRole: &TwoRole{MigrationLogin: login, Runtime: runtime}}); err != nil {
			t.Fatal(err)
		}
	}
}
