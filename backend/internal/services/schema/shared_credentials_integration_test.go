// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
)

// The credentials an earlier release put in an organization's default project, and those a template or
// an inventory source of another project uses, become organization-wide once. One used only in its own
// project stays there, and so does one put in the default project afterwards.
func TestSharedCredentialsBecomeOrganizationWide(t *testing.T) {
	db := throwaway(t)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, `DELETE FROM schema_migration_steps WHERE name = ?`, stepSharedCredentials)

	w := seedWorld(t, db)
	defaultProject, otherProject := uuid.New(), w.project
	mustExec(t, db, `INSERT INTO projects (id, organization_id, name) VALUES (?, ?, 'default')`, defaultProject, w.org)
	// The default project step, already recorded here, chose the project an earlier release named default.
	mustExec(t, db, `UPDATE organizations SET default_project_id = ? WHERE id = ?`, defaultProject, w.org)
	addType := func(project uuid.UUID, typ string) uuid.UUID {
		t.Helper()
		id := w.credential(t, db, typ)
		mustExec(t, db, `UPDATE ansible_credentials SET project_id = ? WHERE id = ?`, project, id)
		return id
	}
	add := func(project uuid.UUID) uuid.UUID { return addType(project, "ssh") }
	projectOf := func(id uuid.UUID) string {
		t.Helper()
		return scalar[sql.NullString](t, db, `SELECT project_id::text FROM ansible_credentials WHERE id = ?`, id).String
	}

	attach := func(credential uuid.UUID) {
		t.Helper()
		mustExec(t, db, `INSERT INTO ansible_job_template_credentials VALUES (?, ?)`, w.template(t, db), credential)
	}
	sourceOf := func(typ string, config, credential, project any) {
		t.Helper()
		inventory := uuid.New()
		mustExec(t, db, `INSERT INTO ansible_inventories (id, name, organization_id, project_id, type) VALUES (?, ?, ?, ?, 'dynamic')`,
			inventory, inventory.String(), w.org, project)
		mustExec(t, db, `INSERT INTO ansible_inventory_sources (id, name, inventory_id, type, config, credential_id, update_on_launch, group_by_region, enabled)
			VALUES (?, 's', ?, ?, ?::jsonb, ?, false, false, true)`,
			uuid.New(), inventory, typ, config, credential)
	}
	source := func(credential, project any) { t.Helper(); sourceOf("aws", `{}`, credential, project) }

	// w.project owns every template here; web is a third project.
	web := uuid.New()
	mustExec(t, db, `INSERT INTO projects (id, organization_id, name) VALUES (?, ?, 'web')`, web, w.org)
	wide := map[string]uuid.UUID{
		"in the default project":                         add(defaultProject),
		"used by a template of another project":          add(web),
		"used by an inventory source of another project": addType(web, "aws"),
		"used by an Azure source that says so":           addType(web, "azure"),
		"an Azure source may fall back to":               addType(web, "azure"),
		"an Azure source without settings falls back to": addType(web, "azure"),
	}
	attach(wide["used by a template of another project"])
	source(wide["used by an inventory source of another project"], otherProject)
	sourceOf("azure", `{"auth_method":"credential"}`, wide["used by an Azure source that says so"], otherProject)
	sourceOf("azure", `{}`, wide["an Azure source may fall back to"], otherProject)
	sourceOf("azure", nil, wide["an Azure source without settings falls back to"], otherProject)
	kept := map[string]uuid.UUID{
		"unused":                  add(otherProject),
		"used in its own project": addType(otherProject, "aws"),
		"used by a source of an organization-wide inventory": addType(otherProject, "aws"),
	}
	attach(kept["used in its own project"])
	source(kept["used in its own project"], otherProject)
	source(kept["used by a source of an organization-wide inventory"], nil)
	// Each is in web, and named from w.project by something that never authenticates with it.
	unused := map[string]uuid.UUID{"of a type the source refuses": add(web), "of a custom source": add(web)}
	source(unused["of a type the source refuses"], otherProject)
	sourceOf("custom", `{}`, unused["of a custom source"], otherProject)
	for _, method := range []string{"managed_identity", "workload_identity", "oidc"} {
		id := addType(web, "azure")
		unused["left on an Azure source with "+method] = id
		sourceOf("azure", `{"auth_method":"`+method+`"}`, id, otherProject)
	}
	// The sync reads its settings without regard to letter case, and refuses one it cannot read.
	for _, config := range []string{`{"Auth_Method":"oidc"}`, `{"auth_method":7}`, `[]`, `"text"`} {
		id := addType(web, "azure")
		unused["left on an Azure source configured "+config] = id
		sourceOf("azure", config, id, otherProject)
	}
	// Another organization's credential, named by a template and a source of this one.
	theirs := seedWorld(t, db)
	foreign := theirs.credential(t, db, "aws")
	mustExec(t, db, `UPDATE ansible_credentials SET project_id = ? WHERE id = ?`, theirs.project, foreign)
	attach(foreign)
	source(foreign, otherProject)
	source(nil, otherProject) // a source without a credential widens nothing

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	for what, id := range wide {
		if got := projectOf(id); got != "" {
			t.Errorf("a credential %s is in project %s, want organization-wide", what, got)
		}
	}
	for what, id := range kept {
		if got := projectOf(id); got != otherProject.String() {
			t.Errorf("a credential %s is in %q, want its own project %s", what, got, otherProject)
		}
	}

	for what, id := range unused {
		if got := projectOf(id); got != web.String() {
			t.Errorf("a credential %s is in %q, want its own project %s", what, got, web)
		}
	}
	if got := projectOf(foreign); got != theirs.project.String() {
		t.Errorf("another organization's credential is in %q, want its own project %s", got, theirs.project)
	}

	later := add(defaultProject)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	if got := projectOf(later); got != defaultProject.String() {
		t.Errorf("a credential added after the step is in %q, want the default project", got)
	}
}

// On an upgrade that runs both steps, the credentials of the project the backfill made the default become
// organization-wide, also when that project no longer carries the name earlier releases gave it.
func TestSharedCredentialsFollowTheBackfilledDefault(t *testing.T) {
	db := throwaway(t)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, `DELETE FROM schema_migration_steps WHERE name IN (?, ?)`, stepDefaultProject, stepSharedCredentials)

	w := seedWorld(t, db) // its project, renamed from default, is the organization's oldest
	mustExec(t, db, `UPDATE projects SET created_at = now() - interval '1 hour' WHERE id = ?`, w.project)
	web := uuid.New()
	mustExec(t, db, `INSERT INTO projects (id, organization_id, name, created_at) VALUES (?, ?, 'web', now())`, web, w.org)
	inDefault, inWeb := w.credential(t, db, "ssh"), w.credential(t, db, "ssh")
	mustExec(t, db, `UPDATE ansible_credentials SET project_id = ? WHERE id = ?`, w.project, inDefault)
	mustExec(t, db, `UPDATE ansible_credentials SET project_id = ? WHERE id = ?`, web, inWeb)

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	if got := scalar[sql.NullString](t, db, `SELECT default_project_id::text FROM organizations WHERE id = ?`, w.org).String; got != w.project.String() {
		t.Fatalf("the default project is %q, want the oldest project %s", got, w.project)
	}
	if got := scalar[sql.NullString](t, db, `SELECT project_id::text FROM ansible_credentials WHERE id = ?`, inDefault).String; got != "" {
		t.Errorf("a credential of the renamed default project is in project %s, want organization-wide", got)
	}
	if got := scalar[sql.NullString](t, db, `SELECT project_id::text FROM ansible_credentials WHERE id = ?`, inWeb).String; got != web.String() {
		t.Errorf("a credential used only in its own project is in %q, want %s", got, web)
	}
}

// The log says a credential was widened only once it was: an upgrade that fails in the step rolls it back.
func TestSharedCredentialsAreLoggedOnceCommitted(t *testing.T) {
	db := throwaway(t)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, `DELETE FROM schema_migration_steps WHERE name = ?`, stepSharedCredentials)
	w := seedWorld(t, db)
	project, credential := uuid.New(), w.credential(t, db, "ssh")
	mustExec(t, db, `INSERT INTO projects (id, organization_id, name) VALUES (?, ?, 'default')`, project, w.org)
	mustExec(t, db, `UPDATE organizations SET default_project_id = ? WHERE id = ?`, project, w.org)
	mustExec(t, db, `UPDATE ansible_credentials SET project_id = ? WHERE id = ?`, project, credential)
	line := "Made Ansible credential " + credential.String() + " organization-wide: default project " + project.String()

	failed := errors.New("stopped in the step")
	var err error
	out := loggedBy(t, func() {
		err = Migrate(t.Context(), db, Options{hook: func(point string) error {
			if point == "in:"+stepSharedCredentials {
				return failed
			}
			return nil
		}})
	})
	if !errors.Is(err, failed) || strings.Contains(out, line) {
		t.Errorf("a migration that rolled the step back returned %v and logged the change %t, want %v and no line", err, strings.Contains(out, line), failed)
	}
	out = loggedBy(t, func() { err = Migrate(t.Context(), db, Options{}) })
	if err != nil || strings.Count(out, line) != 1 {
		t.Errorf("the next start returned %v and logged the change %d times, want once", err, strings.Count(out, line))
	}
}

// loggedBy returns what the logger writes while fn runs.
func loggedBy(t *testing.T, fn func()) string {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "log")
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = file
	logger.Init("info")
	defer func() {
		os.Stdout = stdout
		logger.Init("info")
		_ = file.Close()
	}()
	fn()
	out, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}
