// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A job template PATCH writes only what it names, under the template's lock (#1330): an unrelated
// edit never puts back a retention, binding or pool another writer just changed, and the credential
// set is replaced in the same transaction as the columns.
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/ansible/ -run 'TestJobTemplateUpdate'

//go:build integration

package ansible

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func (f *neighbourScopeFixture) templatePath() string {
	return "/api/v2/ansible/job-templates/" + f.template.String()
}

func (f *neighbourScopeFixture) patchTemplate(t *testing.T, attrs map[string]any, toOne map[string]string, credentials []string) (int, []byte) {
	t.Helper()
	return f.call(t, http.MethodPatch, f.templatePath(), neighbourDocument(t, "ansible-job-templates", attrs, toOne, credentials))
}

func (f *neighbourScopeFixture) storedTemplate(t *testing.T) models.AnsibleJobTemplate {
	t.Helper()
	var row models.AnsibleJobTemplate
	if err := f.db.First(&row, "id = ?", f.template).Error; err != nil {
		t.Fatalf("reading the template: %v", err)
	}
	return row
}

// AC-01: a description edit behind a concurrent retention change keeps the retention, and the
// cleanup then keeps the jobs the retention protects.
func TestJobTemplateUpdate_KeepsAConcurrentRetention(t *testing.T) {
	f := setupNeighbourScope(t)

	holder := holdRow(t, f.db, "ansible_job_templates", f.template, "retention_days = 0")
	var code int
	var body []byte
	done := inBackground(func() { code, body = f.patchTemplate(t, map[string]any{"description": "edited"}, nil, nil) })
	holder.commitBehind(t, f.db, done)
	if code != http.StatusOK {
		t.Fatalf("PATCH = %d, want 200 (%s)", code, body)
	}
	row := f.storedTemplate(t)
	if row.Description != "edited" {
		t.Errorf("description %q, want edited", row.Description)
	}
	if row.RetentionDays == nil || *row.RetentionDays != 0 {
		t.Fatalf("retention_days %v, want 0 kept from the concurrent writer", row.RetentionDays)
	}

	// A finished job older than the organization's retention, and a newer one (the newest job of a
	// template is always kept, so the old one is the one the retention decides).
	old := &models.AnsibleJob{ID: uuid.New(), ProjectID: f.projectID, InventoryID: f.inventory, TemplateID: &f.template, JobType: "run", Status: models.AnsibleJobStatusSuccessful}
	recent := &models.AnsibleJob{ID: uuid.New(), ProjectID: f.projectID, InventoryID: f.inventory, TemplateID: &f.template, JobType: "run", Status: models.AnsibleJobStatusSuccessful}
	for _, j := range []*models.AnsibleJob{old, recent} {
		if err := f.db.Create(j).Error; err != nil {
			t.Fatal(err)
		}
	}
	f.exec(t, "UPDATE ansible_jobs SET created_at = ? WHERE id = ?", time.Now().AddDate(0, 0, -400), old.ID)
	var project models.Project
	if err := f.db.First(&project, "id = ?", f.projectID).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := repository.NewAnsibleJobRepository(f.db).CleanupExpiredJobs(project.OrganizationID, 90); err != nil {
		t.Fatalf("CleanupExpiredJobs: %v", err)
	}
	if n := f.rows(t, "SELECT count(*) FROM ansible_jobs WHERE id = ?", old.ID); n != 1 {
		t.Error("the cleanup deleted a job the template's retention of 0 keeps")
	}
}

// AC-02: the UPDATE sets only the named and derived columns and updated_at.
func TestJobTemplateUpdate_WritesOnlyTheNamedColumns(t *testing.T) {
	f := setupNeighbourScope(t)
	// A minute old, so the stored and the returned updated_at can only match the old one if the
	// update did not set it, even at the second precision the response carries (R-2 AC-02).
	f.exec(t, "UPDATE ansible_job_templates SET updated_at = now() - interval '1 minute' WHERE id = ?", f.template)
	before := f.storedTemplate(t)

	rec := recordSQL(t, f.db)
	code, body := f.patchTemplate(t, map[string]any{"limit": "web"}, nil, nil)
	if code != http.StatusOK {
		t.Fatalf("PATCH limit = %d (%s)", code, body)
	}
	var doc struct {
		Data storedAsSentResource `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decoding the response: %v", err)
	}
	if got := rec.updatedColumns("ansible_job_templates"); !reflect.DeepEqual(got, [][]string{{"limit", "updated_at"}}) {
		t.Errorf("UPDATE columns %v, want [[limit updated_at]]", got)
	}
	after := f.storedTemplate(t)
	if !after.UpdatedAt.After(before.UpdatedAt) {
		t.Errorf("updated_at %v did not move past %v", after.UpdatedAt, before.UpdatedAt)
	}
	if got, want := doc.Data.Attributes["updated-at"], after.UpdatedAt.UTC().Format(time.RFC3339); got != want {
		t.Errorf("response updated-at %v, want the stored %s", got, want)
	}

	f.exec(t, "UPDATE ansible_job_templates SET retention_days = 30 WHERE id = ?", f.template)
	if code, body := f.patchTemplate(t, map[string]any{"retention-days": -1}, nil, nil); code != http.StatusOK {
		t.Fatalf("PATCH retention-days -1 = %d (%s)", code, body)
	}
	if row := f.storedTemplate(t); row.RetentionDays != nil {
		t.Errorf("retention_days %v, want NULL", *row.RetentionDays)
	}

	f.exec(t, "UPDATE ansible_job_templates SET allow_callbacks = false, host_config_key = '' WHERE id = ?", f.template)
	rec2 := recordSQL(t, f.db)
	if code, body := f.patchTemplate(t, map[string]any{"allow-callbacks": true}, nil, nil); code != http.StatusOK {
		t.Fatalf("PATCH allow-callbacks = %d (%s)", code, body)
	}
	if row := f.storedTemplate(t); !row.AllowCallbacks || row.HostConfigKey == "" {
		t.Errorf("allow_callbacks %v host_config_key %q, want true and a generated key", row.AllowCallbacks, row.HostConfigKey)
	}
	if got := rec2.updatedColumns("ansible_job_templates"); !reflect.DeepEqual(got, [][]string{{"allow_callbacks", "host_config_key", "updated_at"}}) {
		t.Errorf("UPDATE columns %v, want [[allow_callbacks host_config_key updated_at]]", got)
	}
}

// AC-02 (R-4 F-08): the response is the row the PATCH's own transaction stored, with its
// credentials, and no read of the template after the commit supplies it.
func TestJobTemplateUpdate_AnswersFromItsOwnTransaction(t *testing.T) {
	f := setupNeighbourScope(t)
	reads := watchReadsAfterWrite(t, f.db, "ansible_job_templates")
	code, body := f.patchTemplate(t, map[string]any{"description": "answered in the transaction"}, nil, []string{f.sshCred})
	if code != http.StatusOK {
		t.Fatalf("PATCH = %d (%s)", code, body)
	}
	if n := reads.count(); n != 0 {
		t.Errorf("%d read(s) of the template after its write, outside the transaction; want the response from the transaction's own reread", n)
	}
	var doc struct {
		Data struct {
			Attributes    map[string]any `json:"attributes"`
			Relationships struct {
				Credentials struct {
					Data []struct {
						ID string `json:"id"`
					} `json:"data"`
				} `json:"credentials"`
			} `json:"relationships"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decoding the response: %v", err)
	}
	if got := doc.Data.Attributes["description"]; got != "answered in the transaction" {
		t.Errorf("response description %v, want the stored one", got)
	}
	if got := doc.Data.Relationships.Credentials.Data; len(got) != 1 || got[0].ID != f.sshCred {
		t.Errorf("response credentials %v, want exactly the replaced set [%s]", got, f.sshCred)
	}
}

// AC-02: the identity check is judged against the locked row. The holder gives the template a
// binding of another pool; a PATCH that moves it to a pool that does not offer that binding is
// refused, and neither change is lost.
func TestJobTemplateUpdate_JudgesTheIdentityOnTheLockedRow(t *testing.T) {
	f := setupNeighbourScope(t)
	var project models.Project
	if err := f.db.First(&project, "id = ?", f.projectID).Error; err != nil {
		t.Fatal(err)
	}
	sfx := uuid.NewString()[:6]
	poolA := &models.AgentPool{ID: uuid.New(), OrganizationID: project.OrganizationID, Name: "trace-a-" + sfx, OrganizationScoped: true}
	poolB := &models.AgentPool{ID: uuid.New(), OrganizationID: project.OrganizationID, Name: "trace-b-" + sfx, OrganizationScoped: true}
	foreign := &models.IdentityBinding{ID: uuid.New(), OrganizationID: project.OrganizationID, AgentPoolID: poolB.ID, Name: "trace-b-" + sfx, Mechanism: models.IdentityMechanismAWSIRSA, ServiceAccount: "sw-b"}
	for _, row := range []any{poolA, poolB, foreign} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		f.db.Model(&models.AnsibleJobTemplate{}).Where("project_id = ?", f.projectID).Updates(map[string]any{"identity_binding_id": nil, "agent_pool_id": nil})
		f.db.Where("id = ?", foreign.ID).Delete(&models.IdentityBinding{})
		f.db.Where("id IN ?", []uuid.UUID{poolA.ID, poolB.ID}).Delete(&models.AgentPool{})
	})

	holder := holdRow(t, f.db, "ansible_job_templates", f.template, "identity_binding_id = ?", foreign.ID)
	var code int
	var body []byte
	done := inBackground(func() {
		code, body = f.patchTemplate(t, map[string]any{}, map[string]string{"agent-pool": poolA.ID.String()}, nil)
	})
	holder.commitBehind(t, f.db, done)
	if code != http.StatusUnprocessableEntity {
		t.Errorf("PATCH agent-pool behind a foreign binding = %d, want 422 (%s)", code, body)
	}
	row := f.storedTemplate(t)
	if row.AgentPoolID != nil {
		t.Errorf("agent_pool_id %v, want unchanged (NULL)", *row.AgentPoolID)
	}
	if row.IdentityBindingID == nil || *row.IdentityBindingID != foreign.ID {
		t.Errorf("identity_binding_id %v, want the holder's binding kept", row.IdentityBindingID)
	}
}

func (f *neighbourScopeFixture) templateCredentials(t *testing.T) []string {
	t.Helper()
	got := f.credentialsOf(t, "ansible_job_template_credentials", "ansible_job_template_id", f.template.String())
	slices.Sort(got)
	return got
}

// AC-18: the credential set is replaced exactly, atomically with the columns.
func TestJobTemplateUpdate_ReplacesTheCredentialSetInOneTransaction(t *testing.T) {
	f := setupNeighbourScope(t)
	want := []string{f.sshCred, f.awsCred}
	slices.Sort(want)

	if code, body := f.patchTemplate(t, map[string]any{}, nil, []string{f.sshCred, f.awsCred}); code != http.StatusOK {
		t.Fatalf("replace with two = %d (%s)", code, body)
	}
	if got := f.templateCredentials(t); !reflect.DeepEqual(got, want) {
		t.Errorf("set %v, want %v", got, want)
	}
	if code, body := f.patchTemplate(t, map[string]any{"description": "kept set"}, nil, nil); code != http.StatusOK {
		t.Fatalf("omit the relationship = %d (%s)", code, body)
	}
	if got := f.templateCredentials(t); !reflect.DeepEqual(got, want) {
		t.Errorf("omitting the relationship changed the set to %v", got)
	}
	if code, body := f.patchTemplate(t, map[string]any{}, nil, []string{}); code != http.StatusOK {
		t.Fatalf("replace with none = %d (%s)", code, body)
	}
	if got := f.templateCredentials(t); len(got) != 0 {
		t.Errorf("an empty array left %v", got)
	}

	// Two concurrent replacements leave one complete requested set. Both wait behind a held lock
	// on the template before either runs, so they overlap (R-2 AC-18).
	holder := holdRow(t, f.db, "ansible_job_templates", f.template, "")
	var c1, c2 int
	d1 := inBackground(func() { c1, _ = f.patchTemplate(t, map[string]any{}, nil, []string{f.sshCred}) })
	d2 := inBackground(func() { c2, _ = f.patchTemplate(t, map[string]any{}, nil, []string{f.awsCred}) })
	waitUntilNBlocked(t, f.db, holder.pid, 2)
	if err := holder.tx.Commit().Error; err != nil {
		t.Fatal(err)
	}
	<-d1
	<-d2
	if c1 != http.StatusOK || c2 != http.StatusOK {
		t.Fatalf("concurrent replacements = %d and %d, want 200 and 200", c1, c2)
	}
	if got := f.templateCredentials(t); !reflect.DeepEqual(got, []string{f.sshCred}) && !reflect.DeepEqual(got, []string{f.awsCred}) {
		t.Errorf("concurrent replacements left %v, want exactly one of the two sets", got)
	}

	// An attach that fails rolls back the columns and the links together.
	f.exec(t, "DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", f.template)
	f.exec(t, "INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", f.template, f.sshCred)
	f.exec(t, "UPDATE ansible_job_templates SET description = 'before the failed attach' WHERE id = ?", f.template)
	const hook = "test:fail-template-credential-link"
	if err := f.db.Callback().Raw().Before("gorm:raw").Register(hook, func(d *gorm.DB) {
		if strings.Contains(d.Statement.SQL.String(), "INSERT INTO ansible_job_template_credentials") {
			_ = d.AddError(errors.New("injected link failure"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	code, body := f.patchTemplate(t, map[string]any{"description": "after the failed attach"}, nil, []string{f.awsCred})
	if err := f.db.Callback().Raw().Remove(hook); err != nil {
		t.Fatal(err)
	}
	if code != http.StatusInternalServerError {
		t.Errorf("PATCH with a failing attach = %d, want 500 (%s)", code, body)
	}
	if row := f.storedTemplate(t); row.Description != "before the failed attach" {
		t.Errorf("description %q after a failed attach, want the old one", row.Description)
	}
	if got := f.templateCredentials(t); !reflect.DeepEqual(got, []string{f.sshCred}) {
		t.Errorf("set %v after a failed attach, want the previous [%s]", got, f.sshCred)
	}
}

// R-2 F-01: a standalone attach takes the template's lock before its one-per-type check, so it
// cannot validate against the old set while a PATCH replaces it and then insert a second
// credential of a type that allows one.
func TestJobTemplateUpdate_AStandaloneAttachWaitsForAReplacement(t *testing.T) {
	f := setupNeighbourScope(t)
	var project models.Project
	if err := f.db.First(&project, "id = ?", f.projectID).Error; err != nil {
		t.Fatal(err)
	}
	second := &models.AnsibleCredential{ID: uuid.New(), OrganizationID: project.OrganizationID, Name: "attach-race-ssh-" + uuid.NewString()[:6], Type: models.CredentialTypeSSH}
	if err := f.db.Create(second).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Exec("DELETE FROM ansible_job_template_credentials WHERE ansible_credential_id = ?", second.ID)
		f.db.Where("id = ?", second.ID).Delete(&models.AnsibleCredential{})
	})

	// The replacement, as a PATCH's transaction makes it: the template locked, the set replaced
	// with one SSH credential, not yet committed.
	holder := holdRow(t, f.db, "ansible_job_templates", f.template, "")
	if err := holder.tx.Exec("DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", f.template).Error; err != nil {
		t.Fatal(err)
	}
	if err := holder.tx.Exec("INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", f.template, f.sshCred).Error; err != nil {
		t.Fatal(err)
	}
	var code int
	var body []byte
	done := inBackground(func() {
		code, body = f.call(t, http.MethodPost, "/api/v2/ansible/job-templates/"+f.template.String()+"/credentials",
			`{"data":{"type":"ansible-credentials","id":"`+second.ID.String()+`"}}`)
	})
	holder.commitBehind(t, f.db, done)
	if code != http.StatusConflict {
		t.Errorf("attach of a second SSH credential behind the replacement = %d (%s), want 409", code, body)
	}
	if got := f.templateCredentials(t); !reflect.DeepEqual(got, []string{f.sshCred}) {
		t.Errorf("set %v, want only the replacement's [%s]", got, f.sshCred)
	}
}

// waitUntilNBlocked returns once n backends of this database wait on a lock while writing the job
// templates table: the first request waits on the holder, the next ones on the request ahead of
// them, so only the first names the holder among its blockers.
func waitUntilNBlocked(t *testing.T, db *gorm.DB, _ int, n int) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		var waiting int
		if err := db.Raw(`SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock' AND cardinality(pg_blocking_pids(pid)) > 0
			AND query ILIKE '%ansible_job_templates%'`).Scan(&waiting).Error; err != nil {
			t.Fatalf("reading the lock waits: %v", err)
		}
		if waiting >= n {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("fewer than %d backends waited on the held lock", n)
}
