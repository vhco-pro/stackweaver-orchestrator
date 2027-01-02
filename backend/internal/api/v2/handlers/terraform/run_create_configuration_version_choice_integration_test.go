// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Which configuration version a run create uses (#1227), as Terraform Enterprise's runs and
// configuration versions APIs describe it:
//
//   - a run that names none uses the workspace's latest configuration version that a run can use:
//     a pending or errored one "cannot be used to create new runs", and a speculative one "may only
//     be used to create runs which are speculative", so a newer one in any of those states does not
//     displace an older uploaded one;
//   - a run that names a speculative configuration version and asks for plan-only false is refused
//     with 422, TFE's answer for a request body it cannot accept. A run that leaves plan-only unset
//     takes it from the version, as TFE's documented default says, and is a plan-only run. A destroy
//     (`terraform plan -destroy`) is left to the speculative destroy plan of #1078.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run 'TestRunCreateConfigurationVersion'

//go:build integration

package terraform

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
)

// postRunDocument creates a run of the fixture's workspace with the attributes, naming the
// configuration version when one is given.
func (f *runCreateScopeFixture) postRunDocument(t *testing.T, attributes map[string]any, configurationVersion string) *httptest.ResponseRecorder {
	t.Helper()
	relationships := map[string]any{
		"workspace": map[string]any{"data": map[string]any{"type": "workspaces", "id": f.workspace}},
	}
	if configurationVersion != "" {
		relationships["configuration-version"] = map[string]any{"data": map[string]any{"type": "configuration-versions", "id": configurationVersion}}
	}
	body, err := json.Marshal(map[string]any{"data": map[string]any{
		"type": "runs", "attributes": attributes, "relationships": relationships,
	}})
	if err != nil {
		t.Fatalf("marshalling the request document: %v", err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runs", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/vnd.api+json")
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

// seedConfigurationVersion writes a configuration version of the fixture's workspace, created
// minutes after a fixed base so the order of creation is the order of the calls.
func (f *runCreateScopeFixture) seedConfigurationVersion(t *testing.T, status models.ConfigurationVersionStatus, speculative bool, minute int) *models.ConfigurationVersion {
	t.Helper()
	cv := &models.ConfigurationVersion{
		WorkspaceID: f.workspace, Status: status, Speculative: speculative,
		CreatedAt: time.Now().Add(-time.Hour).Add(time.Duration(minute) * time.Minute),
	}
	if err := f.db.Create(cv).Error; err != nil {
		t.Fatalf("seeding a configuration version: %v", err)
	}
	return cv
}

func setupRunCreateConfigurationVersions(t *testing.T) *runCreateScopeFixture {
	t.Helper()
	f := setupRunCreateScope(t)
	if err := testschema.Ensure(f.db); err != nil {
		t.Fatalf("migrating configuration versions: %v", err)
	}
	return f
}

func TestRunCreateConfigurationVersion_ImplicitUsesNewestUsable(t *testing.T) {
	f := setupRunCreateConfigurationVersions(t)
	f.seedConfigurationVersion(t, models.ConfigurationVersionStatusUploaded, false, 0)
	current := f.seedConfigurationVersion(t, models.ConfigurationVersionStatusUploaded, false, 1)
	f.seedConfigurationVersion(t, models.ConfigurationVersionStatusUploaded, true, 2)
	f.seedConfigurationVersion(t, models.ConfigurationVersionStatusPending, false, 3)
	f.seedConfigurationVersion(t, models.ConfigurationVersionStatusErrored, false, 4)
	provisional := f.seedConfigurationVersion(t, models.ConfigurationVersionStatusUploaded, false, 5)
	if err := f.db.Model(provisional).Update("provisional", true).Error; err != nil {
		t.Fatal(err)
	}

	rec := f.postRunDocument(t, map[string]any{"message": "implicit configuration version"}, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("run create: %d %s", rec.Code, rec.Body.String())
	}
	var doc struct {
		Data struct {
			ID         string `json:"id"`
			Attributes struct {
				Operation string `json:"operation"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decoding the run: %v", err)
	}
	run, err := f.runRepo.GetByID(doc.Data.ID)
	if err != nil {
		t.Fatalf("loading the run: %v", err)
	}
	if run.ConfigurationVersionID == nil || *run.ConfigurationVersionID != current.ID {
		t.Fatalf("the run uses configuration version %v, want the newest uploaded non-speculative %s", run.ConfigurationVersionID, current.ID)
	}
	if run.Operation != models.RunOperationPlanAndApply {
		t.Errorf("operation %s, want plan-and-apply", run.Operation)
	}
}

func TestRunCreateConfigurationVersion_NamedSpeculativeRefusesApplyableRuns(t *testing.T) {
	f := setupRunCreateConfigurationVersions(t)
	speculative := f.seedConfigurationVersion(t, models.ConfigurationVersionStatusUploaded, true, 0)

	for name, attributes := range map[string]map[string]any{
		"an explicit plan-only false":             {"plan-only": false},
		"an explicit plan-only false, auto-apply": {"plan-only": false, "auto-apply": true},
		// A destroy that leaves plan-only unset is a speculative destroy plan; one that asks to
		// apply is refused like any other run (the D2 table of the destroy parity plan).
		"a destroy with an explicit plan-only false": {"is-destroy": true, "plan-only": false},
	} {
		t.Run(name, func(t *testing.T) {
			rec := f.postRunDocument(t, attributes, speculative.ID)
			if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "speculative") {
				t.Fatalf("%d %s, want 422 naming the speculative configuration version", rec.Code, rec.Body.String())
			}
		})
	}
	var n int64
	if err := f.db.Model(&models.Run{}).Where("configuration_version_id = ?", speculative.ID).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("%d refused run(s) were stored", n)
	}

	rec := f.postRunDocument(t, map[string]any{"message": "plan-only from the configuration version"}, speculative.ID)
	if rec.Code != http.StatusCreated {
		t.Fatalf("a run leaving plan-only unset: %d %s, want 201", rec.Code, rec.Body.String())
	}
	var run models.Run
	if err := f.db.Where("configuration_version_id = ?", speculative.ID).Take(&run).Error; err != nil {
		t.Fatalf("loading the run: %v", err)
	}
	if run.Operation != models.RunOperationPlanOnly {
		t.Errorf("operation %s, want plan-only", run.Operation)
	}
}

// A run that names no configuration version, on a workspace without VCS that has none a run can
// use, is refused before it is queued: an executor would otherwise plan with no configuration,
// and a destroy plan of the workspace's state succeeds without one.
func TestRunCreateConfigurationVersion_ImplicitWithoutUsableIsRefused(t *testing.T) {
	f := setupRunCreateConfigurationVersions(t)
	if err := f.db.Where("workspace_id = ?", f.workspace).Delete(&models.ConfigurationVersion{}).Error; err != nil {
		t.Fatal(err)
	}
	f.seedConfigurationVersion(t, models.ConfigurationVersionStatusUploaded, true, 0)
	f.seedConfigurationVersion(t, models.ConfigurationVersionStatusPending, false, 1)
	f.seedConfigurationVersion(t, models.ConfigurationVersionStatusErrored, false, 2)

	for name, attributes := range map[string]map[string]any{
		"plan and apply": {"message": "no configuration"},
		"destroy":        {"is-destroy": true},
		"plan-only":      {"plan-only": true},
	} {
		t.Run(name, func(t *testing.T) {
			rec := f.postRunDocument(t, attributes, "")
			if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), noUsableConfigurationVersionDetail) {
				t.Fatalf("%d %s, want 422 with the stated detail", rec.Code, rec.Body.String())
			}
		})
	}
	if n := f.runCount(t); n != 0 {
		t.Fatalf("%d refused run(s) were stored", n)
	}
}

func TestRunCreate_UnavailableBindingLeavesPreviousRunPlanned(t *testing.T) {
	f := setupRunCreateConfigurationVersions(t)
	cv := f.seedConfigurationVersion(t, models.ConfigurationVersionStatusUploaded, false, 0)
	previous := &models.Run{
		WorkspaceID: f.workspace, ConfigurationVersionID: &cv.ID,
		Operation: models.RunOperationPlanAndApply, Status: models.RunStatusPlanned,
	}
	if err := f.runRepo.Create(previous, f.projectA); err != nil {
		t.Fatal(err)
	}
	// A stored hosted binding reference can become unavailable if the operator renames it.
	binding := models.HostedIdentityBindingID("retired-" + uuid.NewString())
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspace).
		Update("identity_binding_id", binding).Error; err != nil {
		t.Fatal(err)
	}

	rec := f.postRunDocument(t, map[string]any{"message": "replacement"}, cv.ID)
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "identity binding") {
		t.Fatalf("run create = %d %s, want 422 naming the unavailable identity binding", rec.Code, rec.Body.String())
	}
	if count := f.runCount(t); count != 1 {
		t.Fatalf("workspace has %d runs, want only the previous run", count)
	}
	run, err := f.runRepo.GetByID(previous.ID)
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != models.RunStatusPlanned || run.CompletedAt != nil {
		t.Fatalf("previous run after rejected create = %s, completed at %v, want planned and awaiting confirmation", run.Status, run.CompletedAt)
	}
}

func TestRunCreate_RejectedInsertLeavesPreviousRunPlanned(t *testing.T) {
	f := setupRunCreateScope(t)
	previous := &models.Run{
		WorkspaceID: f.workspace, ConfigurationVersionID: &f.baseline,
		Operation: models.RunOperationPlanAndApply, Status: models.RunStatusPlanned,
	}
	if err := f.runRepo.Create(previous, f.projectA); err != nil {
		t.Fatal(err)
	}

	// JSON accepts the escaped NUL in a string. PostgreSQL rejects it in a text column.
	rec := f.postRunDocument(t, map[string]any{"message": "replacement\x00"}, f.baseline)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "Could not create the run") {
		t.Fatalf("run create = %d %s, want 500 from run creation", rec.Code, rec.Body.String())
	}
	if count := f.runCount(t); count != 1 {
		t.Fatalf("workspace has %d runs, want only the previous run", count)
	}
	run, err := f.runRepo.GetByID(previous.ID)
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != models.RunStatusPlanned || run.CompletedAt != nil {
		t.Fatalf("previous run after rejected insert = %s, completed at %v, want planned and awaiting confirmation", run.Status, run.CompletedAt)
	}

	rec = f.postRunDocument(t, map[string]any{"message": "replacement"}, f.baseline)
	if rec.Code != http.StatusCreated {
		t.Fatalf("valid replacement = %d %s, want 201", rec.Code, rec.Body.String())
	}
	run, err = f.runRepo.GetByID(previous.ID)
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != models.RunStatusPlanned || run.CompletedAt != nil {
		t.Fatalf("previous run after another was created = %s, completed at %v, want planned and awaiting confirmation", run.Status, run.CompletedAt)
	}
}
