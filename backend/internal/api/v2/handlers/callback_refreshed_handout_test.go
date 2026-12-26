// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What the launcher receives for a callback's job whose host a refresh added (#1647). The response is
// recorded for TestEngine_RefreshedCallbackConnectsToItsCaller, which runs it in the job image.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set.

//go:build integration

package handlers

import (
	"bytes"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	ansiblehandlers "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/ansible"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

var updateHandout = flag.Bool("update", false, "rewrite the recorded handout of a refreshed callback's job")

const refreshedHandout = "../../../executor/ansibleexec/testdata/callback_refreshed_handout.json"

// refreshedHost is the caller as its source lists it, with settings on every level that would take the
// job elsewhere. The port stands for the one the engine test's SSH server gets.
const refreshedHost = `{
	"_meta": {"hostvars": {
		"web1": {"ansible_host": "127.0.0.1", "ansible_port": 2222, "ansible_ssh_host": "127.0.0.2", "ansible_ssh_common_args": "-o HostName=127.0.0.2", "role": "web"},
		"web2": {"ansible_host": "127.0.0.2"}
	}},
	"all": {"children": ["web"], "vars": {"ansible_connection": "local"}},
	"web": {"hosts": ["web1", "web2"], "vars": {"ansible_ssh_args": "-o HostName=127.0.0.2"}}
}`

// AC-04, AC-05: a machine that no inventory lists calls, a refresh adds it, and a launcher claims its job.
func TestAnsibleArtifacts_RefreshedProvisioningCallback(t *testing.T) {
	f := setupWaitingRun(t)
	f.h.inventoryService = ansible.NewInventoryService(repository.NewAnsibleInventoryRepository(f.db), repository.NewOrganizationRepository(f.db))
	f.publish(t, strings.Repeat("a", 40))
	source := f.refreshedInventory(t)
	t.Cleanup(func() {
		f.db.Where("inventory_id = ?", f.inventory).Delete(&models.AnsibleInventoryHost{})
		f.db.Where("inventory_id = ?", f.inventory).Delete(&models.AnsibleInventoryGroup{})
	})
	if err := f.db.Model(f.tmpl).Updates(map[string]any{"name": "callback", "allow_callbacks": true, "host_config_key": "callback-key"}).Error; err != nil {
		t.Fatal(err)
	}

	// The engine test logs in with a key of its own.
	if err := f.db.Exec("DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", f.tmpl.ID).Error; err != nil {
		t.Fatal(err)
	}

	router := gin.New()
	router.POST("/api/v2/ansible/job-templates/:id/callback", ansiblehandlers.NewProvisioningCallbackHandler(repository.NewAnsibleJobTemplateRepository(f.db), f.jobs).Handle)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/ansible/job-templates/"+f.tmpl.ID.String()+"/callback", strings.NewReader(`{"host_config_key":"callback-key"}`))
	req.RemoteAddr = "127.0.0.1:4000"
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	var doc struct {
		Data struct {
			ID uuid.UUID `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); rec.Code != http.StatusCreated || err != nil {
		t.Fatalf("callback: status %d, %v (%s)", rec.Code, err, rec.Body.String())
	}
	f.wantHeld(t, doc.Data.ID)

	var sync models.WorkItem
	if err := f.db.First(&sync, "inventory_source_id = ?", source).Error; err != nil {
		t.Fatalf("reading the refresh the callback asked for: %v", err)
	}
	hosted := f.hostedRunner(t)
	f.claimHosted(t, hosted, &sync, "refresh")
	done := JobCompleteRequest{RunnerID: hosted.ID.String(), Status: "completed", WorkResult: &runnercontract.WorkResult{Inventory: []byte(refreshedHost)}}
	if rec := runnerDo(t, f.r, "refresh", http.MethodPost, "/api/v2/runner/jobs/"+sync.ID+"/complete", done); rec.Code != http.StatusOK {
		t.Fatalf("completing the refresh: %d %s", rec.Code, rec.Body.String())
	}
	f.release(t, doc.Data.ID)
	answer := f.artifacts(t, f.claimJob(t, doc.Data.ID), doc.Data.ID)
	if answer.Code != http.StatusOK {
		t.Fatalf("artifacts: %d %s", answer.Code, answer.Body.String())
	}

	var indented bytes.Buffer
	if err := json.Indent(&indented, answer.Body.Bytes(), "", "  "); err != nil {
		t.Fatal(err)
	}
	got := append(steady(indented.Bytes()), '\n')
	if *updateHandout {
		if err := os.WriteFile(refreshedHandout, got, 0o644); err != nil { //nolint:gosec // the job image's user reads the fixture
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(refreshedHandout)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("the handout differs from %s; run this test with -args -update, then the engine test that reads it:\n%s", refreshedHandout, got)
	}
}

// steady replaces what differs from one run to the next, IDs, times and the suffixes of seeded names, and
// what a compressor decides about the playbook's archive.
func steady(document []byte) []byte {
	for _, volatile := range []struct{ pattern, with string }{
		{`[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}`, uuid.Nil.String()},
		{`\d{4}-\d\d-\d\dT[0-9:.]+(Z|[+-]\d\d:\d\d)`, "2026-12-26T00:00:00Z"},
		{`"size_bytes": \d+`, `"size_bytes": 0`},
		{`"[0-9a-f]{64}"`, `"` + strings.Repeat("0", 64) + `"`},
		{`-[0-9a-f]{8}\b([^-]|$)`, "-seeded$1"},
	} {
		document = regexp.MustCompile(volatile.pattern).ReplaceAll(document, []byte(volatile.with))
	}
	return document
}
