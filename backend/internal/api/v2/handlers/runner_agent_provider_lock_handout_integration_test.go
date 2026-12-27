// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/settings"
)

const testProviderLock = `provider "registry.opentofu.org/example/test" {
 version = "1.0.0"
 hashes = ["zh:1234"]
}
`

func providerLockHandout(t *testing.T, router *gin.Engine, id, capability string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/runner/jobs/"+id+"/artifacts", nil)
	req.Header.Set("X-Test-Key", "plan-job")
	req.Header.Set(runnercontract.CapabilitiesHeader, capability)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func setProviderLockMode(t *testing.T, f *agentPrepFixture, run *models.Run, mode string) {
	t.Helper()
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).Update("provider_lock_mode", mode).Error; err != nil {
		t.Fatal(err)
	}
}

func TestProviderLockHandoutRefusals(t *testing.T) {
	t.Setenv(settings.EnvProviderLockModeDefault, "readonly")
	for _, tc := range []struct{ name, lock, reason string }{
		{"oversized", strings.Repeat(" ", 1<<20+1), "1 MiB"},
		{"invalid", "provider {", "parsing"},
		{"version", strings.Replace(testProviderLock, `version = "1.0.0"`, "", 1), "version"},
		{"hashes", strings.Replace(testProviderLock, `hashes = ["zh:1234"]`, "", 1), "hash"},
		{"empty-hash", strings.Replace(testProviderLock, "zh:1234", "", 1), "the hashes of registry.opentofu.org/example/test"},
		{"mixed-hashes", strings.Replace(testProviderLock, `"zh:1234"`, `"zh:1234", null`, 1), "parsing"},
		{"launcher", testProviderLock, "upgrade"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupAgentPrepFixture(t)
			store := newSnapshotStore()
			router, keys, _ := f.planRouter(t, store)
			run := f.seedRunWithConfig(t, store, gzTar(t, map[string]string{".terraform.lock.hcl": tc.lock}))
			if code, _ := f.mintJobToken(t, router, keys, "a1", run.ID, "plan-job"); code != 200 {
				t.Fatal(code)
			}
			capability := runnercontract.CapabilityProviderLockReadonly
			if tc.name == "launcher" {
				capability = ""
			}
			rec := providerLockHandout(t, router, run.ID, capability)
			engineStarts := 0
			if rec.Code == http.StatusOK {
				engineStarts++
			}
			if engineStarts != 0 {
				t.Fatal("the launcher received artifacts and started the engine")
			}
			if rec.Code != 409 || !strings.Contains(rec.Body.String(), tc.reason) || (capability == "" && !strings.Contains(rec.Body.String(), f.runnerA1.Name)) {
				t.Fatalf("handout: %d %s", rec.Code, rec.Body.String())
			}
			if _, found, err := repository.NewRunRepository(f.db).RunnerPlanInput(t.Context(), run.ID, 1); found || err != nil {
				t.Fatalf("plan input found=%v err=%v", found, err)
			}
		})
	}
}

func TestProviderLockHandoutAssignment(t *testing.T) {
	t.Setenv(settings.EnvProviderLockModeDefault, "update")
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	router, keys, _ := f.planRouter(t, store)
	run := f.seedRunWithConfig(t, store, gzTar(t, map[string]string{"shared/lock.hcl": testProviderLock}, tar.Header{
		Typeflag: tar.TypeSymlink, Name: ".terraform.lock.hcl", Linkname: "shared/lock.hcl",
	}))
	setProviderLockMode(t, f, run, "readonly")
	code, token := f.mintJobToken(t, router, keys, "a1", run.ID, "plan-job")
	if code != 200 {
		t.Fatal(code)
	}
	want := runnercontract.ProviderLockAssignment{Mode: "readonly", Level: "workspace", LockFileSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(testProviderLock)))}
	check := func(key string) {
		t.Helper()
		got, _ := artifactsAs(t, router, key, run.ID, runnercontract.CapabilityProviderLockReadonly)
		if got.ProviderLock == nil || *got.ProviderLock != want {
			t.Fatalf("assignment: %+v, want %+v", got.ProviderLock, want)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Test-Key", "plan-job")
		router.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	client := executor.NewClient(server.URL, token.Token, "")
	var artifacts runnercontract.TofuArtifacts
	if err := client.Artifacts(t.Context(), run.ID, &artifacts, func() int { return artifacts.ContractVersion }); err != nil {
		t.Fatal(err)
	}
	if artifacts.ProviderLock == nil || *artifacts.ProviderLock != want {
		t.Fatalf("assignment: %+v, want %+v", artifacts.ProviderLock, want)
	}
	setProviderLockMode(t, f, run, "")
	check("plan-job")
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/plan", bytes.NewReader(providerLockPlan(t, testProviderLock)))
	req.Header.Set("X-Test-Key", "plan-job")
	req.Header.Set(runnercontract.PlanInvocationHeader, strings.Repeat("a", 64))
	req.Header.Set(runnercontract.PlanEngineHeader, strings.Repeat("b", 64))
	upload := httptest.NewRecorder()
	router.ServeHTTP(upload, req)
	if upload.Code != 200 {
		t.Fatal(upload.Body.String())
	}
	f.startSavedPlanApply(t, router, keys, run.ID)
	check("apply-job")
	if err := f.db.Model(run).Updates(map[string]any{
		"placement_driver": "docker", "placement_placement_id": "job-attempt-2",
	}).Error; err != nil {
		t.Fatal(err)
	}
	guarded, _ := f.blobRouterWithMutationAuthority(t, store, &admissionTestAuthority{})
	prep, _ := artifactsAs(t, guarded, "apply-job", run.ID, runnercontract.CapabilityProviderLockReadonly,
		map[string]string{runnercontract.MutationPreparationHeader: "1"})
	if prep.MutationClaim == nil || prep.ProviderLock == nil || *prep.ProviderLock != want {
		t.Fatalf("guarded assignment: %+v", prep.ProviderLock)
	}
}
