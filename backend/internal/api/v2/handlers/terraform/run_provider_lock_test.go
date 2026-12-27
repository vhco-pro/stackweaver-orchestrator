// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

func TestRunProviderLock(t *testing.T) {
	f := setupRunAuthzFixture(t)
	f.router.GET("/runs/:id/provider-lock", f.handler.GetProviderLock)
	path := "/runs/" + f.runID + "/provider-lock"
	if code := runAuthzReq(t, f, http.MethodGet, path, f.owner.ID); code != 404 {
		t.Fatal(code)
	}
	store := storagetest.NewMemory()
	f.handler.storageClient = store
	cv := models.ConfigurationVersion{ID: "cv-" + uuid.NewString()[:16], WorkspaceID: f.workspaceID, Status: "uploaded"}
	if err := f.db.Create(&cv).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&cv) })
	const lock = `provider "registry.opentofu.org/example/test" {
 version="1.0.0"
 hashes=["zh:abcd"]
}
`
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: ".terraform.lock.hcl", Mode: 0o600, Size: int64(len(lock))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(lock)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(t.Context(), cv.TarballKey(), buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(lock))
	input := models.RunnerPlanInput{
		RunID: f.runID, Attempt: 1, WorkspaceID: f.workspaceID, ProviderLockMode: "update", ProviderLockLevel: "organization", LockDigest: digest[:], LockSizeBytes: int64(len(lock)),
		CommittedProviders: map[string]models.ProviderLockSelection{"registry.opentofu.org/example/test": {Version: "1.0.0", Hashes: []string{"zh:abcd"}}},
	}
	if err := f.db.Create(&input).Error; err != nil {
		t.Fatal(err)
	}
	for attempt, phase := range []string{"plan", "apply"} {
		if err := f.db.Model(&models.Run{}).Where("id = ?", f.runID).Updates(map[string]any{"configuration_version_id": cv.ID, "attempt": attempt + 1, "claimed_phase": phase}).Error; err != nil {
			t.Fatal(err)
		}
		p := runnercontract.ProviderObservation{SourceAddress: "registry.opentofu.org/example/test", Version: "1.0.0", Hashes: []string{"zh:abcd"}, ConfiguredSource: "mirror"}
		if phase == "apply" {
			p.ConfiguredSource = "cache"
			p.Installed = true
			p.Version = "1.1.0"
		}
		if err := f.handler.runRepo.RecordProviderLock(t.Context(), f.runID, phase, attempt+1, runnercontract.ProviderLockObservation{Initialized: true, Providers: []runnercontract.ProviderObservation{p}}); err != nil {
			t.Fatal(err)
		}
	}
	if code := runAuthzReq(t, f, http.MethodGet, path, f.outsider.ID); code != 404 {
		t.Fatal(code)
	}
	var org models.Organization
	if err := f.db.Take(&org, "name = ?", f.orgName).Error; err != nil {
		t.Fatal(err)
	}
	member := models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: f.outsider.ID}
	if err := f.db.Create(&member).Error; err != nil {
		t.Fatal(err)
	}
	if code := runAuthzReq(t, f, http.MethodGet, path, f.outsider.ID); code != 403 {
		t.Fatal(code)
	}
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspaceID).Update("working_directory", "moved").Error; err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("X-Test-User", f.owner.ID.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	for _, want := range []string{`"type":"provider-locks"`, `"mode":"update"`, `"level":"organization"`, `"lock-file-present":true`, `"configured-source":"mirror"`, `"configured-source":"cache"`, `"covered":true`, `"covered":false`, `"installed":false`, `"in-committed-lock":false`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("missing %s in %s", want, rec.Body.String())
		}
	}
}

func TestRunProviderLockFailedInit(t *testing.T) {
	invalid := sha256.Sum256([]byte("provider {"))
	for _, tc := range []struct {
		name, mode, wantPresent string
		digest                  []byte
		committed               map[string]models.ProviderLockSelection
	}{
		{name: "missing", mode: "readonly", wantPresent: `"lock-file-present":false`, committed: map[string]models.ProviderLockSelection{}},
		{name: "unparsable", mode: "update", wantPresent: `"lock-file-present":true`, digest: invalid[:]},
		{name: "oversized", mode: "update", wantPresent: `"lock-file-present":null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupRunAuthzFixture(t)
			f.router.GET("/runs/:id/provider-lock", f.handler.GetProviderLock)
			input := models.RunnerPlanInput{RunID: f.runID, Attempt: 1, WorkspaceID: f.workspaceID, ProviderLockMode: tc.mode, ProviderLockLevel: "organization", LockDigest: tc.digest, CommittedProviders: tc.committed}
			if err := f.db.Create(&input).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.Model(&models.Run{}).Where("id = ?", f.runID).Updates(map[string]any{"attempt": 1, "claimed_phase": "plan"}).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.handler.runRepo.RecordProviderLock(t.Context(), f.runID, "plan", 1, runnercontract.ProviderLockObservation{}); err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "/runs/"+f.runID+"/provider-lock", nil)
			req.Header.Set("X-Test-User", f.owner.ID.String())
			rec := httptest.NewRecorder()
			f.router.ServeHTTP(rec, req)
			if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"plan":{"covered":null,"providers":[]}`) {
				t.Fatalf("failed initialization: %d %s", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), tc.wantPresent) {
				t.Errorf("want %s in %s", tc.wantPresent, rec.Body.String())
			}
		})
	}
}
