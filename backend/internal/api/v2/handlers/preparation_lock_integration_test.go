// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// A run of a version with a tool runs in the working directory the version recorded, and in
// read-only mode its lock file must be a file of the repository, byte for byte (D2, D5, AC-05).
func TestPreparedRunWorkingDirectoryAndLock(t *testing.T) {
	changed := strings.Replace(testProviderLock, "zh:1234", "zh:5678", 1)
	for name, tc := range map[string]struct {
		source   map[string]string
		mode     string
		code     int
		noSource bool
	}{
		"a committed lock file":            {source: map[string]string{"locks/network.lock.hcl": testProviderLock}, mode: "readonly", code: 200},
		"a changed lock file":              {source: map[string]string{"locks/network.lock.hcl": changed}, mode: "readonly", code: 409},
		"an invented lock file":            {source: map[string]string{"main.ts": ""}, mode: "readonly", code: 409},
		"a lost source archive":            {mode: "readonly", code: 409, noSource: true},
		"a mode that writes the lock file": {source: map[string]string{"main.ts": ""}, mode: "update", code: 200},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupAgentPrepFixture(t)
			store := newSnapshotStore()
			router, keys, _ := f.planRouter(t, store)
			// The version's archive is the prepared one.
			run := f.seedRunWithConfig(t, store, gzTar(t, map[string]string{"out/.terraform.lock.hcl": testProviderLock, "out/cdk.tf.json": "{}"}))
			key := "preparation-source/" + run.ID
			if !tc.noSource {
				if err := store.Put(t.Context(), key, gzTar(t, tc.source)); err != nil {
					t.Fatal(err)
				}
			}
			settings := &models.PreparationSettings{Tool: "cdk-terrain", WorkingDirectory: "out"}
			if err := f.db.Model(&models.ConfigurationVersion{ID: *run.ConfigurationVersionID}).Select("PreparationSettings").
				Updates(&models.ConfigurationVersion{PreparationSettings: settings}).Error; err != nil {
				t.Fatal(err)
			}
			p := &models.Preparation{ConfigurationVersionID: run.ConfigurationVersionID, Tool: "cdk-terrain", SourceArchiveKey: key, Status: models.PreparationStatusCompleted}
			if err := f.db.Create(p).Error; err != nil {
				t.Fatal(err)
			}
			// Both change after the version was made.
			setProviderLockMode(t, f, run, tc.mode)
			if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).Update("working_directory", "elsewhere").Error; err != nil {
				t.Fatal(err)
			}
			if code, _ := f.mintJobToken(t, router, keys, "a1", run.ID, "plan-job"); code != 200 {
				t.Fatal(code)
			}

			if tc.code != http.StatusOK {
				rec := providerLockHandout(t, router, run.ID, runnercontract.CapabilityProviderLockReadonly)
				if rec.Code != tc.code || !strings.Contains(rec.Body.String(), "lock file") || !bytes.Contains(rec.Body.Bytes(), []byte("repository")) {
					t.Fatalf("handout: %d %s", rec.Code, rec.Body.String())
				}
				return
			}
			got, _ := artifactsAs(t, router, "plan-job", run.ID, runnercontract.CapabilityProviderLockReadonly)
			if got.WorkingDirectory != "out" {
				t.Errorf("the run works in %q, want the recorded directory", got.WorkingDirectory)
			}
			if want := fmt.Sprintf("%x", sha256.Sum256([]byte(testProviderLock))); got.ProviderLock == nil || got.ProviderLock.LockFileSHA256 != want {
				t.Errorf("lock assignment %+v, want the prepared file's digest", got.ProviderLock)
			}
		})
	}
}

// A sealed source archive is opened in memory as a whole, so few lock files are checked at once, and
// one of each organization.
func TestPreparedLockFileChecksAreFew(t *testing.T) {
	for name, places := range map[string]func(f *agentPrepFixture) []chan struct{}{
		"the organization's place is taken": func(f *agentPrepFixture) []chan struct{} {
			return []chan struct{}{lockFileChecksOf(f.orgA)}
		},
		"every place is taken": func(*agentPrepFixture) []chan struct{} {
			return []chan struct{}{lockFileChecks, lockFileChecks}
		},
	} {
		t.Run(name, func(t *testing.T) { testLockFileCheckWaits(t, places) })
	}
}

// testLockFileCheckWaits hands a prepared run out while the places are held, and after.
func testLockFileCheckWaits(t *testing.T, places func(f *agentPrepFixture) []chan struct{}) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	router, keys, _ := f.planRouter(t, store)
	run := f.seedRunWithConfig(t, store, gzTar(t, map[string]string{"out/.terraform.lock.hcl": testProviderLock, "out/cdk.tf.json": "{}"}))
	key := "preparation-source/" + run.ID
	if err := store.Put(t.Context(), key, gzTar(t, map[string]string{"locks/network.lock.hcl": testProviderLock})); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.ConfigurationVersion{ID: *run.ConfigurationVersionID}).Select("PreparationSettings").
		Updates(&models.ConfigurationVersion{PreparationSettings: &models.PreparationSettings{Tool: "cdk-terrain", WorkingDirectory: "out"}}).Error; err != nil {
		t.Fatal(err)
	}
	p := &models.Preparation{ConfigurationVersionID: run.ConfigurationVersionID, Tool: "cdk-terrain", SourceArchiveKey: key, Status: models.PreparationStatusCompleted}
	if err := f.db.Create(p).Error; err != nil {
		t.Fatal(err)
	}
	setProviderLockMode(t, f, run, "readonly")
	if code, _ := f.mintJobToken(t, router, keys, "a1", run.ID, "plan-job"); code != 200 {
		t.Fatal(code)
	}

	held := places(f)
	for _, place := range held {
		place <- struct{}{}
	}
	answered := make(chan int)
	go func() {
		answered <- providerLockHandout(t, router, run.ID, runnercontract.CapabilityProviderLockReadonly).Code
	}()
	select {
	case code := <-answered:
		t.Errorf("answered %d while taken", code)
	case <-time.After(300 * time.Millisecond):
	}
	for _, place := range held {
		<-place
	}
	select {
	case code := <-answered:
		if code != http.StatusOK {
			t.Errorf("answered %d once a place was free, want 200", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no answer once a place was free")
	}
}
