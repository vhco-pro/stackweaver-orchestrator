// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/dbtest"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Tests for how the write recorder sets up and drops a case's database copy (#1171, AC-01).
// They copy an empty throwaway template rather than the seeded database, so they need only
// TEST_DATABASE_URL, and they create and drop only databases named for this test.

// bareRecorder is a write recorder whose template is an empty database this test creates and
// drops. Its drop workers are not started; call startDrops for that.
func bareRecorder(t *testing.T) *writeRecorder {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	// The case router needs a signing key; the other route tests use the same switch.
	if os.Getenv("DEV_INSECURE_KEY") == "" {
		t.Setenv("DEV_INSECURE_KEY", "1")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse TEST_DATABASE_URL: %v", err)
	}
	adminURL := *u
	adminURL.Path = "/postgres"
	admin, err := dbtest.Open(t, adminURL.String(), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Skipf("no database: %v", err)
	}
	seed := fmt.Sprintf("golden_api_setup_%d", time.Now().UnixNano())
	if err := admin.Exec(fmt.Sprintf("CREATE DATABASE %q", seed)).Error; err != nil {
		t.Fatalf("create the template %s: %v", seed, err)
	}
	t.Cleanup(func() {
		if err := admin.Exec(fmt.Sprintf("DROP DATABASE IF EXISTS %q (FORCE)", seed)).Error; err != nil {
			t.Errorf("drop the template %s: %v", seed, err)
		}
	})
	return &writeRecorder{
		admin: admin, baseURL: *u, seedName: seed, started: time.Now(),
		dropQueue: make(chan string, maxCopiesAwaitingDrop),
		dropErrs:  map[string]error{},
	}
}

func (r *writeRecorder) startDrops() {
	r.drops.Add(dropWorkers)
	for range dropWorkers {
		go r.dropWorker()
	}
}

// copiesLeft lists the copies of r's template that still exist.
func copiesLeft(t *testing.T, r *writeRecorder) []string {
	t.Helper()
	var names []string
	if err := r.admin.Raw("SELECT datname FROM pg_database WHERE datname LIKE ? ORDER BY datname", r.seedName+"_w%").Scan(&names).Error; err != nil {
		t.Fatalf("list copies: %v", err)
	}
	return names
}

func currentDatabase(t *testing.T, w *writeRun) string {
	t.Helper()
	var name string
	if err := w.db.Raw("SELECT current_database()").Scan(&name).Error; err != nil {
		t.Fatalf("read the copy's name: %v", err)
	}
	return name
}

// TestGoldenWriteSetupErrorLeavesNoCopy: a setup step that fails after CREATE DATABASE
// returns its error instead of stopping the test, and the copy it made is dropped.
func TestGoldenWriteSetupErrorLeavesNoCopy(t *testing.T) {
	r := bareRecorder(t)
	r.startDrops()
	// The copy is created through the admin connection; connecting to it uses baseURL, which
	// now names an address nothing listens on.
	r.baseURL.Host = "127.0.0.1:1"
	if _, _, err := r.openCopy(t, "an unreachable copy"); err == nil {
		t.Fatal("openCopy succeeded against an unreachable address")
	}
	r.finishDrops()
	if errs := r.dropErrs; len(errs) != 0 {
		t.Errorf("drop errors: %v", errs)
	}
	if left := copiesLeft(t, r); len(left) != 0 {
		t.Errorf("copies left behind: %v", left)
	}
}

// TestGoldenWriteOrdinalsAreUnique: every copy in a run gets its own name from one allocator,
// whichever path asks for it, even while earlier copies' drops are still queued.
func TestGoldenWriteOrdinalsAreUnique(t *testing.T) {
	r := bareRecorder(t)
	// The drop workers are held: every finished copy stays queued, so a reused name would make
	// the next CREATE DATABASE fail.
	callers := []string{
		"POST /api/v2/a (write case)",
		"POST /api/v2/b (write case)",
		"POST /api/v2/b (response variant)",
		"case/POST /api/v2/c/one (named case)",
		"case/POST /api/v2/c/two (named case)",
		"the sign-in check",
	}
	seen := map[string]string{}
	var held *writeRun
	var heldDone func()
	for i, caller := range callers {
		w, done, err := r.openCopy(t, caller)
		if err != nil {
			t.Fatalf("%s: %v", caller, err)
		}
		name := currentDatabase(t, w)
		if prev, ok := seen[name]; ok {
			t.Fatalf("%s and %s share the copy %s", prev, caller, name)
		}
		seen[name] = caller
		if i == 0 {
			held, heldDone = w, done // kept open while the others finish
			continue
		}
		done()
	}
	heldName := currentDatabase(t, held)
	for range len(callers) - 1 {
		queued := <-r.dropQueue
		if queued == heldName {
			t.Errorf("the drop of %s was queued while it was still open", heldName)
		}
		r.dropQueue <- queued
	}
	heldDone()
	r.startDrops()
	r.finishDrops()
	if left := copiesLeft(t, r); len(left) != 0 {
		t.Errorf("copies left behind: %v", left)
	}
}
