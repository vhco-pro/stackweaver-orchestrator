// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/dirhash"

	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/settings"
)

func providerLockPlan(t *testing.T, lock string) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer := zip.NewWriter(&buf)
	files := map[string]string{"tfplan": "plan"}
	if lock != "" {
		files[".terraform.lock.hcl"] = lock
	}
	for name, content := range files {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(entry, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestProviderLockUpload(t *testing.T) {
	t.Setenv(settings.EnvProviderLockModeDefault, "readonly")
	for _, tc := range []struct {
		name, committed, embedded string
		accept                    bool
	}{
		{"different", testProviderLock, strings.Replace(testProviderLock, "zh:1234", "zh:5678", 1), false},
		{"different-version", testProviderLock, strings.Replace(testProviderLock, "1.0.0", "1.1.0", 1), false},
		{"duplicate-provider", testProviderLock, testProviderLock + testProviderLock, false},
		{"missing", testProviderLock, "", false},
		{"extra", "", testProviderLock, false},
		{"invalid-empty-selection", "", "unexpected = true", false},
		{"oversized", testProviderLock, strings.Repeat(" ", 1<<20+1), false},
		{"matching", testProviderLock, testProviderLock, true},
		{"serialized", "# Written by terraform init\r\n" + strings.ReplaceAll(testProviderLock, "\n", "\r\n"), testProviderLock, true},
		{"empty-entry", "", "# OpenTofu lock file\n", true},
		{
			"hash-order", strings.Replace(testProviderLock, `"zh:1234"`, `"zh:1234", "zh:5678"`, 1),
			strings.Replace(testProviderLock, `"zh:1234"`, `"zh:5678", "zh:1234", "zh:1234"`, 1), true,
		},
		{"absent", "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupAgentPrepFixture(t)
			store := newSnapshotStore()
			router, keys, _ := f.planRouter(t, store)
			files := map[string]string{"main.tf": ""}
			if tc.committed != "" {
				files[".terraform.lock.hcl"] = tc.committed
			}
			run := f.seedRunWithConfig(t, store, gzTar(t, files))
			if code, _ := f.mintJobToken(t, router, keys, "a1", run.ID, "plan-job"); code != 200 {
				t.Fatal(code)
			}
			artifactsAs(t, router, "plan-job", run.ID, runnercontract.CapabilityProviderLockReadonly)
			rec := rawPost(t, router, "plan-job", "/api/v2/runner/jobs/"+run.ID+"/plan", providerLockPlan(t, tc.embedded))
			if tc.accept && rec.Code != http.StatusOK || !tc.accept && (rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "committed lock file")) {
				t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
			}
			if _, found, err := repository.NewRunRepository(f.db).RunnerPlanArtifact(t.Context(), run.ID, 1); found != tc.accept || err != nil {
				t.Fatalf("artifact found=%v err=%v", found, err)
			}
		})
	}
}

// TestProviderLockUploadEngine sends OpenTofu's own lock serialization through UploadPlan.
func TestProviderLockUploadEngine(t *testing.T) {
	binary := os.Getenv("STACKWEAVER_TEST_TOFU")
	required := os.Getenv("STACKWEAVER_TEST_TOFU_REQUIRED") == "1"
	if binary == "" {
		if required {
			t.Fatal("STACKWEAVER_TEST_TOFU must name the OpenTofu binary")
		}
		t.Skip("STACKWEAVER_TEST_TOFU is unset")
	}
	binary, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath(binary); err != nil {
		t.Fatalf("locating the OpenTofu binary: %v", err)
	}
	if required && os.Getenv("TEST_DATABASE_URL") == "" {
		t.Fatal("TEST_DATABASE_URL must name the test database")
	}
	t.Setenv(settings.EnvProviderLockModeDefault, "readonly")
	for _, name := range []string{"provider-free", "reserialized-lock"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			const config = `resource "terraform_data" "example" { input = "example" }`
			files := map[string]string{"main.tf": config}
			cliConfig := ""
			if name == "reserialized-lock" {
				provider := os.Getenv("STACKWEAVER_TEST_TOFU_PROVIDER")
				if provider == "" {
					if required {
						t.Fatal("STACKWEAVER_TEST_TOFU_PROVIDER must name a local provider binary that can serve its schema")
					}
					t.Skip("STACKWEAVER_TEST_TOFU_PROVIDER is unset")
				}
				files["main.tf"] += `
terraform {
  required_providers {
    test = {
      source  = "registry.opentofu.org/example/test"
      version = "1.0.0"
    }
  }
}
`
				files[".terraform.lock.hcl"], cliConfig = providerLockEngineMirror(t, provider)
			}
			plan := generateProviderLockPlan(t, binary, dir, cliConfig, files)
			if name == "reserialized-lock" {
				archive, err := zip.NewReader(bytes.NewReader(plan), int64(len(plan)))
				if err != nil {
					t.Fatal(err)
				}
				lock, err := fs.ReadFile(archive, ".terraform.lock.hcl")
				if err != nil || string(lock) == files[".terraform.lock.hcl"] {
					t.Fatalf("expected a reserialized lock in the saved plan, reading lock entry: %v", err)
				}
			}

			f := setupAgentPrepFixture(t)
			store := newSnapshotStore()
			router, keys, _ := f.planRouter(t, store)
			run := f.seedRunWithConfig(t, store, gzTar(t, files))
			if code, _ := f.mintJobToken(t, router, keys, "a1", run.ID, "plan-job"); code != http.StatusOK {
				t.Fatal(code)
			}
			artifactsAs(t, router, "plan-job", run.ID, runnercontract.CapabilityProviderLockReadonly)
			rec := rawPost(t, router, "plan-job", "/api/v2/runner/jobs/"+run.ID+"/plan", plan)
			if rec.Code != http.StatusOK {
				t.Fatalf("uploading the OpenTofu plan: %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func providerLockEngineMirror(t *testing.T, provider string) (lock, cliConfig string) {
	t.Helper()
	provider, err := filepath.Abs(provider)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath(provider); err != nil {
		t.Fatalf("locating the local provider binary: %v", err)
	}
	mirror := t.TempDir()
	const source = "registry.opentofu.org/example/test"
	packageDir := filepath.Join(mirror, source, "1.0.0", runtime.GOOS+"_"+runtime.GOARCH)
	if err := os.MkdirAll(packageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// The engine loads the schema during plan. No resource uses this provider.
	if err := os.Symlink(provider, filepath.Join(packageDir, "terraform-provider-test_v1.0.0")); err != nil {
		t.Fatal(err)
	}
	hash, err := dirhash.HashDir(packageDir, "", dirhash.Hash1)
	if err != nil {
		t.Fatal(err)
	}
	lock = fmt.Sprintf("# This file is maintained automatically by \"terraform init\".\r\n# Keep this lock with the configuration.\r\nprovider %q {\r\n  version = \"1.0.0\"\r\n  hashes = [%q]\r\n}\r\n", source, hash)
	cliConfig = fmt.Sprintf("provider_installation {\n  filesystem_mirror {\n    path = %q\n  }\n}\n", mirror)
	return lock, cliConfig
}

func generateProviderLockPlan(t *testing.T, binary, dir, cliConfig string, files map[string]string) []byte {
	t.Helper()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	configPath := filepath.Join(dir, "cli.tfrc")
	if err := os.WriteFile(configPath, []byte(cliConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"init", "-lockfile=readonly"}, {"plan", "-out=plan.out"}} {
		cmd := exec.CommandContext(t.Context(), binary, args...)
		cmd.Dir = dir
		cmd.Env = []string{"TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1", "TF_CLI_CONFIG_FILE=" + configPath}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("running OpenTofu %s: %v, %s", args[0], err, out)
		}
	}
	plan, err := os.ReadFile(filepath.Join(dir, "plan.out"))
	if err != nil {
		t.Fatal(err)
	}
	return plan
}
