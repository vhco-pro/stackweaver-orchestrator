// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package objectstore

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const azureModules = "github.com/Azure/"

// The Azure SDK belongs to the API alone. The orchestrator and the launcher use core/storage only,
// and core is a published module that must not bring Azure to everyone who imports it.
func TestOnlyTheAPILinksAzure(t *testing.T) {
	backend, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, binary := range []string{"orchestrator", "launcher"} {
		t.Run(binary, func(t *testing.T) {
			if _, err := os.Stat(filepath.Join(backend, "cmd", binary)); os.IsNotExist(err) {
				// The API's satellite repository holds the API only. The monorepo has the workspace file.
				if _, err := os.Stat(filepath.Join(backend, "..", "go.work")); err == nil {
					t.Fatalf("backend/cmd/%s does not exist; name the binary that replaced it here", binary)
				}
				t.Skipf("this copy of the source has no cmd/%s", binary)
			}
			for _, pkg := range strings.Fields(goList(t, backend, "-deps", "./cmd/"+binary)) {
				if strings.HasPrefix(pkg, azureModules) {
					t.Errorf("%s links %s", binary, pkg)
				}
			}
		})
	}
	t.Run("core module", func(t *testing.T) {
		path := strings.TrimSpace(goList(t, backend, "-m", "-f", "{{.GoMod}}", "github.com/michielvha/stackweaver/core"))
		mod, err := os.ReadFile(path) //nolint:gosec // the go command names the file
		if err != nil {
			t.Fatalf("reading core's go.mod: %v", err)
		}
		if !strings.Contains(string(mod), "module github.com/michielvha/stackweaver/core\n") {
			t.Fatalf("%s is not core's go.mod", path)
		}
		if strings.Contains(string(mod), azureModules) {
			t.Errorf("%s requires an Azure module", path)
		}
	})
}

func goList(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "go", append([]string{"list"}, args...)...) //nolint:gosec // fixed arguments
	cmd.Dir = dir
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return string(out)
}
