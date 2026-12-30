// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package schema

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/crypto"
)

// goldenPath is the catalogue golden file: the schema version, the digest of the migration inputs, the
// baseline core tag and the normalized catalogue Migrate produces (TestCatalogueGolden).
const goldenPath = "testdata/catalogue.golden"

// repoRoot is the repository root, four levels above this package.
const repoRoot = "../../../.."

// inputDirs hold migration code wholesale; inputFiles are the migration code the sequence calls
// outside them. A step added to Migrate from another file adds that file here.
var (
	inputDirs  = []string{"core/models", "backend/internal/services/schema"}
	inputFiles = []string{
		"core/repository/encryption_key.go",
		"core/repository/run_status_migration.go",
		"core/services/ansible/legacy_syncs.go",
		"core/services/ansible/notification_seal.go",
		"core/services/ansible/playbook_snapshot_upgrade.go",
		"core/services/ansible/stored_sync_warnings.go",
		"core/services/state/materializer.go",
	}
)

// inputsDigest is the SHA-256 over every migration input's path and content, in path order.
func inputsDigest(t *testing.T) string {
	t.Helper()
	var paths []string
	for _, dir := range inputDirs {
		err := filepath.WalkDir(filepath.Join(repoRoot, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && path != filepath.Join(repoRoot, dir) {
				return filepath.SkipDir // subpackages and testdata are not part of this package's migration
			}
			if !d.IsDir() && strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
				paths = append(paths, path)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("listing %s: %v", dir, err)
		}
	}
	for _, f := range inputFiles {
		paths = append(paths, filepath.Join(repoRoot, f))
	}
	slices.Sort(paths)
	h := sha256.New()
	for _, p := range paths {
		b, err := os.ReadFile(p) //nolint:gosec // G304: paths under the repository root, listed above
		if err != nil {
			t.Fatalf("reading migration input %s: %v", p, err)
		}
		rel, _ := filepath.Rel(repoRoot, p)
		h.Write([]byte(filepath.ToSlash(rel) + "\n"))
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// goldenHeaders reads the golden file's header lines.
func goldenHeaders(t *testing.T) map[string]string {
	t.Helper()
	f, err := os.Open(goldenPath)
	if err != nil {
		t.Fatalf("opening %s: %v", goldenPath, err)
	}
	defer func() { _ = f.Close() }()
	headers := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ": ")
		if !ok || strings.HasPrefix(k, "==") {
			break
		}
		headers[k] = v
	}
	return headers
}

// TestCatalogueInputs (AC-07): a change to the migration code needs the catalogue golden file
// regenerated, which records whether the migrated schema changed.
func TestCatalogueInputs(t *testing.T) {
	if got, want := goldenHeaders(t)["inputs"], inputsDigest(t); got != want {
		t.Fatalf("the migration inputs changed (digest %s, golden %s): rerun\n"+
			"  go test -tags integration ./internal/services/schema/ -run TestCatalogueGolden -update\n"+
			"and raise baseVersion if the catalogue changed", want, got)
	}
}

// TestCatalogueGoldenVersion (AC-07): the golden file was taken at this release's schema version.
func TestCatalogueGoldenVersion(t *testing.T) {
	v, err := strconv.Atoi(goldenHeaders(t)["version"])
	if err != nil || v != baseVersion {
		t.Fatalf("golden version %q, want %d: rerun TestCatalogueGolden -update after raising baseVersion", goldenHeaders(t)["version"], baseVersion)
	}
}

func TestEncryptionRegistryColumnsExistInCatalogue(t *testing.T) {
	f, err := os.Open(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	sections := map[string]map[string]bool{}
	var columns map[string]bool
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if section, ok := strings.CutPrefix(line, "== "); ok {
			columns = make(map[string]bool)
			sections[section] = columns
		}
		if entry, ok := strings.CutPrefix(line, "column "); ok && columns != nil {
			name, _, _ := strings.Cut(entry, " ")
			columns[name] = true
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	for _, section := range []string{"fresh", "upgraded"} {
		columns := sections[section]
		if len(columns) == 0 {
			t.Fatalf("no columns in the %s catalogue", section)
		}
		for _, entry := range crypto.EncryptedColumns() {
			for _, name := range []string{entry.Column, entry.RowKey(), entry.SelectorColumn} {
				if name != "" && !columns[entry.Table+"."+name] {
					t.Errorf("%s catalogue is missing %s.%s", section, entry.Table, name)
				}
			}
		}
		for _, entry := range crypto.SealedObjects() {
			for _, table := range entry.Tables {
				rowKey := "id"
				if table == "state_object_disposals" {
					rowKey = "state_version_id"
				}
				if !columns[table+"."+rowKey] {
					t.Errorf("%s catalogue is missing %s.%s for %s", section, table, rowKey, entry.Kind)
				}
			}
		}
	}
}
