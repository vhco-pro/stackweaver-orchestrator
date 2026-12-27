// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package api

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/michielvha/stackweaver/core/envfile"
)

// zitadel-init is a module of its own and cannot import this one, so its export-secrets command
// keeps its own list of the values the API reads and its own copy of the user the API image runs
// as. A difference would leave the API without a value, or with a file it cannot open.
func TestExportSecretsMatchesTheAPI(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	src, err := os.ReadFile(filepath.Join(root, "scripts", "zitadel-init", "internal", "export", "names.go")) //nolint:gosec // a fixed path inside this repository
	if os.IsNotExist(err) {
		t.Skip("zitadel-init's source is not in this checkout")
	}
	if err != nil {
		t.Fatal(err)
	}

	list := regexp.MustCompile(`(?s)var GeneratedNames = \[\]string\{(.*?)\}`).FindSubmatch(src)
	if list == nil {
		t.Fatal("names.go has no GeneratedNames list")
	}
	var names []string
	for _, m := range regexp.MustCompile(`"([^"]+)"`).FindAllSubmatch(list[1], -1) {
		names = append(names, string(m[1]))
	}
	want := envfile.Generated()
	slices.Sort(names)
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Errorf("export-secrets hands out %v\nthe API reads %v", names, want)
	}

	dockerfile, err := os.ReadFile(filepath.Join(root, "backend", "Dockerfile")) //nolint:gosec // a fixed path inside this repository
	if err != nil {
		t.Fatal(err)
	}
	exported := regexp.MustCompile(`(?m)^const APIUser = (\d+)$`).FindSubmatch(src)
	image := regexp.MustCompile(`adduser [^\n]*-u (\d+)`).FindSubmatch(dockerfile)
	if exported == nil || image == nil {
		t.Fatalf("found no user number: names.go %q, Dockerfile %q", exported, image)
	}
	if string(exported[1]) != string(image[1]) {
		t.Errorf("export-secrets gives the files to user %s, the API image runs as user %s", exported[1], image[1])
	}
}
