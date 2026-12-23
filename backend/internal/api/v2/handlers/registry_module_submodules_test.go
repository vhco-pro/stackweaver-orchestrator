// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The version list names the submodules of a published version, as objects. OpenTofu and Terraform
// decode each one into a struct, so a list of names would fail every init that reads it.
func TestModuleVersions_NameThePublishedSubmodules(t *testing.T) {
	router, modulePath, _ := publishRouter(t, 1<<20)
	publish := func(version string, files ...string) {
		t.Helper()
		var archive bytes.Buffer
		zipped := gzip.NewWriter(&archive)
		tarball := tar.NewWriter(zipped)
		for _, name := range files {
			source := []byte("variable \"name\" {\n  type = string\n}\n")
			if err := tarball.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(source))}); err != nil {
				t.Fatal(err)
			}
			if _, err := tarball.Write(source); err != nil {
				t.Fatal(err)
			}
		}
		if err := tarball.Close(); err != nil {
			t.Fatal(err)
		}
		if err := zipped.Close(); err != nil {
			t.Fatal(err)
		}
		if rec := publishForm(t, router, modulePath, map[string]string{"version": version}, map[string][]byte{"file": archive.Bytes()}); rec.Code != http.StatusCreated {
			t.Fatalf("publishing %s: %d %s", version, rec.Code, rec.Body)
		}
	}
	publish("1.0.0", "main.tf")
	publish("1.1.0", "main.tf", "modules/subnet/main.tf", "modules/route/main.tf")

	organization := strings.Split(modulePath, "/")[4]
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/modules/"+organization+"/limits/aws/versions", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("listing the versions: %d %s", rec.Code, rec.Body)
	}
	// The fields the clients read, in internal/registry/response of both.
	type submodule struct {
		Path         string `json:"path"`
		Providers    []any  `json:"providers"`
		Dependencies []any  `json:"dependencies"`
	}
	var list struct {
		Modules []struct {
			Versions []struct {
				Version    string      `json:"version"`
				Submodules []submodule `json:"submodules"`
			} `json:"versions"`
		} `json:"modules"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("a client cannot read %s: %v", rec.Body, err)
	}
	if len(list.Modules) != 1 || len(list.Modules[0].Versions) != 2 {
		t.Fatalf("listed %s, want one module of two versions", rec.Body)
	}
	newest, first := list.Modules[0].Versions[0], list.Modules[0].Versions[1]
	slices.SortFunc(newest.Submodules, func(a, b submodule) int { return strings.Compare(a.Path, b.Path) })
	want := []submodule{
		{Path: "modules/route", Providers: []any{}, Dependencies: []any{}},
		{Path: "modules/subnet", Providers: []any{}, Dependencies: []any{}},
	}
	if newest.Version != "1.1.0" || !reflect.DeepEqual(newest.Submodules, want) {
		t.Errorf("version %s has submodules %v, want %v", newest.Version, newest.Submodules, want)
	}
	if first.Version != "1.0.0" || first.Submodules == nil || len(first.Submodules) != 0 {
		t.Errorf("version %s has submodules %v, want an empty list", first.Version, first.Submodules)
	}
}
