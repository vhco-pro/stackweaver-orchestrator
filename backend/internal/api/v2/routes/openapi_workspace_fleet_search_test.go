// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestOpenAPIWorkspaceFleetSearch(t *testing.T) {
	raw, err := os.ReadFile("../../../../../docs/api-reference/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path   string
		params []string
	}{
		{"/api/v2/organizations/{name}/workspaces", []string{
			"q", "search[name]", "search[wildcard-name]", "filter[project][id]", "filter[current-run][status]",
			"filter[status-group]", "status-group-counts", "sort", "include", "search[tags]", "search[exclude-tags]",
			"filter[tagged][0][key]", "filter[tagged][0][value]", "filter[tagged][0][match-empty]", "page[number]", "page[size]",
		}},
		{"/api/v2/organizations/{name}/workspace-tag-values", []string{"q", "page[number]", "page[size]"}},
	} {
		t.Run(filepath.Base(tc.path), func(t *testing.T) {
			op := openAPINode(t, doc, "paths", tc.path, "get")
			parameters, _ := op["parameters"].([]any)
			names := make([]string, 0, len(parameters))
			for _, rawParam := range parameters {
				param, _ := rawParam.(map[string]any)
				if param["in"] == "query" {
					name, _ := param["name"].(string)
					names = append(names, name)
					if name == "filter[tagged][0][value]" {
						description, _ := param["description"].(string)
						if !strings.Contains(description, "omit it or send an empty value to match the key alone") {
							t.Errorf("tag value description must explain both forms of key-only matching: %q", description)
						}
					}
					if name == "filter[tagged][0][match-empty]" {
						description, _ := param["description"].(string)
						if !strings.Contains(description, "match only tags with an empty value") {
							t.Errorf("match-empty description must explain exact empty matching: %q", description)
						}
					}
				}
			}
			for _, want := range tc.params {
				if !slices.Contains(names, want) {
					t.Errorf("missing query parameter %s", want)
				}
			}

			body := openAPINode(t, doc, "paths", tc.path, "get", "responses", "200", "content", "application/json", "schema", "properties")
			meta := openAPINode(t, body, "meta", "properties")
			pagination := openAPINode(t, meta, "pagination", "properties")
			for _, field := range []string{"current-page", "prev-page", "next-page", "total-pages", "total-count", "page-size"} {
				if pagination[field] == nil {
					t.Errorf("missing pagination field %s", field)
				}
			}
			if strings.HasSuffix(tc.path, "/workspaces") {
				if got := openAPINode(t, meta, "fleet-search")["type"]; got != "boolean" {
					t.Errorf("fleet-search type = %v, want boolean", got)
				}
				counts := openAPINode(t, meta, "status-group-counts", "properties")
				for _, field := range []string{"all", "needs_attention", "on_hold", "running", "errored", "success"} {
					if got := openAPINode(t, counts, field)["type"]; got != "integer" {
						t.Errorf("status-group-counts.%s type = %v, want integer", field, got)
					}
				}
				return
			}
			attrs := openAPINode(t, body, "data", "items", "properties", "attributes", "properties")
			for field, want := range map[string]string{"key": "string", "value": "string", "workspace-count": "integer"} {
				if got := openAPINode(t, attrs, field)["type"]; got != want {
					t.Errorf("%s type = %v, want %s", field, got, want)
				}
			}
		})
	}
}
