// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package catalogue

import (
	"regexp"
	"strings"
	"testing"
)

var (
	keyRe    = regexp.MustCompile(`^get-api-v2-[a-z0-9_-]+$`)
	memberRe = regexp.MustCompile(`^(id|type|attributes\.[a-z0-9_-]+|relationships\.[a-z0-9_-]+\.data)$`)
)

// TestListsAreWellFormed checks the shape of the two lists. Whether each key, pattern and
// member exists in the API is openapi-gen's check, against the recorded routes and schemas.
func TestListsAreWellFormed(t *testing.T) {
	for _, e := range Exclusions {
		if !strings.HasPrefix(e.Pattern, "/api/v2/") || e.Reason == "" {
			t.Errorf("exclusion %q needs an /api/v2/ pattern and a reason", e.Pattern)
		}
	}
	if len(MCP) == 0 {
		t.Fatal("no MCP entries")
	}
	for key, entry := range MCP {
		if !keyRe.MatchString(key) {
			t.Errorf("MCP key %q is not a GET operationId", key)
		}
		if entry.Description == "" {
			t.Errorf("%s: an AI needs a description", key)
		}
		if entry.Scope != "" && entry.Scope != "caller" {
			t.Errorf("%s: scope %q, want empty (tenant) or caller", key, entry.Scope)
		}
		seen := map[string]bool{}
		for _, m := range entry.Projection {
			if !memberRe.MatchString(m) {
				t.Errorf("%s: projection member %q is not id, type, attributes.<name> or relationships.<name>.data", key, m)
			}
			if seen[m] {
				t.Errorf("%s: projection member %q listed twice", key, m)
			}
			seen[m] = true
		}
	}
}

func TestExclusionMatches(t *testing.T) {
	prefix := Exclusion{Pattern: "/api/v2/runner/"}
	if !prefix.Matches("/api/v2/runner/jobs/:id/plan") || prefix.Matches("/api/v2/runners/:id") {
		t.Error("a pattern ending in / must match its subtree and nothing else")
	}
	exact := Exclusion{Pattern: "/api/v2/settings/sessions"}
	if !exact.Matches("/api/v2/settings/sessions") || exact.Matches("/api/v2/settings/sessions/:id") {
		t.Error("an exact pattern must match only itself")
	}
}
