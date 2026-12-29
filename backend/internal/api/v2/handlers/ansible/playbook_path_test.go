// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import "testing"

func TestNormalizePlaybookPath(t *testing.T) {
	for _, path := range []string{"site.yml", "playbooks/deploy.yml", "/playbooks/deploy.yml", "//playbooks/deploy.yml", "a/./b.yml", "dir/../site.yml"} {
		if _, err := normalizePlaybookPath(path); err != nil {
			t.Errorf("validating %q: %v, want no error", path, err)
		}
	}
	for _, path := range []string{"", "/", ".", "./", "a/..", "../site.yml", "a/../../site.yml", "/../site.yml", "..", "a\x00.yml"} {
		if _, err := normalizePlaybookPath(path); err == nil {
			t.Errorf("validating %q: want a path error", path)
		}
	}
}
