// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package memlimit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCgroupLimits(t *testing.T) {
	const v1Unlimited = "9223372036854771712"
	for name, tc := range map[string]struct {
		process string
		files   map[string]string
		want    int64
		unknown bool
	}{
		"v2 parent limits":   {"0::/pod/api\n", map[string]string{"pod/memory.max": "536870912", "pod/api/memory.max": "max"}, 512 << 20, false},
		"v2 in a container":  {"0::/\n", map[string]string{"memory.max": "536870912\n"}, 512 << 20, false},
		"v2 without a limit": {"0::/pod\n", map[string]string{"pod/memory.max": "max"}, 0, false},
		"v1 in a container":  {"5:cpu,cpuacct:/x\n4:memory:/docker/abc\n", map[string]string{"memory/memory.limit_in_bytes": "536870912\n"}, 512 << 20, false},
		"v1 with the host's tree": {
			"4:memory:/docker/abc\n",
			map[string]string{"memory/memory.limit_in_bytes": v1Unlimited, "memory/docker/memory.limit_in_bytes": v1Unlimited, "memory/docker/abc/memory.limit_in_bytes": "268435456"},
			256 << 20, false,
		},
		"v1 without a limit":    {"4:memory:/\n", map[string]string{"memory/memory.limit_in_bytes": v1Unlimited}, 0, false},
		"no cgroup":             {"", nil, 0, true},
		"v2 under another path": {"0::/host/pod\n", map[string]string{"memory.max": "536870912"}, 0, true},
		"v2 at the host's top":  {"0::/\n", nil, 0, false},
		"a path that leaves":    {"0::/pod/../other\n", map[string]string{"memory.max": "1024"}, 0, true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for path, content := range tc.files {
				path = filepath.Join(dir, path)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			got, err := limitOf(root, tc.process)
			if got != tc.want || (err != nil) != tc.unknown {
				t.Errorf("limit = %d, %v, want %d", got, err, tc.want)
			}
		})
	}
}
