// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package memlimit reads the memory limit the system enforces on this process.
package memlimit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// unlimitedV1 is a value no machine has: cgroup v1 writes one near 1<<63 when it imposes no limit.
const unlimitedV1 = 1 << 60

// Process returns the memory limit in bytes of this process's cgroup, version 2 or 1, and 0 when
// there is none. It returns an error when it cannot tell, as on a system without cgroups.
func Process() (int64, error) {
	process, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return 0, fmt.Errorf("reading the process's cgroup: %w", err)
	}
	root, err := os.OpenRoot("/sys/fs/cgroup")
	if err != nil {
		return 0, fmt.Errorf("opening the cgroup file system: %w", err)
	}
	defer func() { _ = root.Close() }()
	return limitOf(root, string(process))
}

// limitOf prefers version 2. Where both are mounted, the memory controller is on one of them.
func limitOf(root *os.Root, process string) (int64, error) {
	limit, err := cgroupV2(root, process)
	if limit > 0 {
		return limit, nil
	}
	if scope, ok := memoryScopeV1(process); ok {
		return cgroupV1(root, scope)
	}
	return limit, err
}

// CgroupV2 returns the most restrictive finite cgroup v2 limit on the process, whose
// /proc/self/cgroup is process, or 0 when there is none or it cannot be read. root is the cgroup
// file system.
func CgroupV2(root *os.Root, process string) int64 {
	limit, err := cgroupV2(root, process)
	if err != nil {
		return 0
	}
	return limit
}

func cgroupV2(root *os.Root, process string) (int64, error) {
	for line := range strings.SplitSeq(process, "\n") {
		if scope, valid := strings.CutPrefix(line, "0::"); valid {
			return lowest(root, ".", scope, "memory.max")
		}
	}
	return 0, errors.New("the process has no cgroup")
}

// memoryScopeV1 returns the process's path under the memory controller of cgroup v1.
func memoryScopeV1(process string) (string, bool) {
	for line := range strings.SplitSeq(process, "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) == 3 && slices.Contains(strings.Split(fields[1], ","), "memory") {
			return fields[2], true
		}
	}
	return "", false
}

// cgroupV1 is cgroupV2 for the memory controller of cgroup v1. A container sees its own limit at the
// root of the controller, and its path only when the host's cgroups are mounted.
func cgroupV1(root *os.Root, scope string) (int64, error) {
	const file = "memory.limit_in_bytes"
	limit, err := lowest(root, "memory", scope, file)
	if err != nil {
		limit, err = lowest(root, "memory", "/", file)
	}
	if limit >= unlimitedV1 {
		limit = 0
	}
	return limit, err
}

// lowest returns the lowest finite limit file names between scope and base, or 0 when there is none.
// The top of the host's hierarchy has no such file, because nothing limits it.
func lowest(root *os.Root, base, scope, file string) (int64, error) {
	if !filepath.IsAbs(scope) || filepath.Clean(scope) != scope {
		return 0, fmt.Errorf("the cgroup path %q is not usable", scope)
	}
	var limit int64
	for path := filepath.Join(base, scope); ; path = filepath.Dir(path) {
		raw, err := root.ReadFile(filepath.Join(path, file))
		if errors.Is(err, os.ErrNotExist) && path == base {
			return limit, nil
		}
		if err != nil {
			return 0, fmt.Errorf("reading the memory limit: %w", err)
		}
		if value := strings.TrimSpace(string(raw)); value != "max" {
			imposed, err := strconv.ParseInt(value, 10, 64)
			if err != nil || imposed <= 0 {
				return 0, fmt.Errorf("the memory limit %q is not a size", value)
			}
			if limit == 0 || imposed < limit {
				limit = imposed
			}
		}
		if path == base {
			return limit, nil
		}
	}
}
