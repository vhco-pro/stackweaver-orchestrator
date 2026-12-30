// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package workspacediagram

import (
	_ "embed"
	"strings"
	"sync"
)

// nested.txt lists every nested attribute of the providers' own schemas whose name the rules read as a
// reference, by resource type. TestNestedAttributes writes it. Reading only these keeps a tag, a label
// or a variable from becoming a reference, whatever its key is called.
//
//go:embed nested.txt
var nestedText string

// nestedAttributes returns the paths to read in each resource type of a provider, and the blocks on
// the way to them.
var nestedAttributes = sync.OnceValue(func() map[string]map[string]map[string]bool {
	out := make(map[string]map[string]map[string]bool)
	for line := range strings.Lines(nestedText) {
		words := strings.Fields(line)
		if len(words) < 3 || strings.HasPrefix(line, "#") {
			continue
		}
		provider, resourceType := words[0], words[1]
		if out[provider] == nil {
			out[provider] = make(map[string]map[string]bool)
		}
		paths := make(map[string]bool)
		for _, path := range words[2:] {
			for at := range path {
				if path[at] == '.' {
					paths[path[:at]] = true
				}
			}
			paths[path] = true
		}
		out[provider][resourceType] = paths
	}
	return out
})
