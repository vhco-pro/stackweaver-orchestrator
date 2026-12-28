// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

type accessLevelEntry struct {
	Value       any
	Description string
	Allows      []string
	Refuses     []string
}

type accessLevelScope struct {
	Levels []accessLevelEntry
	Custom map[string]map[string][]accessLevelEntry
}

func readTeamAccessLevels(t *testing.T) map[string]accessLevelScope {
	t.Helper()
	raw, err := os.ReadFile("../../../../../frontend/src/lib/teamAccessLevels.json")
	require.NoError(t, err, "reading the team access options")
	var scopes map[string]accessLevelScope
	require.NoError(t, json.Unmarshal(raw, &scopes))
	require.ElementsMatch(t, []string{"workspaces", "projects"}, slices.Collect(maps.Keys(scopes)))
	return scopes
}

func TestTeamAccessLevels_CustomOptionsExtendLowerValues(t *testing.T) {
	for name, scope := range readTeamAccessLevels(t) {
		t.Run(name, func(t *testing.T) {
			fixed := []string{"read", "write", "maintain", "admin", "custom"}
			if name == "workspaces" {
				fixed = []string{"read", "plan", "write", "admin", "custom"}
			}
			var actual []string
			for _, entry := range scope.Levels {
				require.NotEmpty(t, entry.Description)
				actual = append(actual, fmt.Sprint(entry.Value))
			}
			require.Equal(t, fixed, actual)

			require.NotEmpty(t, scope.Custom)
			for group, fields := range scope.Custom {
				for field, entries := range fields {
					t.Run(group+"/"+field, func(t *testing.T) {
						require.NotEmpty(t, entries)
						seen := map[any]bool{}
						var lower []string
						for i, entry := range entries {
							require.NotEmpty(t, entry.Description)
							switch entry.Value.(type) {
							case string, bool:
							default:
								t.Fatalf("invalid value %v", entry.Value)
							}
							require.False(t, seen[entry.Value], "duplicate value %v", entry.Value)
							seen[entry.Value] = true
							if i != 0 || (entry.Value != "none" && entry.Value != false) {
								require.Subset(t, entry.Allows, lower, "value %v loses actions", entry.Value)
								require.Greater(t, len(entry.Allows), len(lower), "value %v adds no action", entry.Value)
							}
							lower = entry.Allows
						}
					})
				}
			}
		})
	}
}
