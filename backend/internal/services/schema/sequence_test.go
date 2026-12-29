// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package schema

import (
	"context"
	"slices"
	"testing"
)

// TestUpgradeStepsFollowAutoMigrateAndStopOnError (AC-21): the upgrade steps that read this release's
// columns run after AutoMigrate, and their errors stop the migration before anything serves.
func TestUpgradeStepsFollowAutoMigrateAndStopOnError(t *testing.T) {
	steps := (&migration{}).sequence(context.Background())
	index := func(name string) int {
		return slices.IndexFunc(steps, func(s step) bool { return s.name == name })
	}
	auto := index(stepNameAutoMigrate)
	if auto < 0 {
		t.Fatalf("the sequence has no %s step", stepNameAutoMigrate)
	}
	for _, name := range []string{stepNameIdentityLeaseSeed, stepLaunchPrompts, stepWorkspaceNames, stepNameCancelLegacySyncs, stepNameRewriteSyncWarnings, stepProjectOwnedSets, stepRunTriggersFiredAt, stepQueuedAt, stepNotificationMarkers, stepCloudSourceOptions, stepHostDefaultPort, stepOrphanedWorkItems, stepWorkspaceVCSBranch, stepResourceCount} {
		i := index(name)
		if i < 0 {
			t.Errorf("the sequence has no %s step", name)
			continue
		}
		if i < auto {
			t.Errorf("%s runs before %s", name, stepNameAutoMigrate)
		}
		if steps[i].kind == bestEffort {
			t.Errorf("a failure of %s does not stop the migration", name)
		}
	}
}

// TestStepNamesAreUnique: a ledger row names exactly one step.
func TestStepNamesAreUnique(t *testing.T) {
	names := StepNames()
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			t.Errorf("step name %s is used twice", n)
		}
		seen[n] = true
	}
	// Recovery keeps 14 shared steps. The release adds default-branch and resource-count backfills.
	// Project-limited connections and repository identity add their fields through AutoMigrate.
	if got := len(RecordedStepNames()); got != 16 {
		t.Errorf("recorded steps = %d, want 16", got)
	}
}
