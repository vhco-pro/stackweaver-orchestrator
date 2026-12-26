// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import "github.com/michielvha/stackweaver/core/runnercontract"

const (
	maxPlaybookSnapshotBytes  = runnercontract.MaxPlaybookSnapshotBytes
	oversizedPlaybookSnapshot = "The playbook snapshot exceeds 32 MiB. Reduce the repository content captured, refresh the snapshot, and start a new run."
)
