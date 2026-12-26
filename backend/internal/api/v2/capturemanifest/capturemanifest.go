// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package capturemanifest is how a read shows what a capture recorded about its submodules and Git LFS
// pointers (#1628, D7). A playbook's source status, an inventory's sync and a configuration version share it.
package capturemanifest

import (
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/datatypes"
)

// Members are the attributes a read embeds. Each is absent when the capture recorded nothing about it.
type Members struct {
	// Submodules are those the capture cloned, and absent when it was not asked to clone any.
	Submodules *[]Submodule `json:"submodules,omitempty"`
	// LFSPointerCount is how many captured files are Git LFS pointers.
	LFSPointerCount *int `json:"lfs-pointer-count,omitempty"`
}

// Submodule is one cloned submodule: where it is in the repository, the host and path of its address,
// and its commit.
type Submodule struct {
	Path       string `json:"path"`
	Repository string `json:"repository"`
	Commit     string `json:"commit"`
}

// Of returns the members of a stored manifest, none when there is none.
func Of(stored datatypes.JSON) Members {
	manifest, err := runnercontract.StoredManifest(stored)
	if err != nil {
		logger.Errorf("reading a stored capture manifest: %v", err)
	}
	if manifest == nil {
		return Members{}
	}
	members := Members{LFSPointerCount: &manifest.LFSPointerCount}
	if manifest.Submodules != nil {
		submodules := make([]Submodule, len(manifest.Submodules))
		for i, s := range manifest.Submodules {
			submodules[i] = Submodule(s)
		}
		members.Submodules = &submodules
	}
	return members
}
