// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A sync history row names its source by the name recorded when it opened, so the row keeps naming a
// source deleted since (#1166, D4, AC-12); a row stored before that column falls back to the source.

package ansible

import (
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func TestFormatInventorySync_SourceName(t *testing.T) {
	src := &models.AnsibleInventorySource{ID: uuid.New(), Name: "live-name"}
	cases := []struct {
		name string
		sync models.AnsibleInventorySync
		want string
	}{
		{"a deleted source keeps its recorded name", models.AnsibleInventorySync{SourceName: "deleted-cloud"}, "deleted-cloud"},
		{"the recorded name wins over a rename", models.AnsibleInventorySync{SourceName: "at-open", SourceID: &src.ID, Source: src}, "at-open"},
		{"a row without a recorded name uses the live source", models.AnsibleInventorySync{SourceID: &src.ID, Source: src}, "live-name"},
		{"an inventory file sync names no source", models.AnsibleInventorySync{}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatInventorySyncResponse(&tc.sync, false).Attributes.SourceName; got != tc.want {
				t.Errorf("source-name = %q, want %q", got, tc.want)
			}
		})
	}
}
